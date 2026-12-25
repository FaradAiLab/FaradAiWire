package revision

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/mcpprobe"
	"github.com/FaradAiLab/FaradAiWire/internal/protocol"
	"github.com/FaradAiLab/FaradAiWire/internal/transport"
)

const (
	DefaultFlappingCooldown = 5 * time.Minute
	maxDiscoveryRespBytes   = 5 << 20 // 5 MiB registry metadata cap
)

// ErrStdioDisabled is returned fail-closed when Layer B stdio discovery/staging is requested
// while allow_stdio=false (Containerized Security Gateway mode).
var ErrStdioDisabled = errors.New("stdio tool source staging and discovery are disabled when allow_stdio=false")

// ErrFlappingCooldown is returned when a Tool Source mutates too frequently within the cooldown window.
var ErrFlappingCooldown = errors.New("update discovery rate-limited by flapping cooldown")

// RemoteProbeFunc abstracts remote MCP contract probing for dependency injection in tests.
type RemoteProbeFunc func(ctx context.Context, client *http.Client, targetURL, authToken string, headers map[string]string) (*mcpprobe.ProbeResult, error)

// DiscoveryConfig configures Zero-Egress update discovery.
type DiscoveryConfig struct {
	Enabled             bool // Default: false (Zero-Egress — zero outbound traffic on startup/idle)
	DefaultPollInterval time.Duration
	FlappingCooldown    time.Duration
	AllowStdio          bool
	HTTPClient          *http.Client
	Manager             *Manager
	Gate                *PromotionGate
	ProtocolStore       protocol.Store
	ProbeRemote         RemoteProbeFunc
	NowFunc             func() time.Time
}

// DiscoveryCheckResult summarizes an on-demand or periodic update check without auto-promoting.
type DiscoveryCheckResult struct {
	ToolSourceID     string            `json:"tool_source_id"`
	ArtifactKind     string            `json:"artifact_kind"`
	CurrentVersion   string            `json:"current_version,omitempty"`
	LatestVersion    string            `json:"latest_version,omitempty"`
	CurrentDigest    string            `json:"current_digest,omitempty"`
	DiscoveredDigest string            `json:"discovered_digest,omitempty"`
	UpdateAvailable  bool              `json:"update_available"`
	Deduplicated     bool              `json:"deduplicated"`
	CooldownActive   bool              `json:"cooldown_active,omitempty"`
	DiscoveredTools  []json.RawMessage `json:"-"`
	ProtocolVersion  string            `json:"protocol_version,omitempty"`
	CheckedAt        time.Time         `json:"checked_at"`
}

// DiscoveryEngine implements Zero-Egress on-demand update checking and opt-in periodic discovery.
// It NEVER auto-promotes any revision.
type DiscoveryEngine struct {
	cfg         DiscoveryConfig
	mu          sync.Mutex
	lastMutated map[string]time.Time
	now         func() time.Time
}

// NewDiscoveryEngine constructs a DiscoveryEngine defaulting strictly to Zero-Egress (Enabled=false).
func NewDiscoveryEngine(cfg DiscoveryConfig) *DiscoveryEngine {
	if cfg.FlappingCooldown <= 0 {
		cfg.FlappingCooldown = DefaultFlappingCooldown
	}
	if cfg.DefaultPollInterval <= 0 {
		cfg.DefaultPollInterval = 60 * time.Minute
	}
	if cfg.ProbeRemote == nil {
		cfg.ProbeRemote = func(ctx context.Context, client *http.Client, targetURL, authToken string, headers map[string]string) (*mcpprobe.ProbeResult, error) {
			return mcpprobe.ProbeHTTP(ctx, mcpprobe.ProbeRequest{
				Client:        client,
				TargetURL:     targetURL,
				AuthToken:     authToken,
				CustomHeaders: headers,
			})
		}
	}
	nowFn := cfg.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}
	return &DiscoveryEngine{
		cfg:         cfg,
		lastMutated: make(map[string]time.Time),
		now:         nowFn,
	}
}

// AllowStdio reports whether Layer B stdio discovery/staging is enabled.
func (d *DiscoveryEngine) AllowStdio() bool {
	if d == nil {
		return false
	}
	return d.cfg.AllowStdio
}

// CheckForUpdate inspects a single Tool Source for upstream contract or package updates.
// It respects allow_stdio=false, flapping cooldowns, digest deduplication, and never auto-promotes.
func (d *DiscoveryEngine) CheckForUpdate(ctx context.Context, p *protocol.Protocol) (*DiscoveryCheckResult, error) {
	if p == nil {
		return nil, errors.New("protocol cannot be nil")
	}

	now := d.now().UTC()
	isStdio := strings.EqualFold(p.Type, "stdio")
	if isStdio && !d.cfg.AllowStdio {
		return nil, ErrStdioDisabled
	}

	// Enforce per-source flapping cooldown
	d.mu.Lock()
	if last, ok := d.lastMutated[p.ID]; ok && now.Sub(last) < d.cfg.FlappingCooldown {
		d.mu.Unlock()
		return &DiscoveryCheckResult{
			ToolSourceID:   p.ID,
			CooldownActive: true,
			CheckedAt:      now,
		}, ErrFlappingCooldown
	}
	d.mu.Unlock()

	var currentDigest string
	var stagedDigest string
	if d.cfg.Manager != nil {
		if active, err := d.cfg.Manager.Store().GetActiveRevision(ctx, p.ID); err == nil && active != nil {
			currentDigest = active.ContractDigest
		}
		if revs, err := d.cfg.Manager.Store().ListRevisions(ctx, p.ID); err == nil {
			for _, r := range revs {
				if r.State == StateStaged || r.State == StateReadyForReview || r.State == StatePhaseAAudited {
					stagedDigest = r.ContractDigest
					break
				}
			}
		}
	}

	res := &DiscoveryCheckResult{
		ToolSourceID:   p.ID,
		CurrentVersion: p.PinnedVersion,
		CurrentDigest:  currentDigest,
		CheckedAt:      now,
	}

	if !isStdio {
		res.ArtifactKind = "remote"
		probeRes, err := d.cfg.ProbeRemote(ctx, d.cfg.HTTPClient, p.URLOrCommand, p.GetResolvedAuthToken(), p.GetResolvedHeaders())
		if err != nil {
			return nil, fmt.Errorf("remote update probe failed: %w", err)
		}
		rawTools := make([]json.RawMessage, 0, len(probeRes.Tools))
		for _, t := range probeRes.Tools {
			if b, mErr := json.Marshal(t); mErr == nil {
				rawTools = append(rawTools, json.RawMessage(b))
			}
		}
		digest, _, err := computeRevisionDigests(rawTools)
		if err != nil {
			return nil, err
		}
		res.DiscoveredDigest = digest
		res.DiscoveredTools = rawTools
		res.ProtocolVersion = "2025-06-18"

		if digest != "" && (digest == currentDigest || digest == stagedDigest) {
			res.UpdateAvailable = false
			res.Deduplicated = true
			return res, nil
		}
		res.UpdateAvailable = true
		d.recordMutation(p.ID, now)
		return res, nil
	}

	// Layer B stdio discovery (strictly metadata/digest only — zero code execution, zero prod credentials!)
	kind := "local"
	pkgName := ""
	registryURL := ""
	binPath := p.Command
	if p.ArtifactSource != nil {
		if p.ArtifactSource.Kind != "" {
			kind = strings.ToLower(strings.TrimSpace(p.ArtifactSource.Kind))
		}
		pkgName = strings.TrimSpace(p.ArtifactSource.PackageName)
		registryURL = strings.TrimSpace(p.ArtifactSource.RegistryURL)
		if p.ArtifactSource.BinaryPath != "" {
			binPath = strings.TrimSpace(p.ArtifactSource.BinaryPath)
		}
	}
	res.ArtifactKind = kind

	switch kind {
	case "npm":
		latest, err := d.fetchLatestNPMVersion(ctx, pkgName, registryURL)
		if err != nil {
			return nil, err
		}
		res.LatestVersion = latest
		if latest != "" && latest == p.PinnedVersion {
			res.UpdateAvailable = false
			res.Deduplicated = true
			return res, nil
		}
		res.UpdateAvailable = latest != ""
		if res.UpdateAvailable {
			d.recordMutation(p.ID, now)
		}
		return res, nil

	case "pypi":
		latest, err := d.fetchLatestPyPIVersion(ctx, pkgName, registryURL)
		if err != nil {
			return nil, err
		}
		res.LatestVersion = latest
		if latest != "" && latest == p.PinnedVersion {
			res.UpdateAvailable = false
			res.Deduplicated = true
			return res, nil
		}
		res.UpdateAvailable = latest != ""
		if res.UpdateAvailable {
			d.recordMutation(p.ID, now)
		}
		return res, nil

	default:
		// Local binary SHA-256 check
		digest, err := hashLocalFile(binPath)
		if err != nil {
			return nil, fmt.Errorf("hash local stdio binary %q: %w", binPath, err)
		}
		res.DiscoveredDigest = digest
		res.LatestVersion = "sha256:" + digest[:12]
		if digest == p.PinnedVersion || res.LatestVersion == p.PinnedVersion {
			res.UpdateAvailable = false
			res.Deduplicated = true
			return res, nil
		}
		res.UpdateAvailable = true
		d.recordMutation(p.ID, now)
		return res, nil
	}
}

// StartPeriodicPoller starts an opt-in background discovery loop ONLY when cfg.Enabled == true.
// When cfg.Enabled == false (the Zero-Egress default), it returns immediately with zero goroutines
// and zero outbound network requests. Never auto-promotes.
func (d *DiscoveryEngine) StartPeriodicPoller(ctx context.Context) {
	if d == nil || !d.cfg.Enabled || d.cfg.ProtocolStore == nil {
		return
	}
	interval := d.cfg.DefaultPollInterval
	if interval < 15*time.Minute {
		interval = 15 * time.Minute
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				d.pollOnce(ctx)
			}
		}
	}()
}

func (d *DiscoveryEngine) pollOnce(ctx context.Context) {
	protos, err := d.cfg.ProtocolStore.List()
	if err != nil {
		return
	}
	for _, p := range protos {
		if ctx.Err() != nil {
			return
		}
		if p == nil || p.UpdatePolicy == nil || !strings.EqualFold(p.UpdatePolicy.Mode, "poll") {
			continue
		}
		res, err := d.CheckForUpdate(ctx, p)
		if err != nil || res == nil || !res.UpdateAvailable {
			continue
		}
		// Stage and evaluate ONLY (never auto-promote!)
		if d.cfg.Manager != nil && res.ArtifactKind == "remote" && len(res.DiscoveredTools) > 0 {
			rev, sErr := d.cfg.Manager.StageRevision(ctx, StageRevisionInput{
				ToolSourceID:    p.ID,
				ProtocolVersion: res.ProtocolVersion,
				ToolsJSON:       res.DiscoveredTools,
				ArtifactKind:    "remote",
				ActorID:         "system:discovery-poller",
				Reason:          "periodic update discovery (staged only)",
			})
			if sErr != nil {
				slog.WarnContext(ctx, "Periodic discovery failed to stage revision", slog.String("tool_source_id", p.ID), slog.String("error", sErr.Error()))
				continue
			}
			if d.cfg.Gate != nil {
				_, _ = d.cfg.Gate.EvaluateRevision(ctx, p.ID, rev.RevisionID, nil)
			}
		}
	}
}

func (d *DiscoveryEngine) recordMutation(id string, at time.Time) {
	d.mu.Lock()
	d.lastMutated[id] = at
	d.mu.Unlock()
}

func validateRegistryURL(rawBase string) (string, error) {
	base := strings.TrimRight(strings.TrimSpace(rawBase), "/")
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid registry URL %q", rawBase)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", fmt.Errorf("registry URL %q must use https:// scheme", rawBase)
	}
	return base, nil
}

func (d *DiscoveryEngine) fetchLatestNPMVersion(ctx context.Context, pkgName, registryURL string) (string, error) {
	if pkgName == "" {
		return "", errors.New("npm package_name is required")
	}
	rawBase := registryURL
	if strings.TrimSpace(rawBase) == "" {
		rawBase = "https://registry.npmjs.org"
	}
	base, err := validateRegistryURL(rawBase)
	if err != nil {
		return "", err
	}
	endpoint := base + "/" + url.PathEscape(pkgName) + "/latest"
	body, err := d.fetchRegistryJSON(ctx, endpoint)
	if err != nil {
		return "", err
	}
	var meta struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(body, &meta); err != nil {
		return "", fmt.Errorf("parse npm metadata: %w", err)
	}
	return strings.TrimSpace(meta.Version), nil
}

func (d *DiscoveryEngine) fetchLatestPyPIVersion(ctx context.Context, pkgName, registryURL string) (string, error) {
	if pkgName == "" {
		return "", errors.New("pypi package_name is required")
	}
	rawBase := registryURL
	if strings.TrimSpace(rawBase) == "" {
		rawBase = "https://pypi.org"
	}
	base, err := validateRegistryURL(rawBase)
	if err != nil {
		return "", err
	}
	endpoint := base + "/pypi/" + url.PathEscape(pkgName) + "/json"
	body, err := d.fetchRegistryJSON(ctx, endpoint)
	if err != nil {
		return "", err
	}
	var meta struct {
		Info struct {
			Version string `json:"version"`
		} `json:"info"`
	}
	if err := json.Unmarshal(body, &meta); err != nil {
		return "", fmt.Errorf("parse pypi metadata: %w", err)
	}
	return strings.TrimSpace(meta.Info.Version), nil
}

func (d *DiscoveryEngine) fetchRegistryJSON(ctx context.Context, endpoint string) ([]byte, error) {
	client := d.cfg.HTTPClient
	if client == nil {
		client = transport.NewSafeHTTPClient(transport.SafeTransportOptions{
			Enabled:         true,
			BlockPrivateIPs: true,
		}, 10*time.Second)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fmt.Errorf("registry metadata redirect blocked (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("registry metadata HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxDiscoveryRespBytes))
}

func hashLocalFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
