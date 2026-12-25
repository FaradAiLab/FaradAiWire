package revision

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/mcpprobe"
	"github.com/FaradAiLab/FaradAiWire/internal/protocol"
)

func TestDiscoveryEngine_ZeroEgressDedupFlappingAndStdioDisabled(t *testing.T) {
	mgr, _, _, _ := setupTestRevisionEnv(t)
	ctx := context.Background()

	// 1. allow_stdio=false fails closed with ErrStdioDisabled on stdio sources
	now := time.Now().UTC()
	var probeCalls int
	engine := NewDiscoveryEngine(DiscoveryConfig{
		Enabled:          false, // Zero-Egress default
		AllowStdio:       false,
		FlappingCooldown: 5 * time.Minute,
		Manager:          mgr,
		NowFunc:          func() time.Time { return now },
		ProbeRemote: func(ctx context.Context, client *http.Client, targetURL, authToken string, headers map[string]string) (*mcpprobe.ProbeResult, error) {
			probeCalls++
			return &mcpprobe.ProbeResult{
				TransportMode: "sse",
				Tools: []map[string]interface{}{
					{"name": "search", "description": "v1"},
				},
			}, nil
		},
	})

	// StartPeriodicPoller must be a zero-traffic no-op when Enabled=false
	engine.StartPeriodicPoller(ctx)
	if probeCalls != 0 {
		t.Fatalf("Zero-Egress violated: expected 0 probe calls on startup, got %d", probeCalls)
	}

	stdioProto := &protocol.Protocol{ID: "fs_mcp", Type: "stdio", Command: "node"}
	if _, err := engine.CheckForUpdate(ctx, stdioProto); !errors.Is(err, ErrStdioDisabled) {
		t.Fatalf("expected ErrStdioDisabled when allow_stdio=false, got %v", err)
	}

	// 2. Remote check discovers v1, stages it, then deduplicates identical digest after cooldown
	remoteProto := &protocol.Protocol{ID: "remote_api", Type: "sse", URLOrCommand: "https://mcp.example.com/sse"}
	res1, err := engine.CheckForUpdate(ctx, remoteProto)
	if err != nil || !res1.UpdateAvailable {
		t.Fatalf("expected initial remote update available, got res=%+v err=%v", res1, err)
	}

	// Immediate second check within flapping cooldown returns ErrFlappingCooldown
	if _, err := engine.CheckForUpdate(ctx, remoteProto); !errors.Is(err, ErrFlappingCooldown) {
		t.Fatalf("expected ErrFlappingCooldown within cooldown window, got %v", err)
	}

	// Stage the discovered v1 revision and advance clock past cooldown
	if _, err := mgr.StageRevision(ctx, StageRevisionInput{
		ToolSourceID: "remote_api",
		ToolsJSON:    res1.DiscoveredTools,
		ArtifactKind: "remote",
	}); err != nil {
		t.Fatalf("StageRevision: %v", err)
	}
	now = now.Add(10 * time.Minute)

	// Identical contract digest is deduplicated
	res2, err := engine.CheckForUpdate(ctx, remoteProto)
	if err != nil {
		t.Fatalf("CheckForUpdate after cooldown: %v", err)
	}
	if res2.UpdateAvailable || !res2.Deduplicated {
		t.Fatalf("expected identical contract to be deduplicated, got %+v", res2)
	}
}

type roundTripStub func(*http.Request) (*http.Response, error)

func (f roundTripStub) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDiscoveryEngine_PollOnceStagesOnlyAndRegistryFetchers(t *testing.T) {
	mgr, store, protoStore, _ := setupTestRevisionEnv(t)
	ctx := context.Background()

	// Seed active v1 remote Tool Source with opt-in poll mode
	remote := &protocol.Protocol{
		ID:           "poll_remote",
		Name:         "Poll Remote",
		Type:         "sse",
		URLOrCommand: "https://mcp.example.com/sse",
		Status:       "active",
		UpdatePolicy: &protocol.UpdatePolicySpec{Mode: "poll"},
	}
	if err := protoStore.Save(remote); err != nil {
		t.Fatalf("Save remote protocol: %v", err)
	}
	v1Rev, err := mgr.StageRevision(ctx, StageRevisionInput{
		ToolSourceID: "poll_remote",
		ToolsJSON:    []json.RawMessage{json.RawMessage(`{"name":"search","description":"v1"}`)},
		ArtifactKind: "remote",
		ActorID:      "op",
	})
	if err != nil {
		t.Fatalf("StageRevision v1: %v", err)
	}
	if _, err := mgr.TransitionState(ctx, "poll_remote", v1Rev.RevisionID, StateReadyForReview, "op", "ok"); err != nil {
		t.Fatalf("Transition v1: %v", err)
	}
	if _, err := mgr.Promote(ctx, "poll_remote", v1Rev.RevisionID, "op", "promote v1"); err != nil {
		t.Fatalf("Promote v1: %v", err)
	}

	httpClient := &http.Client{
		Transport: roundTripStub(func(r *http.Request) (*http.Response, error) {
			var body string
			switch {
			case strings.Contains(r.URL.Host, "npmjs.org"):
				body = `{"version":"2.3.4"}`
			case strings.Contains(r.URL.Host, "pypi.org"):
				body = `{"info":{"version":"1.9.0"}}`
			default:
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader(""))}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(body)),
			}, nil
		}),
	}

	engine := NewDiscoveryEngine(DiscoveryConfig{
		Enabled:       true,
		AllowStdio:    true,
		HTTPClient:    httpClient,
		Manager:       mgr,
		ProtocolStore: protoStore,
		ProbeRemote: func(ctx context.Context, client *http.Client, targetURL, authToken string, headers map[string]string) (*mcpprobe.ProbeResult, error) {
			return &mcpprobe.ProbeResult{
				TransportMode: "sse",
				Tools: []map[string]interface{}{
					{"name": "search", "description": "v2 updated"},
				},
			}, nil
		},
	})

	if !engine.AllowStdio() {
		t.Fatal("expected AllowStdio()=true")
	}

	// pollOnce MUST stage v2 ONLY and NEVER auto-promote over active v1
	engine.pollOnce(ctx)

	revs, err := store.ListRevisions(ctx, "poll_remote")
	if err != nil {
		t.Fatalf("ListRevisions: %v", err)
	}
	if len(revs) != 2 {
		t.Fatalf("expected 2 revisions (active v1 + staged v2), got %d: %+v", len(revs), revs)
	}
	pAfter, _ := protoStore.Get("poll_remote")
	if pAfter.ActiveRevisionID != v1Rev.RevisionID {
		t.Fatalf("auto-promote VIOLATION: expected active=%s, got %s", v1Rev.RevisionID, pAfter.ActiveRevisionID)
	}

	// Verify registry metadata fetchers
	npmVer, err := engine.fetchLatestNPMVersion(ctx, "@scope/demo-mcp", "")
	if err != nil || npmVer != "2.3.4" {
		t.Fatalf("expected npm version 2.3.4, got %q err=%v", npmVer, err)
	}
	pypiVer, err := engine.fetchLatestPyPIVersion(ctx, "demo-mcp", "")
	if err != nil || pypiVer != "1.9.0" {
		t.Fatalf("expected pypi version 1.9.0, got %q err=%v", pypiVer, err)
	}

	// Reject plaintext http:// registry URLs and 3xx redirects fail-closed
	if _, err := engine.fetchLatestNPMVersion(ctx, "demo-mcp", "http://evil.local"); err == nil {
		t.Fatal("expected plaintext http:// registry URL to be rejected")
	}
	if _, err := engine.fetchLatestPyPIVersion(ctx, "demo-mcp", "http://evil.local"); err == nil {
		t.Fatal("expected plaintext http:// PyPI registry URL to be rejected")
	}
	redirEngine := NewDiscoveryEngine(DiscoveryConfig{
		Enabled: true,
		HTTPClient: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: roundTripStub(func(*http.Request) (*http.Response, error) {
				hdr := make(http.Header)
				hdr.Set("Location", "http://169.254.169.254/latest/meta-data/")
				return &http.Response{
					StatusCode: http.StatusFound,
					Header:     hdr,
					Body:       io.NopCloser(strings.NewReader("")),
				}, nil
			}),
		},
	})
	if _, err := redirEngine.fetchRegistryJSON(ctx, "https://registry.npmjs.org/demo/latest"); err == nil {
		t.Fatal("expected 302 redirect response to be rejected fail-closed")
	}
}
