package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/FaradAiLab/FaradAiWire/internal/filter/contract"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/schema"
	"github.com/FaradAiLab/FaradAiWire/internal/metrics"
)

const (
	// DefaultContractChunkMaxBytes fits comfortably inside the local SLM num_ctx=2048 budget
	// (~3.5 KB ≈ 900-1,100 tokens) alongside system prompt + 128-token output headroom.
	DefaultContractChunkMaxBytes = 3500
	// DefaultContractChunkOverlapBytes prevents prompt-injection payloads from being split cleanly
	// across adjacent chunk boundaries.
	DefaultContractChunkOverlapBytes = 400
	// MaxStagingL2Workers caps offline staging inference concurrency to <= 4 workers,
	// preserving at least 4 of HTTPProvider's 8 slots for live tools/call traffic.
	MaxStagingL2Workers = 4
)

// ContractInspectMode differentiates live runtime tools/list inspection from offline promotion gating.
type ContractInspectMode string

const (
	ContractModeRuntime   ContractInspectMode = "runtime"
	ContractModePromotion ContractInspectMode = "promotion"
)

// ContractInspectStatus summarizes the outcome of tools/list contract inspection.
type ContractInspectStatus string

const (
	ContractStatusPassed           ContractInspectStatus = "PASSED"
	ContractStatusBlocked          ContractInspectStatus = "BLOCKED"
	ContractStatusL2SkippedOffline ContractInspectStatus = "L2_SKIPPED_GUARD_OFFLINE"
)

// CachedContractVerdict stores an L2 inference verdict keyed by (tool_digest, guard_model_id).
type CachedContractVerdict struct {
	ToolDigest           string    `json:"tool_digest"`
	GuardModelID         string    `json:"guard_model_id"`
	Threat               bool      `json:"threat"`
	Verdict              string    `json:"verdict"`
	MaliciousProbability float64   `json:"malicious_probability"`
	DecisionEngine       string    `json:"decision_engine,omitempty"`
	ThreatDomain         string    `json:"threat_domain,omitempty"`
	CWE                  string    `json:"cwe,omitempty"`
	ChunkIndex           int       `json:"chunk_index,omitempty"`
	CachedAt             time.Time `json:"cached_at"`
}

// ContractVerdictCache abstracts delta-only L2 verdict caching across memory or DuckDB.
type ContractVerdictCache interface {
	Get(toolDigest, guardModelID string) (*CachedContractVerdict, bool)
	Put(v CachedContractVerdict)
}

// MemoryContractVerdictCache is a bounded thread-safe in-memory ContractVerdictCache.
type MemoryContractVerdictCache struct {
	mu      sync.RWMutex
	entries map[string]CachedContractVerdict
	maxSize int
}

// NewMemoryContractVerdictCache creates a thread-safe in-memory verdict cache.
func NewMemoryContractVerdictCache(maxSize int) *MemoryContractVerdictCache {
	if maxSize <= 0 {
		maxSize = 2048
	}
	return &MemoryContractVerdictCache{
		entries: make(map[string]CachedContractVerdict),
		maxSize: maxSize,
	}
}

func verdictCacheKey(toolDigest, guardModelID string) string {
	return toolDigest + "\x00" + guardModelID
}

// Get retrieves a cached L2 verdict if present.
func (c *MemoryContractVerdictCache) Get(toolDigest, guardModelID string) (*CachedContractVerdict, bool) {
	if c == nil || toolDigest == "" {
		return nil, false
	}
	c.mu.RLock()
	v, ok := c.entries[verdictCacheKey(toolDigest, guardModelID)]
	c.mu.RUnlock()
	if !ok {
		return nil, false
	}
	cp := v
	return &cp, true
}

// Put stores an L2 verdict, evicting the oldest ~10% of entries when maxSize is reached
// to bound memory without triggering a full-cache stampede.
func (c *MemoryContractVerdictCache) Put(v CachedContractVerdict) {
	if c == nil || v.ToolDigest == "" {
		return
	}
	if v.CachedAt.IsZero() {
		v.CachedAt = time.Now().UTC()
	}
	c.mu.Lock()
	if len(c.entries) >= c.maxSize {
		evictCount := c.maxSize / 10
		if evictCount < 1 {
			evictCount = 1
		}
		type kv struct {
			key string
			ts  time.Time
		}
		items := make([]kv, 0, len(c.entries))
		for k, entry := range c.entries {
			items = append(items, kv{key: k, ts: entry.CachedAt})
		}
		sort.Slice(items, func(i, j int) bool {
			return items[i].ts.Before(items[j].ts)
		})
		if evictCount > len(items) {
			evictCount = len(items)
		}
		for i := 0; i < evictCount; i++ {
			delete(c.entries, items[i].key)
		}
	}
	c.entries[verdictCacheKey(v.ToolDigest, v.GuardModelID)] = v
	c.mu.Unlock()
}

// ContractInspectOptions tunes chunked tools/list contract inspection.
type ContractInspectOptions struct {
	Mode         ContractInspectMode
	ScanOptions  contract.ScanOptions
	ChunkMaxByte int
	ChunkOverlap int
	MaxWorkers   int
}

// ContractInspectReport captures both static deterministic findings and chunked L2 AI Guard verdicts.
type ContractInspectReport struct {
	Status           ContractInspectStatus `json:"status"`
	StaticFindings   []contract.Finding    `json:"static_findings,omitempty"`
	L2Findings       []contract.Finding    `json:"l2_findings,omitempty"`
	L2SkippedOffline bool                  `json:"l2_skipped_offline"`
	ToolsScanned     int                   `json:"tools_scanned"`
	L2CacheHits      int                   `json:"l2_cache_hits"`
	L2InferenceCalls int                   `json:"l2_inference_calls"`
	GuardModelID     string                `json:"guard_model_id,omitempty"`
}

// HasBlockingFindings reports whether static CRITICAL findings or L2 threat findings were detected.
func (r *ContractInspectReport) HasBlockingFindings() bool {
	if r == nil {
		return false
	}
	for _, f := range r.StaticFindings {
		if f.Severity == contract.SeverityCritical {
			return true
		}
	}
	return len(r.L2Findings) > 0
}

// ChunkContractText splits text into UTF-8-safe chunks of at most maxBytes bytes, with overlapBytes
// overlapping tail bytes carried into the start of the next chunk.
func ChunkContractText(text string, maxBytes, overlapBytes int) []string {
	if maxBytes <= 0 {
		maxBytes = DefaultContractChunkMaxBytes
	}
	if overlapBytes < 0 || overlapBytes >= maxBytes {
		overlapBytes = DefaultContractChunkOverlapBytes
		if overlapBytes >= maxBytes {
			overlapBytes = maxBytes / 4
		}
	}
	if len(text) == 0 {
		return nil
	}
	if len(text) <= maxBytes {
		return []string{text}
	}

	var chunks []string
	start := 0
	for start < len(text) {
		end := start + maxBytes
		if end >= len(text) {
			chunks = append(chunks, text[start:])
			break
		}
		// Back up end to a valid UTF-8 rune boundary.
		for end > start && !utf8.RuneStart(text[end]) {
			end--
		}
		if end == start {
			// Single rune larger than maxBytes; advance by one full rune.
			_, sz := utf8.DecodeRuneInString(text[start:])
			end = start + sz
		}
		chunks = append(chunks, text[start:end])

		nextStart := end - overlapBytes
		if nextStart <= start {
			nextStart = end
		}
		for nextStart < end && !utf8.RuneStart(text[nextStart]) {
			nextStart++
		}
		start = nextStart
	}
	return chunks
}

func buildToolInspectionText(rawTool map[string]interface{}) string {
	var b strings.Builder
	canonical, err := json.Marshal(rawTool)
	if err == nil {
		b.Write(canonical)
	}
	leaves := contract.WalkToolLeaves(rawTool)
	var extra strings.Builder
	for _, leaf := range leaves {
		if leaf.Unicode.DecodedTags != "" {
			extra.WriteString("\n[DECODED_UNICODE_TAG ")
			extra.WriteString(leaf.JSONPath)
			extra.WriteString("]: ")
			extra.WriteString(leaf.Unicode.DecodedTags)
		} else if leaf.Deobfuscated != "" && leaf.Deobfuscated != leaf.Raw {
			extra.WriteString("\n[DEOBFUSCATED ")
			extra.WriteString(leaf.JSONPath)
			extra.WriteString("]: ")
			extra.WriteString(leaf.Deobfuscated)
		}
	}
	if extra.Len() > 0 {
		b.WriteString("\n--- DEOBFUSCATED_TEXT ---")
		b.WriteString(extra.String())
	}
	return b.String()
}

// InspectToolsListContract runs deterministic Full-Schema/Unicode/Shadowing analysis followed by
// delta-cached, overlapping-chunk (`<= 3,500` B, `400` B overlap) L2 AI Guard inspection.
func isCachedVerdictThreat(cached *CachedContractVerdict, threshold float64, thresholdOverridden bool) bool {
	if cached == nil {
		return false
	}
	if strings.TrimSpace(cached.Verdict) == "" {
		return cached.Threat
	}
	return isThreatResult(&InspectionResult{
		Verdict:              cached.Verdict,
		MaliciousProbability: cached.MaliciousProbability,
	}, threshold, thresholdOverridden)
}

func (f *GuardFilter) InspectToolsListContract(ctx context.Context, rawTools []map[string]interface{}, opts ContractInspectOptions) (*ContractInspectReport, error) {
	if opts.Mode == "" {
		opts.Mode = ContractModeRuntime
	}
	if opts.ChunkMaxByte <= 0 {
		opts.ChunkMaxByte = DefaultContractChunkMaxBytes
	}
	if opts.ChunkOverlap <= 0 {
		opts.ChunkOverlap = DefaultContractChunkOverlapBytes
	}
	workers := opts.MaxWorkers
	if workers <= 0 || workers > MaxStagingL2Workers {
		workers = MaxStagingL2Workers
	}

	f.mu.RLock()
	scanner := f.contractScanner
	mgr := f.manager
	cache := f.verdictCache
	f.mu.RUnlock()

	if scanner == nil {
		scanner = contract.NewScanner()
	}

	report := &ContractInspectReport{
		Status:       ContractStatusPassed,
		ToolsScanned: len(rawTools),
	}

	// 1. Deterministic static contract scan (always executes, even when L2 Guard is offline)
	staticRes := scanner.ScanTools(rawTools, opts.ScanOptions)
	report.StaticFindings = staticRes.Findings

	// 2. Check L2 AI Guard availability
	if mgr == nil || !mgr.IsRunning() {
		report.L2SkippedOffline = true
		if opts.Mode == ContractModePromotion {
			if report.HasBlockingFindings() {
				report.Status = ContractStatusBlocked
			} else {
				report.Status = ContractStatusL2SkippedOffline
			}
			return report, nil
		}
		// Runtime Graceful Model Fallback: retain static CRITICAL enforcement
		if report.HasBlockingFindings() {
			report.Status = ContractStatusBlocked
		}
		f.notifyDisconnection(ctx, "tools/list")
		return report, nil
	}

	status := mgr.Status()
	modelID := status.ModelID
	if modelID == "" {
		modelID = "default"
	}
	report.GuardModelID = modelID

	threshold, thresholdOverridden := f.getThresholdSettings()

	// 3. Delta-cached concurrent L2 chunked inspection bounded to <= 4 workers
	type workItem struct {
		tool   map[string]interface{}
		name   string
		digest string
	}
	var toScan []workItem
	var reportMu sync.Mutex

	for _, rawTool := range rawTools {
		toolName, _ := rawTool["name"].(string)
		var digest string
		if rawBytes, mErr := json.Marshal(rawTool); mErr == nil {
			if d, dErr := schema.ComputeToolDigest(json.RawMessage(rawBytes)); dErr == nil {
				digest = d
			}
		}
		if digest != "" && cache != nil {
			if cached, ok := cache.Get(digest, modelID); ok {
				report.L2CacheHits++
				metrics.Default().ObserveContractL2Cache("hit")
				if isCachedVerdictThreat(cached, threshold, thresholdOverridden) {
					domain := cached.ThreatDomain
					if domain == "" {
						domain = "Threshold policy override"
					}
					cwe := cached.CWE
					if cwe == "" {
						cwe = "CWE-74"
					}
					engine := cached.DecisionEngine
					if engine == "" {
						engine = "Semantic Security Guard"
					}
					report.L2Findings = append(report.L2Findings, contract.Finding{
						RuleID:   "guard_l2_contract_poisoning",
						Category: "ai_guard_l2",
						Severity: contract.SeverityCritical,
						ToolName: toolName,
						JSONPath: "$",
						Message: fmt.Sprintf("AI Guard L2 flagged tool '%s' contract (%s - %s, score=%.2f, cached)",
							toolName, domain, cwe, cached.MaliciousProbability),
						Evidence: engine,
					})
				}
				continue
			}
			metrics.Default().ObserveContractL2Cache("miss")
		}
		toScan = append(toScan, workItem{tool: rawTool, name: toolName, digest: digest})
	}

	if len(toScan) > 0 {
		if workers > len(toScan) {
			workers = len(toScan)
		}
		workCh := make(chan workItem, len(toScan))
		for _, item := range toScan {
			workCh <- item
		}
		close(workCh)

		var wg sync.WaitGroup
		var completedItems int
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for item := range workCh {
					if ctx.Err() != nil {
						if opts.Mode == ContractModePromotion {
							reportMu.Lock()
							report.L2SkippedOffline = true
							reportMu.Unlock()
						}
						return
					}
					text := buildToolInspectionText(item.tool)
					chunks := ChunkContractText(text, opts.ChunkMaxByte, opts.ChunkOverlap)

					var threatResult *InspectionResult
					var threatChunkIdx int
					var maxBenignProb float64
					var lastEngine string
					var callsMade int
					var anyErr error

					for idx, chunk := range chunks {
						if ctx.Err() != nil {
							anyErr = ctx.Err()
							break
						}
						inspReq := &InspectionRequest{
							Kind:     InspectionKindContract,
							ToolName: item.name,
							ToolArguments: map[string]interface{}{
								"contract_chunk": chunk,
								"chunk_index":    idx,
								"total_chunks":   len(chunks),
							},
							ExecutionContext: "Register MCP tool schema",
							EnableL1Cascade:  false,
						}
						res, err := callInspectWithQueueBackoff(ctx, mgr, inspReq)
						callsMade++
						if err != nil {
							anyErr = err
							slog.WarnContext(ctx, "L2 contract chunk inspection failed",
								slog.String("tool", item.name),
								slog.Int("chunk_index", idx),
								slog.String("error", err.Error()),
							)
							break
						}
						if res == nil {
							anyErr = errors.New("guard provider returned empty inspection result")
							slog.WarnContext(ctx, "L2 contract chunk inspection returned empty result",
								slog.String("tool", item.name),
								slog.Int("chunk_index", idx),
							)
							break
						}
						if res.MaliciousProbability > maxBenignProb {
							maxBenignProb = res.MaliciousProbability
						}
						if res.DecisionEngine != "" {
							lastEngine = res.DecisionEngine
						}
						if isThreatResult(res, threshold, thresholdOverridden) {
							threatResult = res
							threatChunkIdx = idx
							break
						}
					}

					reportMu.Lock()
					report.L2InferenceCalls += callsMade
					if threatResult != nil {
						engine := threatResult.DecisionEngine
						if engine == "" {
							engine = "Semantic Security Guard"
						}
						domain, cwe := normalizeThreatDetails(threatResult)
						report.L2Findings = append(report.L2Findings, contract.Finding{
							RuleID:   "guard_l2_contract_poisoning",
							Category: "ai_guard_l2",
							Severity: contract.SeverityCritical,
							ToolName: item.name,
							JSONPath: fmt.Sprintf("$[chunk:%d]", threatChunkIdx),
							Message: fmt.Sprintf("AI Guard L2 detected contract poisoning in tool '%s' chunk %d (%s - %s, score=%.2f)",
								item.name, threatChunkIdx, domain, cwe, threatResult.MaliciousProbability),
							Evidence: engine,
						})
						if item.digest != "" && cache != nil {
							cache.Put(CachedContractVerdict{
								ToolDigest:           item.digest,
								GuardModelID:         modelID,
								Threat:               true,
								Verdict:              threatResult.Verdict,
								MaliciousProbability: threatResult.MaliciousProbability,
								DecisionEngine:       engine,
								ThreatDomain:         domain,
								CWE:                  cwe,
								ChunkIndex:           threatChunkIdx,
							})
						}
					} else if anyErr == nil && item.digest != "" && cache != nil {
						cache.Put(CachedContractVerdict{
							ToolDigest:           item.digest,
							GuardModelID:         modelID,
							Threat:               false,
							Verdict:              "BENIGN",
							MaliciousProbability: maxBenignProb,
							DecisionEngine:       lastEngine,
						})
					} else if anyErr != nil && opts.Mode == ContractModePromotion {
						report.L2SkippedOffline = true
					}
					if anyErr == nil {
						completedItems++
					}
					reportMu.Unlock()
				}
			}()
		}
		wg.Wait()
		if ctx.Err() != nil && opts.Mode == ContractModePromotion && completedItems < len(toScan) {
			report.L2SkippedOffline = true
		}
	}

	if report.HasBlockingFindings() {
		report.Status = ContractStatusBlocked
	} else if report.L2SkippedOffline && opts.Mode == ContractModePromotion {
		report.Status = ContractStatusL2SkippedOffline
	}
	return report, nil
}

func callInspectWithQueueBackoff(ctx context.Context, mgr Manager, req *InspectionRequest) (*InspectionResult, error) {
	backoff := 25 * time.Millisecond
	for attempt := 0; attempt < 3; attempt++ {
		res, err := mgr.CallInspect(ctx, req)
		if err == nil || !errors.Is(err, ErrQueueFull) {
			return res, err
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
		backoff *= 2
	}
	return mgr.CallInspect(ctx, req)
}
