package schema

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/agent"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/types"
	"github.com/FaradAiLab/FaradAiWire/internal/metrics"
	"github.com/FaradAiLab/FaradAiWire/internal/pathguard"
	"github.com/FaradAiLab/FaradAiWire/pkg/filter"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
	"github.com/xeipuuv/gojsonschema"
)

// Ensure SchemaFilter implements filter.SecurityFilter, filter.RequestFilter, and filter.ResponseFilter.
var (
	_ filter.SecurityFilter = (*SchemaFilter)(nil)
	_ filter.RequestFilter  = (*SchemaFilter)(nil)
	_ filter.ResponseFilter = (*SchemaFilter)(nil)
)

type schemaWriteTask struct {
	relPath    string
	data       []byte
	toolRecord *ToolSchemaRecord
	toolsetRec *ToolsetBaselineRecord
	done       chan struct{}
}

// pinnedToolDigest records the authoritative pinned digests for a tool.
type pinnedToolDigest struct {
	contractDigest string
	inputHash      string
}

// SchemaFilter implements parameter schema validation, external $ref SSRF/LFI guarding,
// scoped baselines, and fail-closed -32007 drift enforcement for pinned tools/toolsets.
type SchemaFilter struct {
	enabled         bool
	schemasDir      string // Optional directory for static pre-configured schemas
	dynamicCapture  bool   // Capture schemas dynamically from tools/list response
	baselinePinning bool   // Pin first-seen tool schemas and track changes

	schemaCache        map[string]json.RawMessage      // scopedKey -> raw JSON schema
	schemaCacheLower   map[string]json.RawMessage      // lower scopedKey -> raw JSON schema
	compiledCache      map[string]*gojsonschema.Schema // scopedKey -> precompiled JSON schema
	compiledCacheLower map[string]*gojsonschema.Schema // lower scopedKey -> precompiled JSON schema
	schemaBaselines    map[string]string               // scopedKey -> contract/schema sha256 hex string
	pinnedTools        map[string]pinnedToolDigest     // scopedKey -> pinned contract+input digest
	pinnedToolsets     map[string]map[string]struct{}  // toolSourceID -> allowed tool names
	duckdbStore        Store                           // Optional persistent DuckDB / file storage
	mu                 sync.RWMutex
	agentRepo          agent.Resolver // Optional per-agent enforcement mode resolver (SEC-023)
	repoMu             sync.RWMutex

	writeChan     chan schemaWriteTask
	doneChan      chan struct{}
	wg            sync.WaitGroup
	closeOnce     sync.Once
	isClosed      atomic.Bool
	droppedWrites atomic.Int64
}

func makeScopedKey(toolSourceID, toolName string) string {
	src := strings.TrimSpace(toolSourceID)
	if src == "" {
		return toolName
	}
	return src + "\x00" + toolName
}

// SetDuckDBStore configures the persistence store for tool schemas and synchronously hydrates
// pinned tool and toolset baselines into memory for zero-I/O hot-path enforcement.
func (s *SchemaFilter) SetDuckDBStore(store Store) {
	s.mu.Lock()
	s.duckdbStore = store
	s.mu.Unlock()
	if store != nil {
		s.hydratePinnedFromStore(store)
	}
}

func (s *SchemaFilter) hydratePinnedFromStore(store Store) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	records, err := store.ListSchemas(ctx)
	if err == nil {
		s.mu.Lock()
		for _, rec := range records {
			src := rec.ToolSourceID
			if src == "" {
				src = rec.ProtocolID
			}
			key := makeScopedKey(src, rec.ToolName)
			digest := rec.ContractDigest
			if digest == "" {
				digest = rec.SHA256Hash
			}
			if rec.IsPinned && digest != "" {
				s.pinnedTools[key] = pinnedToolDigest{
					contractDigest: digest,
					inputHash:      rec.SHA256Hash,
				}
				if src != "" {
					s.pinnedTools[rec.ToolName] = s.pinnedTools[key]
				}
			}
			if len(rec.SchemaJSON) > 0 && ValidateSchemaSafety(rec.SchemaJSON) == nil {
				s.schemaCache[key] = rec.SchemaJSON
				s.schemaCacheLower[strings.ToLower(key)] = rec.SchemaJSON
				if src != "" {
					if _, exists := s.schemaCache[rec.ToolName]; !exists {
						s.schemaCache[rec.ToolName] = rec.SchemaJSON
						s.schemaCacheLower[strings.ToLower(rec.ToolName)] = rec.SchemaJSON
					}
				}
				if compiled, cErr := gojsonschema.NewSchema(gojsonschema.NewStringLoader(string(rec.SchemaJSON))); cErr == nil {
					s.compiledCache[key] = compiled
					s.compiledCacheLower[strings.ToLower(key)] = compiled
					if src != "" {
						if _, exists := s.compiledCache[rec.ToolName]; !exists {
							s.compiledCache[rec.ToolName] = compiled
							s.compiledCacheLower[strings.ToLower(rec.ToolName)] = compiled
						}
					}
				}
			}
		}
		s.mu.Unlock()
	}

	if scoped, ok := store.(ScopedStore); ok {
		if baselines, bErr := scoped.ListToolsetBaselines(ctx); bErr == nil {
			s.mu.Lock()
			for _, b := range baselines {
				if !b.IsPinned {
					continue
				}
				set := make(map[string]struct{}, len(b.ToolNames))
				for _, name := range b.ToolNames {
					set[name] = struct{}{}
				}
				s.pinnedToolsets[b.ToolSourceID] = set
			}
			s.mu.Unlock()
		}
	}
}

// PinTool pins or unpins a tool's current cached baseline digest in memory so subsequent
// tools/list mutations fail closed with ErrToolSchemaDrift (-32007).
func (s *SchemaFilter) PinTool(toolSourceID, toolName string, pinned bool) {
	if s == nil {
		return
	}
	key := makeScopedKey(toolSourceID, toolName)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !pinned {
		delete(s.pinnedTools, key)
		if toolSourceID != "" {
			delete(s.pinnedTools, toolName)
		}
		return
	}
	digest := s.schemaBaselines[key]
	if digest == "" {
		digest = s.schemaBaselines[toolName]
	}
	if digest != "" {
		s.pinnedTools[key] = pinnedToolDigest{contractDigest: digest, inputHash: digest}
	}
}

// PinToolset pins the exact set of permitted tool names for toolSourceID in memory so
// newly injected tools fail closed with ErrToolSchemaDrift (-32007).
func (s *SchemaFilter) PinToolset(toolSourceID string, toolNames []string) {
	if s == nil {
		return
	}
	set := make(map[string]struct{}, len(toolNames))
	for _, n := range toolNames {
		if trimmed := strings.TrimSpace(n); trimmed != "" {
			set[trimmed] = struct{}{}
		}
	}
	s.mu.Lock()
	s.pinnedToolsets[strings.TrimSpace(toolSourceID)] = set
	s.mu.Unlock()
}

// UnpinToolset removes the in-memory toolset pin for toolSourceID.
func (s *SchemaFilter) UnpinToolset(toolSourceID string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	delete(s.pinnedToolsets, strings.TrimSpace(toolSourceID))
	s.mu.Unlock()
}

// GetDuckDBStore returns the configured DuckDB persistence store.
func (s *SchemaFilter) GetDuckDBStore() Store {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.duckdbStore
}

// SetAgentRepository sets the agent repository for per-agent schema validation governance overrides.
func (s *SchemaFilter) SetAgentRepository(repo agent.Resolver) {
	s.repoMu.Lock()
	defer s.repoMu.Unlock()
	s.agentRepo = repo
}

// AgentRepository returns the configured agent repository.
func (s *SchemaFilter) AgentRepository() agent.Resolver {
	s.repoMu.RLock()
	defer s.repoMu.RUnlock()
	return s.agentRepo
}

func (s *SchemaFilter) resolveValidationMode(ctx context.Context) agent.SchemaValidationMode {
	agentName := types.GetAgentName(ctx)
	if agentName == "" {
		return agent.SchemaValidationEnforce
	}

	s.repoMu.RLock()
	repo := s.agentRepo
	s.repoMu.RUnlock()
	if repo == nil {
		return agent.SchemaValidationEnforce
	}

	agentCfg, err := repo.GetAgentConfig(agentName)
	if err != nil || agentCfg == nil {
		return agent.SchemaValidationEnforce
	}
	return agentCfg.GetSchemaValidationMode()
}

// DroppedWrites returns the total count of schema persistence tasks dropped due to write-behind saturation.
func (s *SchemaFilter) DroppedWrites() int64 {
	return s.droppedWrites.Load()
}

func recordSchemaAudit(ctx context.Context, rule string) {
	if meta := types.GetAuditMetadata(ctx); meta != nil {
		meta.AuditedRules = append(meta.AuditedRules, rule)
		if meta.FilterName == "" {
			meta.FilterName = "schema_validation"
		}
	}
}

// NewSchemaFilter creates a new SchemaFilter instance.
func NewSchemaFilter(enabled bool, schemasDir string, dynamicCapture bool, baselinePinning bool) *SchemaFilter {
	f := &SchemaFilter{
		enabled:            enabled,
		schemasDir:         schemasDir,
		dynamicCapture:     dynamicCapture,
		baselinePinning:    baselinePinning,
		schemaCache:        make(map[string]json.RawMessage),
		schemaCacheLower:   make(map[string]json.RawMessage),
		compiledCache:      make(map[string]*gojsonschema.Schema),
		compiledCacheLower: make(map[string]*gojsonschema.Schema),
		schemaBaselines:    make(map[string]string),
		pinnedTools:        make(map[string]pinnedToolDigest),
		pinnedToolsets:     make(map[string]map[string]struct{}),
		writeChan:          make(chan schemaWriteTask, 512),
		doneChan:           make(chan struct{}),
	}

	// Start asynchronous write-behind background worker
	f.wg.Add(1)
	go f.writeLoop()

	if enabled && schemasDir != "" {
		if err := f.LoadSchemasFromDisk(); err != nil {
			slog.Warn("Failed to load initial schemas from disk", slog.String("schemas_dir", schemasDir), slog.String("error", err.Error()))
		}
	}

	return f
}

// Name returns the identifier of the filter.
func (s *SchemaFilter) Name() string {
	return "schema_validation"
}

// Order returns the pipeline execution precedence (OrderSchemaValidation = 30).
func (s *SchemaFilter) Order() int {
	return filter.OrderSchemaValidation
}

// ExecuteRequest satisfies filter.SecurityFilter for unified pipeline execution.
func (s *SchemaFilter) ExecuteRequest(ctx context.Context, req *mcp.Request) (*mcp.Response, error) {
	_, err := s.FilterRequest(ctx, req)
	if err != nil {
		return nil, err
	}
	return nil, nil
}

// ExecuteResponse satisfies filter.SecurityFilter for unified pipeline execution.
func (s *SchemaFilter) ExecuteResponse(ctx context.Context, resp *mcp.Response) (*mcp.Response, error) {
	res, err := s.FilterResponse(ctx, resp)
	if err != nil {
		return nil, err
	}
	return res, nil
}

// Flush blocks until all queued write-behind tasks have been written to disk or the context expires.
// Concurrent calls during or after shutdown return immediately without deadlocking.
func (s *SchemaFilter) Flush(ctxs ...context.Context) error {
	if s == nil || s.isClosed.Load() {
		return nil
	}

	var ctx context.Context
	if len(ctxs) > 0 && ctxs[0] != nil {
		ctx = ctxs[0]
	} else {
		ctx = context.Background()
	}

	select {
	case <-s.doneChan:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	done := make(chan struct{})
	task := schemaWriteTask{done: done}

	select {
	case <-s.doneChan:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case s.writeChan <- task:
	}

	select {
	case <-s.doneChan:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-done:
		return nil
	}
}

// FlushWithContext is a convenience wrapper for Flush with an explicit context.
func (s *SchemaFilter) FlushWithContext(ctx context.Context) error {
	return s.Flush(ctx)
}

// Close gracefully terminates the write-behind background worker and drains remaining writes.
func (s *SchemaFilter) Close() error {
	s.closeOnce.Do(func() {
		s.isClosed.Store(true)
		close(s.doneChan)
		s.wg.Wait()
	})
	return nil
}

func (s *SchemaFilter) writeLoop() {
	defer s.wg.Done()

	for {
		select {
		case <-s.doneChan:
			// Drain remaining tasks before stopping
			for {
				select {
				case task := <-s.writeChan:
					s.persistTask(task)
				default:
					return
				}
			}
		case task := <-s.writeChan:
			s.persistTask(task)
		}
	}
}

func (s *SchemaFilter) persistTask(task schemaWriteTask) {
	defer func() {
		if task.done != nil {
			close(task.done)
		}
	}()

	if task.toolRecord != nil {
		s.mu.RLock()
		store := s.duckdbStore
		s.mu.RUnlock()
		if store != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := store.SaveSchema(ctx, task.toolRecord); err != nil {
				slog.Warn("Failed to persist schema to DuckDB", slog.String("tool", task.toolRecord.ToolName), slog.String("error", err.Error()))
			}
			cancel()
		}
	}

	if task.toolsetRec != nil {
		s.mu.RLock()
		store := s.duckdbStore
		s.mu.RUnlock()
		if scoped, ok := store.(ScopedStore); ok && scoped != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := scoped.SaveToolsetBaseline(ctx, task.toolsetRec); err != nil {
				slog.Warn("Failed to persist toolset baseline to DuckDB", slog.String("tool_source_id", task.toolsetRec.ToolSourceID), slog.String("error", err.Error()))
			}
			cancel()
		}
	}

	if task.relPath == "" || len(task.data) == 0 || s.schemasDir == "" {
		return
	}

	if err := os.MkdirAll(s.schemasDir, 0750); err != nil {
		slog.Error("Failed to create schemas directory", slog.String("dir", s.schemasDir), slog.String("error", err.Error()))
		return
	}

	filePath, err := pathguard.ResolveSandboxedPath(s.schemasDir, task.relPath)
	if err != nil {
		slog.Error("Sandboxed path resolution failed for schema", slog.String("path", task.relPath), slog.String("error", err.Error()))
		return
	}

	if err := os.WriteFile(filePath, task.data, 0644); err != nil {
		slog.Error("Failed to write schema file on disk", slog.String("path", task.relPath), slog.String("error", err.Error()))
	}
}

// LoadSchemasFromDisk reads all cached tool schemas from disk.
func (s *SchemaFilter) LoadSchemasFromDisk() error {
	if s.schemasDir == "" {
		return nil
	}

	// Ensure directory exists with restricted permissions
	if err := os.MkdirAll(s.schemasDir, 0750); err != nil {
		return err
	}

	files, err := os.ReadDir(s.schemasDir)
	if err != nil {
		return err
	}

	loadedCache := make(map[string]json.RawMessage)
	loadedBaselines := make(map[string]string)

	for _, file := range files {
		if !file.IsDir() && strings.HasSuffix(file.Name(), ".json") && file.Name() != "mcp_tools.json" {
			toolName := strings.TrimSuffix(file.Name(), ".json")
			filePath, pErr := pathguard.ResolveSandboxedPath(s.schemasDir, file.Name())
			if pErr != nil {
				continue
			}
			content, err := os.ReadFile(filePath)
			if err != nil {
				slog.Error("Failed to read schema file", slog.String("path", filePath), slog.String("error", err.Error()))
				continue
			}

			if err := ValidateSchemaSafety(content); err != nil {
				slog.Warn("Rejected unsafe schema file on disk", slog.String("tool", toolName), slog.String("error", err.Error()))
				continue
			}

			normalized, err := NormalizeJSON(content)
			if err != nil {
				slog.Error("Failed to normalize schema", slog.String("tool", toolName), slog.String("error", err.Error()))
				continue
			}

			hash := sha256.Sum256(normalized)
			hashStr := hex.EncodeToString(hash[:])

			loadedCache[toolName] = content
			loadedBaselines[toolName] = hashStr
			slog.Debug("Loaded stored schema baseline for tool", slog.String("tool", toolName), slog.String("hash", hashStr))
		}
	}

	compiledLoaded := make(map[string]*gojsonschema.Schema, len(loadedCache))
	for k, v := range loadedCache {
		if compiled, cErr := gojsonschema.NewSchema(gojsonschema.NewStringLoader(string(v))); cErr == nil {
			compiledLoaded[k] = compiled
		}
	}

	s.mu.Lock()
	for k, v := range loadedCache {
		s.schemaCache[k] = v
		lower := strings.ToLower(k)
		s.schemaCacheLower[lower] = v
		if compiled, ok := compiledLoaded[k]; ok {
			s.compiledCache[k] = compiled
			s.compiledCacheLower[lower] = compiled
		}
	}
	for k, v := range loadedBaselines {
		s.schemaBaselines[k] = v
	}
	s.mu.Unlock()

	return nil
}

// FilterRequest validates tool arguments against the cached JSON Schema on tools/call requests.
func (s *SchemaFilter) FilterRequest(ctx context.Context, req *mcp.Request) (*mcp.Request, *mcp.Error) {
	if !s.enabled {
		return req, nil
	}

	if req.Method != "tools/call" {
		return req, nil
	}

	mode := s.resolveValidationMode(ctx)
	if mode == agent.SchemaValidationOff {
		return req, nil
	}

	// Parse tool name and arguments
	var callParams struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &callParams); err != nil {
		return nil, mcp.NewError(mcp.ErrInvalidParams, "Failed to parse tool call params: "+err.Error(), nil)
	}

	toolSourceID := types.GetToolSourceID(ctx)
	scoped := makeScopedKey(toolSourceID, callParams.Name)
	lowerScoped := strings.ToLower(scoped)
	lowerName := strings.ToLower(callParams.Name)
	s.mu.RLock()
	compiled, hasCompiled := s.compiledCache[scoped]
	if !hasCompiled && lowerScoped != "" {
		compiled, hasCompiled = s.compiledCacheLower[lowerScoped]
	}
	if !hasCompiled && toolSourceID != "" {
		compiled, hasCompiled = s.compiledCache[callParams.Name]
		if !hasCompiled && lowerName != "" {
			compiled, hasCompiled = s.compiledCacheLower[lowerName]
		}
	}
	schemaRaw, exists := s.schemaCache[scoped]
	if !exists && lowerScoped != "" {
		schemaRaw, exists = s.schemaCacheLower[lowerScoped]
	}
	if !exists && toolSourceID != "" {
		schemaRaw, exists = s.schemaCache[callParams.Name]
		if !exists && lowerName != "" {
			schemaRaw, exists = s.schemaCacheLower[lowerName]
		}
	}
	s.mu.RUnlock()

	if !exists {
		slog.WarnContext(ctx, "No JSON Schema cached for tool, skipping validation", slog.String("tool", callParams.Name))
		return req, nil
	}

	// Default to empty object if no arguments are passed
	argsStr := string(callParams.Arguments)
	if argsStr == "" || argsStr == "null" {
		argsStr = "{}"
	}
	documentLoader := gojsonschema.NewStringLoader(argsStr)

	var (
		result *gojsonschema.Result
		err    error
	)
	if hasCompiled && compiled != nil {
		result, err = compiled.Validate(documentLoader)
	} else {
		if safetyErr := ValidateSchemaSafety(schemaRaw); safetyErr != nil {
			return nil, mcp.NewError(mcp.ErrSchemaValidation, "Unsafe JSON Schema rejected: "+safetyErr.Error(), map[string]interface{}{
				"tool": callParams.Name,
			})
		}
		schemaLoader := gojsonschema.NewStringLoader(string(schemaRaw))
		if cSchema, cErr := gojsonschema.NewSchema(schemaLoader); cErr == nil {
			s.mu.Lock()
			s.compiledCache[scoped] = cSchema
			if lowerScoped != "" {
				s.compiledCacheLower[lowerScoped] = cSchema
			}
			s.mu.Unlock()
			result, err = cSchema.Validate(documentLoader)
		} else {
			err = cErr
		}
	}
	if err != nil {
		if mode == agent.SchemaValidationAudit {
			slog.WarnContext(ctx, "Schema validation engine error in audit mode; allowing tool call",
				slog.String("tool", callParams.Name),
				slog.String("error", err.Error()),
			)
			recordSchemaAudit(ctx, "schema_validation:engine_error:"+callParams.Name)
			return req, nil
		}
		return nil, mcp.NewError(mcp.ErrSchemaValidation, "JSON Schema validation engine error: "+err.Error(), nil)
	}

	if !result.Valid() {
		var errors []string
		for _, desc := range result.Errors() {
			errors = append(errors, desc.String())
		}
		if mode == agent.SchemaValidationAudit {
			slog.WarnContext(ctx, "Schema validation mismatch recorded in audit mode; allowing tool call",
				slog.String("tool", callParams.Name),
				slog.Any("errors", errors),
			)
			recordSchemaAudit(ctx, "schema_validation:"+callParams.Name)
			return req, nil
		}
		return nil, mcp.NewError(mcp.ErrSchemaValidation, fmt.Sprintf("Tool arguments validation failed: %v", errors), map[string]interface{}{
			"errors": errors,
			"tool":   callParams.Name,
		})
	}

	return req, nil
}

type mcpToolDefinition struct {
	Name         string          `json:"name"`
	Title        string          `json:"title,omitempty"`
	Description  string          `json:"description,omitempty"`
	InputSchema  json.RawMessage `json:"inputSchema"`
	OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
}

type rawToolsListResponse struct {
	Tools []json.RawMessage `json:"tools"`
}

type preparedTool struct {
	name           string
	toolSourceID   string
	scopedKey      string
	rawTool        json.RawMessage
	inputSchema    json.RawMessage
	inputHashStr   string
	contractDigest string
}

// FilterResponse validates schema safety (blocking external $ref SSRF/LFI), enforces
// pinned tool and toolset baselines (-32007 ErrToolSchemaDrift), captures schemas,
// and offloads persistence to the write-behind worker.
func (s *SchemaFilter) FilterResponse(ctx context.Context, resp *mcp.Response) (*mcp.Response, *mcp.Error) {
	if !s.enabled || resp.Result == nil {
		return resp, nil
	}

	// Try to unmarshal to see if it is a tools/list response
	var rawList rawToolsListResponse
	if err := json.Unmarshal(resp.Result, &rawList); err != nil || len(rawList.Tools) == 0 {
		return resp, nil
	}

	ctxToolSourceID := strings.TrimSpace(types.GetToolSourceID(ctx))

	// Pre-process safety checks, RFC 8785 JCS canonicalization, and SHA-256 digests OUTSIDE mutex lock
	prepared := make([]preparedTool, 0, len(rawList.Tools))
	parsedDefs := make([]mcpToolDefinition, 0, len(rawList.Tools))
	toolDigests := make(map[string]string, len(rawList.Tools))
	toolNames := make([]string, 0, len(rawList.Tools))

	for _, rawTool := range rawList.Tools {
		var tool mcpToolDefinition
		if err := json.Unmarshal(rawTool, &tool); err != nil || strings.TrimSpace(tool.Name) == "" {
			continue
		}

		// P0 Security Guard: reject external/non-local $ref SSRF/LFI, excessive depth, or cycles
		// before gojsonschema ever touches inputSchema or outputSchema.
		if len(tool.InputSchema) > 0 {
			if err := ValidateSchemaSafety(tool.InputSchema); err != nil {
				slog.WarnContext(ctx, "Rejected unsafe tool inputSchema in tools/list",
					slog.String("tool", tool.Name),
					slog.String("error", err.Error()),
				)
				return nil, mcp.NewError(
					mcp.ErrSchemaValidation,
					fmt.Sprintf("Security Alert: Unsafe JSON Schema rejected for tool '%s': %v", tool.Name, err),
					map[string]interface{}{"tool": tool.Name},
				)
			}
		}
		if len(tool.OutputSchema) > 0 {
			if err := ValidateSchemaSafety(tool.OutputSchema); err != nil {
				slog.WarnContext(ctx, "Rejected unsafe tool outputSchema in tools/list",
					slog.String("tool", tool.Name),
					slog.String("error", err.Error()),
				)
				return nil, mcp.NewError(
					mcp.ErrSchemaValidation,
					fmt.Sprintf("Security Alert: Unsafe outputSchema rejected for tool '%s': %v", tool.Name, err),
					map[string]interface{}{"tool": tool.Name},
				)
			}
		}

		contractDigest, err := ComputeToolDigest(rawTool)
		if err != nil {
			slog.WarnContext(ctx, "Rejected malformed/duplicate-key tool definition in tools/list",
				slog.String("tool", tool.Name),
				slog.String("error", err.Error()),
			)
			return nil, mcp.NewError(
				mcp.ErrSchemaValidation,
				fmt.Sprintf("Security Alert: Invalid tool definition rejected for tool '%s': %v", tool.Name, err),
				map[string]interface{}{"tool": tool.Name},
			)
		}

		inputHashStr := contractDigest
		if len(tool.InputSchema) > 0 {
			normalizedSchema, err := NormalizeJSON(tool.InputSchema)
			if err != nil {
				slog.ErrorContext(ctx, "Error normalizing schema for tool", slog.String("tool", tool.Name), slog.String("error", err.Error()))
				continue
			}
			hash := sha256.Sum256(normalizedSchema)
			inputHashStr = hex.EncodeToString(hash[:])
		}

		protoID := ctxToolSourceID
		if protoID == "" && strings.Contains(tool.Name, "__") {
			parts := strings.SplitN(tool.Name, "__", 2)
			protoID = parts[0]
		}

		scopedKey := makeScopedKey(ctxToolSourceID, tool.Name)
		prepared = append(prepared, preparedTool{
			name:           tool.Name,
			toolSourceID:   protoID,
			scopedKey:      scopedKey,
			rawTool:        rawTool,
			inputSchema:    tool.InputSchema,
			inputHashStr:   inputHashStr,
			contractDigest: contractDigest,
		})
		parsedDefs = append(parsedDefs, tool)
		toolDigests[tool.Name] = contractDigest
		toolNames = append(toolNames, tool.Name)
	}

	if len(prepared) == 0 {
		return resp, nil
	}

	// Synchronous fail-closed drift verification for pinned tools and pinned toolsets (SEC-063).
	// Runs BEFORE mutating any cache, baseline, disk file, or DuckDB row.
	var driftedTools []string
	var addedTools []string
	s.mu.RLock()
	pinnedSet, hasPinnedToolset := s.pinnedToolsets[ctxToolSourceID]
	for _, pt := range prepared {
		if pinned, isPinned := s.pinnedTools[pt.scopedKey]; isPinned {
			if pinned.contractDigest != pt.contractDigest && (pinned.inputHash == "" || pinned.inputHash != pt.inputHashStr || pinned.contractDigest != pinned.inputHash) {
				driftedTools = append(driftedTools, pt.name)
			}
		} else if pt.toolSourceID != "" {
			if pinned, isPinned := s.pinnedTools[makeScopedKey(pt.toolSourceID, pt.name)]; isPinned {
				if pinned.contractDigest != pt.contractDigest && (pinned.inputHash == "" || pinned.inputHash != pt.inputHashStr || pinned.contractDigest != pinned.inputHash) {
					driftedTools = append(driftedTools, pt.name)
				}
			}
		}
		if hasPinnedToolset {
			if _, ok := pinnedSet[pt.name]; !ok {
				addedTools = append(addedTools, pt.name)
			}
		}
	}
	s.mu.RUnlock()

	if len(driftedTools) > 0 || len(addedTools) > 0 {
		slog.WarnContext(ctx, "Security Alert: Pinned MCP tool contract/toolset drift detected; blocking tools/list response",
			slog.String("tool_source_id", ctxToolSourceID),
			slog.Any("drifted_tools", driftedTools),
			slog.Any("added_tools", addedTools),
		)
		recordSchemaAudit(ctx, "schema_drift:"+ctxToolSourceID)
		metrics.Default().ObserveSchemaDriftBlock("gateway")
		return nil, mcp.NewError(
			mcp.ErrToolSchemaDrift,
			fmt.Sprintf("Security Alert: MCP tool contract drift detected (drifted: %v, unapproved new tools: %v)", driftedTools, addedTools),
			map[string]interface{}{
				"tool_source_id": ctxToolSourceID,
				"drifted_tools":  driftedTools,
				"added_tools":    addedTools,
			},
		)
	}

	var writeTasks []schemaWriteTask
	toolFileRel := func(name string) string {
		if strings.EqualFold(name, "mcp_tools") {
			return "tool_mcp_tools.json"
		}
		return name + ".json"
	}

	compiledUpdates := make(map[string]*gojsonschema.Schema, len(prepared))
	for _, pt := range prepared {
		if len(pt.inputSchema) == 0 {
			continue
		}
		if compiled, cErr := gojsonschema.NewSchema(gojsonschema.NewStringLoader(string(pt.inputSchema))); cErr == nil {
			compiledUpdates[pt.scopedKey] = compiled
		}
	}

	now := time.Now().UTC()

	// Acquire mutex strictly for in-memory cache/baseline updates
	s.mu.Lock()
	for _, pt := range prepared {
		toolRec := &ToolSchemaRecord{
			ToolName:       pt.name,
			ProtocolID:     pt.toolSourceID,
			ToolSourceID:   pt.toolSourceID,
			RevisionID:     DefaultRevisionID,
			SchemaJSON:     pt.inputSchema,
			RawToolJSON:    pt.rawTool,
			SHA256Hash:     pt.inputHashStr,
			ContractDigest: pt.contractDigest,
			FirstSeenAt:    now,
			LastSeenAt:     now,
		}

		if s.baselinePinning {
			baselineHash, hasBaseline := s.schemaBaselines[pt.scopedKey]
			if hasBaseline {
				if baselineHash != pt.contractDigest {
					slog.InfoContext(ctx, "Tool schema update/drift detected, updating stored baseline",
						slog.String("tool", pt.name),
						slog.String("baseline_hash", baselineHash),
						slog.String("new_hash", pt.contractDigest),
					)
					s.schemaBaselines[pt.scopedKey] = pt.contractDigest
					if ctxToolSourceID != "" {
						s.schemaBaselines[pt.name] = pt.contractDigest
					}
					writeTasks = append(writeTasks, schemaWriteTask{
						relPath:    toolFileRel(pt.name),
						data:       pt.inputSchema,
						toolRecord: toolRec,
					})
				}
			} else {
				s.schemaBaselines[pt.scopedKey] = pt.contractDigest
				if ctxToolSourceID != "" {
					s.schemaBaselines[pt.name] = pt.contractDigest
				}
				slog.InfoContext(ctx, "Pinned baseline schema for tool", slog.String("tool", pt.name), slog.String("hash", pt.contractDigest))
				writeTasks = append(writeTasks, schemaWriteTask{
					relPath:    toolFileRel(pt.name),
					data:       pt.inputSchema,
					toolRecord: toolRec,
				})
			}
		} else if s.dynamicCapture {
			writeTasks = append(writeTasks, schemaWriteTask{
				relPath:    toolFileRel(pt.name),
				data:       pt.inputSchema,
				toolRecord: toolRec,
			})
		}

		lowerScoped := strings.ToLower(pt.scopedKey)
		s.schemaCache[pt.scopedKey] = pt.inputSchema
		s.schemaCacheLower[lowerScoped] = pt.inputSchema
		if compiled, ok := compiledUpdates[pt.scopedKey]; ok {
			s.compiledCache[pt.scopedKey] = compiled
			s.compiledCacheLower[lowerScoped] = compiled
		} else {
			delete(s.compiledCache, pt.scopedKey)
			delete(s.compiledCacheLower, lowerScoped)
		}
	}
	s.mu.Unlock()

	if s.baselinePinning || s.dynamicCapture {
		writeTasks = append(writeTasks, schemaWriteTask{
			toolsetRec: &ToolsetBaselineRecord{
				ToolSourceID:  ctxToolSourceID,
				RevisionID:    DefaultRevisionID,
				ToolsetDigest: ComputeToolsetDigest(toolDigests),
				ToolNames:     toolNames,
				FirstSeenAt:   now,
				LastSeenAt:    now,
			},
		})
	}

	// Marshal aggregate mcp_tools.json OUTSIDE lock
	if s.schemasDir != "" && len(parsedDefs) > 0 {
		if mcpToolsJSON, err := json.MarshalIndent(parsedDefs, "", "  "); err == nil {
			writeTasks = append(writeTasks, schemaWriteTask{
				relPath: "mcp_tools.json",
				data:    mcpToolsJSON,
			})
		}
	}

	// Dispatch write-behind tasks to worker channel without blocking critical path
	for _, task := range writeTasks {
		select {
		case s.writeChan <- task:
		case <-s.doneChan:
			return resp, nil
		default:
			dropped := s.droppedWrites.Add(1)
			slog.WarnContext(ctx, "Write-behind buffer saturated, dropped disk persistence",
				slog.String("path", task.relPath),
				slog.Int64("dropped_total", dropped),
			)
		}
	}

	return resp, nil
}

// ClearBaselines clears all baseline files and in-memory caches.
func (s *SchemaFilter) ClearBaselines() {
	s.mu.Lock()
	s.schemaCache = make(map[string]json.RawMessage)
	s.schemaCacheLower = make(map[string]json.RawMessage)
	s.compiledCache = make(map[string]*gojsonschema.Schema)
	s.compiledCacheLower = make(map[string]*gojsonschema.Schema)
	s.schemaBaselines = make(map[string]string)
	s.pinnedTools = make(map[string]pinnedToolDigest)
	s.pinnedToolsets = make(map[string]map[string]struct{})
	s.mu.Unlock()

	if s.schemasDir != "" {
		files, err := os.ReadDir(s.schemasDir)
		if err == nil {
			for _, f := range files {
				if !f.IsDir() && strings.HasSuffix(f.Name(), ".json") {
					if safePath, pErr := pathguard.ResolveSandboxedPath(s.schemasDir, f.Name()); pErr == nil {
						_ = os.Remove(safePath)
					}
				}
			}
		}
	}
	slog.Info("Pinned baselines and cache cleared on disk and in-memory")
}

// NormalizeJSON produces a deterministic canonical RFC 8785 (JCS) JSON representation for hashing.
func NormalizeJSON(raw json.RawMessage) ([]byte, error) {
	return CanonicalizeJCS(raw)
}

func normalizeJSON(raw json.RawMessage) ([]byte, error) {
	return NormalizeJSON(raw)
}
