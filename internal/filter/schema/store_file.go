package schema

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/pathguard"
)

// QuarantinedToolEntry records a drifted or newly-introduced tool held in quarantine until approved.
type QuarantinedToolEntry struct {
	ToolName       string          `json:"tool_name"`
	Reason         string          `json:"reason"` // "contract_mutated" or "new_tool_unapproved"
	ExpectedDigest string          `json:"expected_digest,omitempty"`
	ActualDigest   string          `json:"actual_digest"`
	RawToolJSON    json.RawMessage `json:"raw_tool_json,omitempty"`
	DetectedAt     time.Time       `json:"detected_at"`
}

// FileBaselineDocument is the atomic 0600 JSON document stored per inline StdioProxy target
// under $FARADAI_WIRE_HOME/schemas/stdio-proxy/<target_id>.json.
type FileBaselineDocument struct {
	TargetID         string                      `json:"target_id"`
	Command          string                      `json:"command,omitempty"`
	Args             []string                    `json:"args,omitempty"`
	ToolsetDigest    string                      `json:"toolset_digest"`
	IsPinned         bool                        `json:"is_pinned"`
	FirstSeenAt      time.Time                   `json:"first_seen_at"`
	ApprovedAt       *time.Time                  `json:"approved_at,omitempty"`
	UpdatedAt        time.Time                   `json:"updated_at"`
	Tools            map[string]ToolSchemaRecord `json:"tools"`
	QuarantinedTools []QuarantinedToolEntry      `json:"quarantined_tools,omitempty"`
}

// ComputeStdioTargetID returns a deterministic, pathguard-safe identifier
// `stdio_<sha256(canonical_cmd + "\x00" + args)[:12]>` for an inline StdioProxy command+args pair.
func ComputeStdioTargetID(cmd string, args []string) string {
	cleanCmd := strings.TrimSpace(cmd)
	if cleanCmd != "" {
		cleanCmd = filepath.Clean(cleanCmd)
	}
	h := sha256.New()
	_, _ = h.Write([]byte(cleanCmd))
	for _, a := range args {
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(a))
	}
	sum := hex.EncodeToString(h.Sum(nil))
	return "stdio_" + sum[:12]
}

type cachedBaselineEntry struct {
	doc     *FileBaselineDocument
	modTime time.Time
	size    int64
}

// FileBaselineStore implements lock-free, atomic 0600 JSON file persistence for inline StdioProxy
// baselines so standalone stdio proxies never contend with a running daemon's DuckDB lock.
// A stat-validated in-memory cache avoids disk JSON parsing on unchanged tools/call hot paths.
type FileBaselineStore struct {
	dir   string
	mu    sync.Mutex
	cache map[string]cachedBaselineEntry
}

var (
	_ Store       = (*FileBaselineStore)(nil)
	_ ScopedStore = (*FileBaselineStore)(nil)
)

// NewFileBaselineStore creates a lock-free per-target JSON baseline store rooted at dir.
func NewFileBaselineStore(dir string) (*FileBaselineStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("file baseline store directory is required")
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve baseline store dir: %w", err)
	}
	if err := os.MkdirAll(absDir, 0o700); err != nil {
		return nil, fmt.Errorf("create baseline store dir: %w", err)
	}
	return &FileBaselineStore{
		dir:   absDir,
		cache: make(map[string]cachedBaselineEntry),
	}, nil
}

// Dir returns the absolute directory backing this store.
func (s *FileBaselineStore) Dir() string {
	return s.dir
}

func (s *FileBaselineStore) targetFilePath(targetID string) (string, error) {
	id := strings.TrimSpace(targetID)
	if id == "" {
		id = "default"
	}
	if err := pathguard.ValidateSafeIdentifier(id); err != nil {
		return "", fmt.Errorf("invalid target_id %q: %w", id, err)
	}
	return pathguard.ResolveSandboxedPath(s.dir, id+".json")
}

func cloneBaselineDoc(src *FileBaselineDocument) *FileBaselineDocument {
	if src == nil {
		return nil
	}
	cp := *src
	cp.Args = append([]string(nil), src.Args...)
	if src.ApprovedAt != nil {
		t := *src.ApprovedAt
		cp.ApprovedAt = &t
	}
	cp.Tools = make(map[string]ToolSchemaRecord, len(src.Tools))
	for k, v := range src.Tools {
		cp.Tools[k] = v
	}
	if len(src.QuarantinedTools) > 0 {
		cp.QuarantinedTools = append([]QuarantinedToolEntry(nil), src.QuarantinedTools...)
	}
	return &cp
}

func (s *FileBaselineStore) loadDocLocked(targetID string) (*FileBaselineDocument, error) {
	p, err := s.targetFilePath(targetID)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(p)
	if err != nil {
		delete(s.cache, p)
		if os.IsNotExist(err) {
			return nil, ErrSchemaNotFound
		}
		return nil, fmt.Errorf("stat baseline file %s: %w", p, err)
	}
	if cached, ok := s.cache[p]; ok && cached.size == info.Size() && cached.modTime.Equal(info.ModTime()) {
		return cloneBaselineDoc(cached.doc), nil
	}
	data, err := os.ReadFile(p)
	if err != nil {
		delete(s.cache, p)
		if os.IsNotExist(err) {
			return nil, ErrSchemaNotFound
		}
		return nil, fmt.Errorf("read baseline file %s: %w", p, err)
	}
	var doc FileBaselineDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse baseline file %s: %w", p, err)
	}
	if doc.Tools == nil {
		doc.Tools = make(map[string]ToolSchemaRecord)
	}
	if s.cache != nil {
		s.cache[p] = cachedBaselineEntry{
			doc:     cloneBaselineDoc(&doc),
			modTime: info.ModTime(),
			size:    info.Size(),
		}
	}
	return &doc, nil
}

func (s *FileBaselineStore) saveDocLocked(doc *FileBaselineDocument) error {
	p, err := s.targetFilePath(doc.TargetID)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return fmt.Errorf("ensure baseline dir: %w", err)
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal baseline document: %w", err)
	}
	tmp, err := os.CreateTemp(s.dir, ".baseline-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp baseline file: %w", err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("chmod temp baseline file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write temp baseline file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync temp baseline file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp baseline file: %w", err)
	}
	if err := os.Rename(tmpName, p); err != nil {
		return fmt.Errorf("atomic rename baseline file: %w", err)
	}
	committed = true
	if info, statErr := os.Stat(p); statErr == nil && s.cache != nil {
		s.cache[p] = cachedBaselineEntry{
			doc:     cloneBaselineDoc(doc),
			modTime: info.ModTime(),
			size:    info.Size(),
		}
	} else {
		delete(s.cache, p)
	}
	return nil
}

// LoadTarget loads the full baseline document for targetID, or returns ErrSchemaNotFound.
func (s *FileBaselineStore) LoadTarget(_ context.Context, targetID string) (*FileBaselineDocument, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadDocLocked(targetID)
}

// PinTargetTools atomically saves and pins a clean set of tools for targetID (scan-before-pin).
func (s *FileBaselineStore) PinTargetTools(_ context.Context, targetID, cmd string, args []string, rawTools []map[string]interface{}) (*FileBaselineDocument, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	doc, err := s.loadDocLocked(targetID)
	if err != nil && err != ErrSchemaNotFound {
		return nil, err
	}
	if doc == nil {
		doc = &FileBaselineDocument{
			TargetID:    targetID,
			Command:     cmd,
			Args:        append([]string(nil), args...),
			FirstSeenAt: now,
			Tools:       make(map[string]ToolSchemaRecord, len(rawTools)),
		}
	}

	toolDigests := make(map[string]string, len(rawTools))
	toolsMap := make(map[string]ToolSchemaRecord, len(rawTools))
	for _, rt := range rawTools {
		name, _ := rt["name"].(string)
		if strings.TrimSpace(name) == "" {
			continue
		}
		rawBytes, mErr := json.Marshal(rt)
		if mErr != nil {
			return nil, fmt.Errorf("marshal tool %q: %w", name, mErr)
		}
		digest, dErr := ComputeToolDigest(json.RawMessage(rawBytes))
		if dErr != nil {
			return nil, fmt.Errorf("compute digest for tool %q: %w", name, dErr)
		}
		var schemaJSON json.RawMessage
		if inSchema, ok := rt["inputSchema"]; ok && inSchema != nil {
			if sb, err := json.Marshal(inSchema); err == nil {
				schemaJSON = json.RawMessage(sb)
			}
		}
		firstSeen := now
		if prev, exists := doc.Tools[name]; exists && !prev.FirstSeenAt.IsZero() {
			firstSeen = prev.FirstSeenAt
		}
		toolsMap[name] = ToolSchemaRecord{
			ToolSourceID:   targetID,
			ProtocolID:     targetID,
			RevisionID:     DefaultRevisionID,
			ToolName:       name,
			SHA256Hash:     digest,
			ContractDigest: digest,
			SchemaJSON:     schemaJSON,
			RawToolJSON:    json.RawMessage(rawBytes),
			FirstSeenAt:    firstSeen,
			LastSeenAt:     now,
			IsPinned:       true,
		}
		toolDigests[name] = digest
	}

	toolsetDigest := ComputeToolsetDigest(toolDigests)

	doc.Command = cmd
	doc.Args = append([]string(nil), args...)
	doc.ToolsetDigest = toolsetDigest
	doc.IsPinned = true
	doc.ApprovedAt = &now
	doc.UpdatedAt = now
	doc.Tools = toolsMap
	doc.QuarantinedTools = nil

	if err := s.saveDocLocked(doc); err != nil {
		return nil, err
	}
	return doc, nil
}

// RecordQuarantine persists drifted or newly added tools into QuarantinedTools without modifying
// the pinned baseline tools or toolset digest.
func (s *FileBaselineStore) RecordQuarantine(_ context.Context, targetID string, entries []QuarantinedToolEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	doc, err := s.loadDocLocked(targetID)
	if err != nil {
		return err
	}
	byName := make(map[string]QuarantinedToolEntry, len(doc.QuarantinedTools)+len(entries))
	for _, existing := range doc.QuarantinedTools {
		byName[existing.ToolName] = existing
	}
	for _, e := range entries {
		if e.DetectedAt.IsZero() {
			e.DetectedAt = time.Now().UTC()
		}
		byName[e.ToolName] = e
	}
	merged := make([]QuarantinedToolEntry, 0, len(byName))
	for _, e := range byName {
		merged = append(merged, e)
	}
	sort.Slice(merged, func(i, j int) bool { return merged[i].ToolName < merged[j].ToolName })
	doc.QuarantinedTools = merged
	doc.UpdatedAt = time.Now().UTC()
	return s.saveDocLocked(doc)
}

// ApproveBaseline promotes all quarantined tools for targetID into the pinned baseline,
// recomputes ToolsetDigest, and clears QuarantinedTools.
func (s *FileBaselineStore) ApproveBaseline(_ context.Context, targetID string) (*FileBaselineDocument, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	doc, err := s.loadDocLocked(targetID)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	for _, q := range doc.QuarantinedTools {
		firstSeen := now
		if prev, ok := doc.Tools[q.ToolName]; ok && !prev.FirstSeenAt.IsZero() {
			firstSeen = prev.FirstSeenAt
		}
		var schemaJSON json.RawMessage
		if len(q.RawToolJSON) > 0 {
			var parsed map[string]interface{}
			if err := json.Unmarshal(q.RawToolJSON, &parsed); err == nil {
				if inSchema, ok := parsed["inputSchema"]; ok && inSchema != nil {
					if sb, err := json.Marshal(inSchema); err == nil {
						schemaJSON = json.RawMessage(sb)
					}
				}
			}
		}
		doc.Tools[q.ToolName] = ToolSchemaRecord{
			ToolSourceID:   targetID,
			ProtocolID:     targetID,
			RevisionID:     DefaultRevisionID,
			ToolName:       q.ToolName,
			SHA256Hash:     q.ActualDigest,
			ContractDigest: q.ActualDigest,
			SchemaJSON:     schemaJSON,
			RawToolJSON:    q.RawToolJSON,
			FirstSeenAt:    firstSeen,
			LastSeenAt:     now,
			IsPinned:       true,
		}
	}

	toolDigests := make(map[string]string, len(doc.Tools))
	for _, rec := range doc.Tools {
		d := rec.ContractDigest
		if d == "" {
			d = rec.SHA256Hash
		}
		toolDigests[rec.ToolName] = d
	}
	doc.ToolsetDigest = ComputeToolsetDigest(toolDigests)

	doc.IsPinned = true
	doc.ApprovedAt = &now
	doc.UpdatedAt = now
	doc.QuarantinedTools = nil

	if err := s.saveDocLocked(doc); err != nil {
		return nil, err
	}
	return doc, nil
}

// ListTargets lists all persisted stdio-proxy baseline documents sorted by TargetID.
func (s *FileBaselineStore) ListTargets(_ context.Context) ([]FileBaselineDocument, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var docs []FileBaselineDocument
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		doc, err := s.loadDocLocked(id)
		if err != nil {
			continue
		}
		docs = append(docs, *doc)
	}
	sort.Slice(docs, func(i, j int) bool { return docs[i].TargetID < docs[j].TargetID })
	return docs, nil
}

// ResetTarget removes the persisted baseline file for targetID.
func (s *FileBaselineStore) ResetTarget(_ context.Context, targetID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.targetFilePath(targetID)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	delete(s.cache, p)
	return nil
}

// --- schema.Store & schema.ScopedStore interface implementation ---

func (s *FileBaselineStore) Migrate(context.Context) error { return nil }

func (s *FileBaselineStore) Close() error { return nil }

func (s *FileBaselineStore) SaveSchema(ctx context.Context, record *ToolSchemaRecord) error {
	if record == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	targetID := strings.TrimSpace(record.ToolSourceID)
	if targetID == "" {
		targetID = strings.TrimSpace(record.ProtocolID)
	}
	if targetID == "" {
		targetID = "default"
	}
	doc, err := s.loadDocLocked(targetID)
	if err != nil && err != ErrSchemaNotFound {
		return err
	}
	now := time.Now().UTC()
	if doc == nil {
		doc = &FileBaselineDocument{
			TargetID:    targetID,
			FirstSeenAt: now,
			Tools:       make(map[string]ToolSchemaRecord),
		}
	}
	rec := *record
	if rec.FirstSeenAt.IsZero() {
		rec.FirstSeenAt = now
	}
	if rec.LastSeenAt.IsZero() {
		rec.LastSeenAt = now
	}
	doc.Tools[rec.ToolName] = rec
	doc.UpdatedAt = now
	return s.saveDocLocked(doc)
}

func (s *FileBaselineStore) GetSchema(ctx context.Context, toolName string) (*ToolSchemaRecord, error) {
	return s.GetScopedSchema(ctx, "", "", toolName)
}

func (s *FileBaselineStore) GetScopedSchema(ctx context.Context, toolSourceID, _ string, toolName string) (*ToolSchemaRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if strings.TrimSpace(toolSourceID) != "" {
		doc, err := s.loadDocLocked(toolSourceID)
		if err != nil {
			return nil, err
		}
		if rec, ok := doc.Tools[toolName]; ok {
			cp := rec
			return &cp, nil
		}
		return nil, ErrSchemaNotFound
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, ErrSchemaNotFound
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		doc, err := s.loadDocLocked(strings.TrimSuffix(entry.Name(), ".json"))
		if err != nil {
			continue
		}
		if rec, ok := doc.Tools[toolName]; ok {
			cp := rec
			return &cp, nil
		}
	}
	return nil, ErrSchemaNotFound
}

func (s *FileBaselineStore) ListSchemas(ctx context.Context) ([]ToolSchemaRecord, error) {
	docs, err := s.ListTargets(ctx)
	if err != nil {
		return nil, err
	}
	var all []ToolSchemaRecord
	for _, doc := range docs {
		for _, rec := range doc.Tools {
			all = append(all, rec)
		}
	}
	return all, nil
}

func (s *FileBaselineStore) PinSchema(ctx context.Context, toolName string, pinned bool) error {
	return s.PinScopedSchema(ctx, "", "", toolName, pinned)
}

func (s *FileBaselineStore) PinScopedSchema(_ context.Context, toolSourceID, _ string, toolName string, pinned bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	targetID := strings.TrimSpace(toolSourceID)
	if targetID == "" {
		targetID = "default"
	}
	doc, err := s.loadDocLocked(targetID)
	if err != nil {
		return err
	}
	rec, ok := doc.Tools[toolName]
	if !ok {
		return ErrSchemaNotFound
	}
	rec.IsPinned = pinned
	doc.Tools[toolName] = rec
	doc.UpdatedAt = time.Now().UTC()
	return s.saveDocLocked(doc)
}

func (s *FileBaselineStore) DeleteAll(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil
	}
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".json") {
			_ = os.Remove(filepath.Join(s.dir, entry.Name()))
		}
	}
	return nil
}

func (s *FileBaselineStore) SaveToolsetBaseline(_ context.Context, record *ToolsetBaselineRecord) error {
	if record == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	targetID := strings.TrimSpace(record.ToolSourceID)
	if targetID == "" {
		targetID = "default"
	}
	doc, err := s.loadDocLocked(targetID)
	if err != nil && err != ErrSchemaNotFound {
		return err
	}
	now := time.Now().UTC()
	if doc == nil {
		doc = &FileBaselineDocument{
			TargetID:    targetID,
			FirstSeenAt: now,
			Tools:       make(map[string]ToolSchemaRecord),
		}
	}
	doc.ToolsetDigest = record.ToolsetDigest
	doc.IsPinned = record.IsPinned
	doc.UpdatedAt = now
	return s.saveDocLocked(doc)
}

func (s *FileBaselineStore) GetToolsetBaseline(_ context.Context, toolSourceID, revisionID string) (*ToolsetBaselineRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	doc, err := s.loadDocLocked(toolSourceID)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(doc.Tools))
	for k := range doc.Tools {
		names = append(names, k)
	}
	sort.Strings(names)
	return &ToolsetBaselineRecord{
		ToolSourceID:  doc.TargetID,
		RevisionID:    revisionID,
		ToolsetDigest: doc.ToolsetDigest,
		ToolNames:     names,
		IsPinned:      doc.IsPinned,
		FirstSeenAt:   doc.FirstSeenAt,
		LastSeenAt:    doc.UpdatedAt,
	}, nil
}

func (s *FileBaselineStore) ListToolsetBaselines(ctx context.Context) ([]ToolsetBaselineRecord, error) {
	docs, err := s.ListTargets(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ToolsetBaselineRecord, 0, len(docs))
	for _, doc := range docs {
		names := make([]string, 0, len(doc.Tools))
		for k := range doc.Tools {
			names = append(names, k)
		}
		sort.Strings(names)
		out = append(out, ToolsetBaselineRecord{
			ToolSourceID:  doc.TargetID,
			ToolsetDigest: doc.ToolsetDigest,
			ToolNames:     names,
			IsPinned:      doc.IsPinned,
			FirstSeenAt:   doc.FirstSeenAt,
			LastSeenAt:    doc.UpdatedAt,
		})
	}
	return out, nil
}

func (s *FileBaselineStore) PinToolsetBaseline(_ context.Context, toolSourceID, _ string, pinned bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	doc, err := s.loadDocLocked(toolSourceID)
	if err != nil {
		return err
	}
	doc.IsPinned = pinned
	doc.UpdatedAt = time.Now().UTC()
	return s.saveDocLocked(doc)
}
