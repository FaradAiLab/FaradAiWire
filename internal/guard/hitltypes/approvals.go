package hitltypes

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"time"
)

// DefaultApprovalTTL is the default expiration window for deferred HITL approvals and minted grants.
const DefaultApprovalTTL = 5 * time.Minute

// NonObjectArgsKey wraps non-object JSON tool arguments inside a map without colliding with user keys.
const NonObjectArgsKey = "$faradaiwire_non_object_args"

// ApprovalStatus represents the lifecycle state of a deferred HITL approval record.
type ApprovalStatus string

const (
	ApprovalStatusPending  ApprovalStatus = "pending"
	ApprovalStatusApproved ApprovalStatus = "approved"
	ApprovalStatusDenied   ApprovalStatus = "denied"
	ApprovalStatusConsumed ApprovalStatus = "consumed"
	ApprovalStatusExpired  ApprovalStatus = "expired"
)

var (
	// ErrApprovalNotFound indicates no deferred approval record exists for the given ID.
	ErrApprovalNotFound = errors.New("deferred approval request not found")

	// ErrApprovalAlreadyResolved indicates the deferred approval record is no longer pending.
	ErrApprovalAlreadyResolved = errors.New("deferred approval request already resolved")

	// ErrApprovalExpired indicates the deferred approval request or grant has expired.
	ErrApprovalExpired = errors.New("deferred approval request expired")

	// ErrApprovalStoreFull indicates the pending deferred approval cache reached its capacity cap.
	ErrApprovalStoreFull = errors.New("deferred approval store capacity reached")
)

// GrantKey binds a deferred approval or single-use grant strictly to session, owner API key,
// agent, tool, and canonical args hash.
type GrantKey struct {
	SessionID     string
	OwnerAPIKeyID string
	AgentName     string
	ToolName      string
	ArgsHash      string
}

// ApprovalRecord stores metadata and lifecycle state for a deferred HITL approval / grant.
// Raw Arguments are kept in memory only for live operator display and are not persisted to DuckDB.
type ApprovalRecord struct {
	ApprovalID        string         `json:"approval_id"`
	SessionID         string         `json:"session_id"`
	OwnerAPIKeyID     string         `json:"owner_api_key_id,omitempty"`
	AgentName         string         `json:"agent_name"`
	ToolName          string         `json:"tool_name"`
	ArgsHash          string         `json:"args_hash"`
	ClientName        string         `json:"client_name,omitempty"`
	ThreatDomain      string         `json:"threat_domain,omitempty"`
	CWE               string         `json:"cwe,omitempty"`
	MatchedRules      []string       `json:"matched_rules,omitempty"`
	MatchedCWEs       []string       `json:"matched_cwes,omitempty"`
	RiskScore         float64        `json:"risk_score"`
	DecisionEngine    string         `json:"decision_engine,omitempty"`
	Arguments         map[string]any `json:"arguments,omitempty"`
	Status            ApprovalStatus `json:"status"`
	CreatedAt         time.Time      `json:"created_at"`
	ExpiresAt         time.Time      `json:"expires_at"`
	ResolvedAt        *time.Time     `json:"resolved_at,omitempty"`
	ResolvedBy        string         `json:"resolved_by,omitempty"`
	ResolutionChannel string         `json:"resolution_channel,omitempty"`
}

// GrantKey extracts the binding tuple for this record.
func (r *ApprovalRecord) GrantKey() GrantKey {
	if r == nil {
		return GrantKey{}
	}
	return GrantKey{
		SessionID:     r.SessionID,
		OwnerAPIKeyID: r.OwnerAPIKeyID,
		AgentName:     r.AgentName,
		ToolName:      r.ToolName,
		ArgsHash:      r.ArgsHash,
	}
}

// Clone returns a deep copy safe to share across goroutines.
func (r *ApprovalRecord) Clone() *ApprovalRecord {
	if r == nil {
		return nil
	}
	cp := *r
	if r.ResolvedAt != nil {
		t := *r.ResolvedAt
		cp.ResolvedAt = &t
	}
	if r.Arguments != nil {
		cp.Arguments = cloneMapAny(r.Arguments)
	}
	if r.MatchedRules != nil {
		cp.MatchedRules = append([]string(nil), r.MatchedRules...)
	}
	if r.MatchedCWEs != nil {
		cp.MatchedCWEs = append([]string(nil), r.MatchedCWEs...)
	}
	return &cp
}

func cloneMapAny(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = cloneAny(v)
	}
	return dst
}

func cloneAny(v any) any {
	switch val := v.(type) {
	case map[string]any:
		return cloneMapAny(val)
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = cloneAny(item)
		}
		return out
	case json.RawMessage:
		cp := make(json.RawMessage, len(val))
		copy(cp, val)
		return cp
	default:
		return val
	}
}

// ApprovalStore defines the persistence contract for deferred HITL approvals and single-use grants.
type ApprovalStore interface {
	GetOrCreatePending(ctx context.Context, req *ApprovalRecord, ttl time.Duration) (record *ApprovalRecord, reused bool, err error)
	ConsumeGrant(ctx context.Context, key GrantKey) (record *ApprovalRecord, consumed bool, err error)
	CheckDenied(ctx context.Context, key GrantKey) (record *ApprovalRecord, denied bool, err error)
	ListPending(ctx context.Context) ([]*ApprovalRecord, error)
	Resolve(ctx context.Context, approvalID string, approved bool, actorID, channel string) (*ApprovalRecord, error)
	Close() error
}

// GenerateApprovalID creates an opaque apr_<24-hex> identifier using crypto/rand.
func GenerateApprovalID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("hitltypes: crypto/rand failed: %v", err))
	}
	return "apr_" + hex.EncodeToString(b[:])
}

// DecodeToolCallArguments parses JSON arguments using json.Decoder with UseNumber() so 64-bit
// integers preserve exact precision before canonical hashing. Non-object JSON arguments are
// wrapped under NonObjectArgsKey to avoid colliding with real object keys.
func DecodeToolCallArguments(raw json.RawMessage) (map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return map[string]any{}, nil
	}
	var parsed any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&parsed); err != nil {
		return map[string]any{NonObjectArgsKey: string(trimmed)}, err
	}
	if obj, ok := parsed.(map[string]any); ok {
		return obj, nil
	}
	return map[string]any{NonObjectArgsKey: parsed}, nil
}

// CanonicalArgsHash computes a deterministic SHA-256 hex digest over canonicalized JSON arguments
// streamed directly into the hasher. It is invariant to object key order and whitespace while
// preserving exact json.Number precision and value/type distinctions.
func CanonicalArgsHash(args map[string]any) (string, error) {
	h := sha256.New()
	if len(args) == 0 {
		_, _ = h.Write([]byte("{}"))
		return hex.EncodeToString(h.Sum(nil)), nil
	}
	if err := writeCanonicalJSON(h, args); err != nil {
		return "", fmt.Errorf("canonicalize args: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeCanonicalJSON(w io.Writer, v any) error {
	switch val := v.(type) {
	case nil:
		_, err := w.Write([]byte("null"))
		return err
	case bool:
		if val {
			_, err := w.Write([]byte("true"))
			return err
		}
		_, err := w.Write([]byte("false"))
		return err
	case string:
		b, err := json.Marshal(val)
		if err != nil {
			return err
		}
		_, err = w.Write(b)
		return err
	case json.Number:
		s := val.String()
		if !json.Valid([]byte(s)) {
			return fmt.Errorf("invalid json.Number %q", s)
		}
		_, err := io.WriteString(w, s)
		return err
	case int:
		_, err := io.WriteString(w, strconv.FormatInt(int64(val), 10))
		return err
	case int8:
		_, err := io.WriteString(w, strconv.FormatInt(int64(val), 10))
		return err
	case int16:
		_, err := io.WriteString(w, strconv.FormatInt(int64(val), 10))
		return err
	case int32:
		_, err := io.WriteString(w, strconv.FormatInt(int64(val), 10))
		return err
	case int64:
		_, err := io.WriteString(w, strconv.FormatInt(val, 10))
		return err
	case uint:
		_, err := io.WriteString(w, strconv.FormatUint(uint64(val), 10))
		return err
	case uint8:
		_, err := io.WriteString(w, strconv.FormatUint(uint64(val), 10))
		return err
	case uint16:
		_, err := io.WriteString(w, strconv.FormatUint(uint64(val), 10))
		return err
	case uint32:
		_, err := io.WriteString(w, strconv.FormatUint(uint64(val), 10))
		return err
	case uint64:
		_, err := io.WriteString(w, strconv.FormatUint(val, 10))
		return err
	case float32, float64:
		b, err := json.Marshal(val)
		if err != nil {
			return err
		}
		_, err = w.Write(b)
		return err
	case json.RawMessage:
		trimmed := bytes.TrimSpace(val)
		if len(trimmed) == 0 {
			_, err := w.Write([]byte("null"))
			return err
		}
		var parsed any
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&parsed); err != nil {
			return err
		}
		return writeCanonicalJSON(w, parsed)
	case map[string]any:
		if _, err := w.Write([]byte("{")); err != nil {
			return err
		}
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for i, k := range keys {
			if i > 0 {
				if _, err := w.Write([]byte(",")); err != nil {
					return err
				}
			}
			kb, err := json.Marshal(k)
			if err != nil {
				return err
			}
			if _, err := w.Write(kb); err != nil {
				return err
			}
			if _, err := w.Write([]byte(":")); err != nil {
				return err
			}
			if err := writeCanonicalJSON(w, val[k]); err != nil {
				return err
			}
		}
		_, err := w.Write([]byte("}"))
		return err
	case []any:
		if _, err := w.Write([]byte("[")); err != nil {
			return err
		}
		for i, item := range val {
			if i > 0 {
				if _, err := w.Write([]byte(",")); err != nil {
					return err
				}
			}
			if err := writeCanonicalJSON(w, item); err != nil {
				return err
			}
		}
		_, err := w.Write([]byte("]"))
		return err
	default:
		// Normalize arbitrary Go structs/maps/slices through JSON round-trip with UseNumber
		// to preserve numeric precision and deterministic key sorting.
		raw, err := json.Marshal(val)
		if err != nil {
			return err
		}
		var parsed any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&parsed); err != nil {
			return err
		}
		return writeCanonicalJSON(w, parsed)
	}
}
