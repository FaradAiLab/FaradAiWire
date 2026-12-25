package schema

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

// ErrDuplicateJSONKey indicates a JSON object contained duplicate property names,
// which is rejected fail-closed during strict RFC 8785 JCS canonicalization.
var ErrDuplicateJSONKey = errors.New("duplicate JSON object key")

// jcsValue represents a parsed JSON AST node preserving exact numeric tokens
// and rejecting duplicate keys prior to RFC 8785 serialization.
type jcsValue struct {
	kind   jcsKind
	strVal string
	numRaw string
	boolV  bool
	arr    []jcsValue
	obj    []jcsMember
}

type jcsKind uint8

const (
	jcsNull jcsKind = iota
	jcsBool
	jcsNumber
	jcsString
	jcsArray
	jcsObject
)

type jcsMember struct {
	key string
	val jcsValue
}

// CanonicalizeJCS produces a deterministic RFC 8785 JSON Canonicalization Scheme (JCS)
// byte representation of raw. It strictly rejects duplicate object keys and trailing tokens,
// disables HTML escaping (<, >, &), preserves exact integer values without float64 precision loss,
// formats floating-point numbers per ECMA-262, and sorts object keys by UTF-16 code units.
func CanonicalizeJCS(raw json.RawMessage) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty JSON payload")
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()

	val, err := decodeJCSValue(dec)
	if err != nil {
		return nil, err
	}

	// Reject trailing tokens after the root value.
	var extra json.Token
	if extra, err = dec.Token(); err != io.EOF {
		if err != nil {
			return nil, fmt.Errorf("trailing JSON syntax error: %w", err)
		}
		return nil, fmt.Errorf("unexpected trailing JSON token: %v", extra)
	}

	var buf bytes.Buffer
	buf.Grow(len(trimmed))
	if err := writeJCSValue(&buf, val); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ComputeToolDigest computes the canonical SHA-256 hex digest over a complete raw MCP Tool JSON object.
func ComputeToolDigest(rawTool json.RawMessage) (string, error) {
	canonical, err := CanonicalizeJCS(rawTool)
	if err != nil {
		return "", fmt.Errorf("canonicalize tool JSON: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// ComputeToolsetDigest computes a deterministic SHA-256 hex digest over a toolset's membership
// and per-tool digests (capturing tool additions, removals, and any per-tool contract mutation).
func ComputeToolsetDigest(toolDigests map[string]string) string {
	names := make([]string, 0, len(toolDigests))
	for name := range toolDigests {
		names = append(names, name)
	}
	sort.Strings(names)

	h := sha256.New()
	for _, name := range names {
		_, _ = fmt.Fprintf(h, "%d:%s=%s\n", len(name), name, toolDigests[name])
	}
	return hex.EncodeToString(h.Sum(nil))
}

func decodeJCSValue(dec *json.Decoder) (jcsValue, error) {
	tok, err := dec.Token()
	if err != nil {
		return jcsValue{}, err
	}
	return decodeJCSFromToken(dec, tok)
}

func decodeJCSFromToken(dec *json.Decoder, tok json.Token) (jcsValue, error) {
	switch v := tok.(type) {
	case nil:
		return jcsValue{kind: jcsNull}, nil
	case bool:
		return jcsValue{kind: jcsBool, boolV: v}, nil
	case json.Number:
		return jcsValue{kind: jcsNumber, numRaw: v.String()}, nil
	case string:
		return jcsValue{kind: jcsString, strVal: v}, nil
	case json.Delim:
		switch v {
		case '[':
			arr := make([]jcsValue, 0)
			for dec.More() {
				elem, err := decodeJCSValue(dec)
				if err != nil {
					return jcsValue{}, err
				}
				arr = append(arr, elem)
			}
			endTok, err := dec.Token()
			if err != nil {
				return jcsValue{}, err
			}
			if d, ok := endTok.(json.Delim); !ok || d != ']' {
				return jcsValue{}, fmt.Errorf("expected ']', got %v", endTok)
			}
			return jcsValue{kind: jcsArray, arr: arr}, nil
		case '{':
			members := make([]jcsMember, 0)
			seen := make(map[string]struct{})
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return jcsValue{}, err
				}
				key, ok := keyTok.(string)
				if !ok {
					return jcsValue{}, fmt.Errorf("expected object key string, got %T", keyTok)
				}
				if _, dup := seen[key]; dup {
					return jcsValue{}, fmt.Errorf("%w: %q", ErrDuplicateJSONKey, key)
				}
				seen[key] = struct{}{}

				val, err := decodeJCSValue(dec)
				if err != nil {
					return jcsValue{}, err
				}
				members = append(members, jcsMember{key: key, val: val})
			}
			endTok, err := dec.Token()
			if err != nil {
				return jcsValue{}, err
			}
			if d, ok := endTok.(json.Delim); !ok || d != '}' {
				return jcsValue{}, fmt.Errorf("expected '}', got %v", endTok)
			}
			return jcsValue{kind: jcsObject, obj: members}, nil
		default:
			return jcsValue{}, fmt.Errorf("unexpected JSON delimiter %q", v)
		}
	default:
		return jcsValue{}, fmt.Errorf("unexpected JSON token %T", tok)
	}
}

func writeJCSValue(buf *bytes.Buffer, v jcsValue) error {
	switch v.kind {
	case jcsNull:
		buf.WriteString("null")
		return nil
	case jcsBool:
		if v.boolV {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case jcsNumber:
		formatted, err := formatJCSNumber(v.numRaw)
		if err != nil {
			return err
		}
		buf.WriteString(formatted)
		return nil
	case jcsString:
		writeJCSString(buf, v.strVal)
		return nil
	case jcsArray:
		buf.WriteByte('[')
		for i, elem := range v.arr {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJCSValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case jcsObject:
		sorted := make([]jcsMember, len(v.obj))
		copy(sorted, v.obj)
		sort.Slice(sorted, func(i, j int) bool {
			return lessUTF16(sorted[i].key, sorted[j].key)
		})
		buf.WriteByte('{')
		for i, m := range sorted {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJCSString(buf, m.key)
			buf.WriteByte(':')
			if err := writeJCSValue(buf, m.val); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	default:
		return fmt.Errorf("unknown JCS value kind: %d", v.kind)
	}
}

// lessUTF16 compares two UTF-8 strings by their UTF-16 code-unit sequence (RFC 8785 §3.2.3).
func lessUTF16(a, b string) bool {
	if a == b {
		return false
	}
	u1 := utf16.Encode([]rune(a))
	u2 := utf16.Encode([]rune(b))
	minLen := len(u1)
	if len(u2) < minLen {
		minLen = len(u2)
	}
	for i := 0; i < minLen; i++ {
		if u1[i] != u2[i] {
			return u1[i] < u2[i]
		}
	}
	return len(u1) < len(u2)
}

// writeJCSString encodes a JSON string strictly per RFC 8785 §3.2.2.2 without HTML escaping.
func writeJCSString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r >= 0 && r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

// formatJCSNumber formats a JSON number canonically per RFC 8785 §3.2.2.3 (ECMA-262)
// while preserving exact decimal representation for integers exceeding IEEE-754 2^53.
func formatJCSNumber(raw string) (string, error) {
	// Fast path for exact integer literals (no decimal point or exponent):
	// preserve full 64-bit / arbitrary integer precision without float64 rounding.
	if !strings.ContainsAny(raw, ".eE") {
		if iv, err := strconv.ParseInt(raw, 10, 64); err == nil {
			if iv == 0 {
				return "0", nil
			}
			return strconv.FormatInt(iv, 10), nil
		}
		if uv, err := strconv.ParseUint(raw, 10, 64); err == nil {
			return strconv.FormatUint(uv, 10), nil
		}
	}

	f, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return "", fmt.Errorf("invalid JSON number %q: %w", raw, err)
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("non-finite JSON number %q", raw)
	}
	if f == 0 {
		return "0", nil
	}

	absF := math.Abs(f)
	if absF >= 1e-6 && absF < 1e21 {
		return strconv.FormatFloat(f, 'f', -1, 64), nil
	}
	// Scientific notation matching ECMA-262: strip leading zeros in exponent (e.g. e+07 -> e+7).
	s := strconv.FormatFloat(f, 'e', -1, 64)
	if idx := strings.IndexByte(s, 'e'); idx >= 0 && idx+2 < len(s) {
		mantissa := s[:idx]
		sign := s[idx+1]
		expDigits := strings.TrimLeft(s[idx+2:], "0")
		if expDigits == "" {
			expDigits = "0"
		}
		return mantissa + "e" + string(sign) + expDigits, nil
	}
	return s, nil
}
