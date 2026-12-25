package protocol

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
)

const (
	// maxPEMRedactedLines caps unterminated PEM block masking so a lone BEGIN line
	// cannot permanently silence all subsequent diagnostics.
	maxPEMRedactedLines = 200
	minLiteralSecretLen = 6
)

var (
	rePEMBegin = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	rePEMEnd   = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY-----`)

	reBearerToken = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{8,}`)
	reKnownPrefix = regexp.MustCompile(`\b(?:faw_live_[A-Za-z0-9_\-]{6,}|sk-[A-Za-z0-9_\-]{10,}|ghp_[A-Za-z0-9]{10,}|gho_[A-Za-z0-9]{10,}|xoxb-[A-Za-z0-9\-]{10,}|AKIA[0-9A-Z]{16})\b`)
	reKeyValue    = regexp.MustCompile(`(?i)\b(token|secret|password|passwd|api[_-]?key|access[_-]?token|auth[_-]?token)\s*([=:])\s*([^\s"',;}{]{6,})`)
	reURLUserinfo = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.\-]*://)([^/\s:@]*:[^/\s@]+@)`)
)

func isSensitiveEnvKeyName(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	for _, needle := range []string{
		"TOKEN", "SECRET", "KEY", "PASS", "AUTH", "CREDENTIAL",
		"POSTGRES_URL", "DATABASE_URL", "REDIS_URL", "MONGO_URI",
	} {
		if strings.Contains(upper, needle) {
			return true
		}
	}
	return false
}

// ExtractSensitiveEnvLiterals collects concrete secret values (length >= 6) from KEY=VALUE
// environment entries, including password components of URL values, sorted longest-first
// to avoid partial masking collisions.
func ExtractSensitiveEnvLiterals(env []string) []string {
	if len(env) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(env))
	add := func(s string) {
		s = strings.TrimSpace(s)
		if len(s) >= minLiteralSecretLen {
			seen[s] = struct{}{}
		}
	}

	for _, entry := range env {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if isSensitiveEnvKeyName(k) {
			add(v)
		}
		if strings.Contains(v, "://") {
			if u, err := url.Parse(v); err == nil && u.User != nil {
				if pw, hasPW := u.User.Password(); hasPW {
					add(pw)
				}
			}
		}
	}

	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

// LineRedactor applies stateful, thread-safe 3-layer secret redaction across log lines:
//  1. Multi-line PEM private key block state machine (bounded by maxPEMRedactedLines).
//  2. Exact literal masking of sensitive env values extracted from protocol configuration.
//  3. Pattern masking for Bearer tokens, known key prefixes, key=value assignments, and URL userinfo.
type LineRedactor struct {
	mu                sync.Mutex
	literals          []string
	inPEMBlock        bool
	pemLinesRemaining int
}

// NewLineRedactor constructs a LineRedactor pre-seeded with sensitive literal values extracted from env.
func NewLineRedactor(env []string) *LineRedactor {
	return &LineRedactor{
		literals: ExtractSensitiveEnvLiterals(env),
	}
}

// RedactLine redacts secrets from a single log line safely across concurrent callers.
func (r *LineRedactor) RedactLine(line string) string {
	if line == "" {
		return ""
	}
	if r == nil {
		return redactStateless(line)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.inPEMBlock {
		if rePEMEnd.MatchString(line) {
			r.inPEMBlock = false
			r.pemLinesRemaining = 0
			return "[REDACTED_PEM_END]"
		}
		r.pemLinesRemaining--
		if r.pemLinesRemaining <= 0 {
			r.inPEMBlock = false
		}
		return "[REDACTED_PEM_BODY]"
	}

	if rePEMBegin.MatchString(line) {
		if !rePEMEnd.MatchString(line) {
			r.inPEMBlock = true
			r.pemLinesRemaining = maxPEMRedactedLines
		}
		return "[REDACTED_PEM_KEY]"
	}

	out := line
	for _, lit := range r.literals {
		if strings.Contains(out, lit) {
			out = strings.ReplaceAll(out, lit, "[REDACTED]")
		}
	}
	return redactStateless(out)
}

func redactStateless(s string) string {
	s = reURLUserinfo.ReplaceAllString(s, "${1}[REDACTED]@")
	s = reBearerToken.ReplaceAllString(s, "Bearer [REDACTED]")
	s = reKnownPrefix.ReplaceAllString(s, "[REDACTED]")
	s = reKeyValue.ReplaceAllString(s, "${1}${2}[REDACTED]")
	return s
}

// RedactText redacts multi-line text using a fresh LineRedactor seeded with optional literal values.
func RedactText(text string, env []string) string {
	if text == "" {
		return ""
	}
	r := NewLineRedactor(env)
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		lines[i] = r.RedactLine(l)
	}
	return strings.Join(lines, "\n")
}
