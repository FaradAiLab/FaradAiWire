package dlp

import (
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/FaradAiLab/FaradAiWire/internal/metrics"
)

// ValidatorCategory classifies a Rule Validator in the API and Web Console.
const (
	ValidatorCategoryCore        = "core"
	ValidatorCategoryRegionalPII = "regional_pii"
)

// ValidatorMeta describes a registered pure-Go deterministic Rule Validator.
type ValidatorMeta struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Category    string `json:"category"`
	Description string `json:"description"`
}

// MatchValidator reports whether a candidate regex match passes deterministic verification.
type MatchValidator func(match string) bool

type validatorEntry struct {
	meta ValidatorMeta
	fn   MatchValidator
}

// ContextWindowRunes defines the ±N rune proximity window checked by Context-Window Rule Guard.
const ContextWindowRunes = 50

// MinSecretEntropy is the minimum Shannon entropy (bits/char) accepted by entropy_placeholder.
const MinSecretEntropy = 3.2

// maxJWTBytes bounds Base64/JSON work inside ValidateJWTStructure to prevent DoS on broad custom regexes.
const maxJWTBytes = 16 * 1024

var placeholderSubstrings = []string{
	"your_",
	"example",
	"changeme",
	"placeholder",
	"dummy",
	"test_key",
	"xxxx",
	"replace_me",
	"insert_",
	"sample_",
}

// ibanLengths encodes official ISO 13616 IBAN lengths for 86+ countries/territories.
var ibanLengths = map[string]int{
	"AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28,
	"BA": 20, "BE": 16, "BG": 22, "BH": 22, "BI": 27,
	"BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28,
	"CZ": 24, "DE": 22, "DJ": 27, "DK": 18, "DO": 28,
	"EE": 20, "EG": 29, "ES": 24, "FI": 18, "FO": 18,
	"FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18,
	"GR": 27, "GT": 28, "HR": 21, "HU": 28, "IE": 22,
	"IL": 23, "IQ": 23, "IS": 26, "IT": 27, "JO": 30,
	"KW": 30, "KZ": 20, "LB": 28, "LC": 32, "LI": 21,
	"LT": 20, "LU": 20, "LV": 21, "LY": 25, "MC": 27,
	"MD": 24, "ME": 22, "MK": 19, "MR": 27, "MT": 31,
	"MU": 30, "NL": 18, "NO": 15, "PK": 24, "PL": 28,
	"PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22,
	"RU": 33, "SA": 24, "SC": 31, "SD": 18, "SE": 24,
	"SI": 19, "SK": 24, "SM": 27, "SO": 23, "ST": 25,
	"SV": 28, "TL": 23, "TN": 24, "TR": 26, "UA": 29,
	"VA": 22, "VG": 24, "XK": 20,
}

var validatorRegistry = map[string]validatorEntry{
	// 8 Core Global Validators
	"luhn": {
		meta: ValidatorMeta{
			ID:          "luhn",
			Label:       "Luhn Checksum (Payment Cards / SIN)",
			Category:    ValidatorCategoryCore,
			Description: "Verifies Mod-10 Luhn check digit after stripping spaces and hyphens (13–19 digits).",
		},
		fn: ValidateLuhn,
	},
	"iban_mod97": {
		meta: ValidatorMeta{
			ID:          "iban_mod97",
			Label:       "IBAN ISO 13616 Mod-97 (85+ Countries)",
			Category:    ValidatorCategoryCore,
			Description: "Checks official country IBAN length and ISO 13616 Mod-97-10 remainder == 1.",
		},
		fn: ValidateIBANMod97,
	},
	"shell_cmd_substitution": {
		meta: ValidatorMeta{
			ID:          "shell_cmd_substitution",
			Label:       "Shell Command Substitution",
			Category:    ValidatorCategoryCore,
			Description: "Distinguishes executable backtick/subshell command substitutions from Markdown inline code identifiers.",
		},
		fn: ValidateShellCmdSubstitution,
	},
	"tr_tckn": {
		meta: ValidatorMeta{
			ID:          "tr_tckn",
			Label:       "Turkey TCKN (Kimlik No)",
			Category:    ValidatorCategoryCore,
			Description: "Validates 11-digit Turkish National ID (non-zero lead, 10th/11th digit Mod-10, even 11th digit).",
		},
		fn: ValidateTRTCKN,
	},
	"tr_vkn": {
		meta: ValidatorMeta{
			ID:          "tr_vkn",
			Label:       "Turkey VKN (Vergi Kimlik No)",
			Category:    ValidatorCategoryCore,
			Description: "Validates 10-digit Turkish Corporate Tax ID weighted Mod-10 checksum (pair with context keywords).",
		},
		fn: ValidateTRVKN,
	},
	"qa_qid": {
		meta: ValidatorMeta{
			ID:          "qa_qid",
			Label:       "Qatar National ID (QID)",
			Category:    ValidatorCategoryCore,
			Description: "Validates 11-digit Qatari ID century prefix ([23]) and ISO 3166-1 numeric country code range.",
		},
		fn: ValidateQAQID,
	},
	"us_ssn": {
		meta: ValidatorMeta{
			ID:          "us_ssn",
			Label:       "US Social Security Number (SSN)",
			Category:    ValidatorCategoryCore,
			Description: "Rejects invalid SSN area (000, 666, 900–999), group (00), serial (0000), and known fake numbers.",
		},
		fn: ValidateUSSSN,
	},
	"jwt_structure": {
		meta: ValidatorMeta{
			ID:          "jwt_structure",
			Label:       "JWT Structure & Header Check",
			Category:    ValidatorCategoryCore,
			Description: "Base64URL-decodes JWT header and payload, verifying valid JSON objects and non-empty header alg.",
		},
		fn: ValidateJWTStructure,
	},
	"entropy_placeholder": {
		meta: ValidatorMeta{
			ID:          "entropy_placeholder",
			Label:       "Shannon Entropy & Placeholder Filter",
			Category:    ValidatorCategoryCore,
			Description: "Requires Shannon entropy >= 3.2 bits/char and rejects documentation placeholders or repeated tokens.",
		},
		fn: ValidateEntropyPlaceholder,
	},

	// 8 Common Global Regional PII Validators
	"br_cpf": {
		meta: ValidatorMeta{
			ID:          "br_cpf",
			Label:       "Brazil CPF",
			Category:    ValidatorCategoryRegionalPII,
			Description: "Validates 11-digit Brazilian CPF dual Mod-11 check digits and rejects repeated-digit values.",
		},
		fn: ValidateBRCPF,
	},
	"in_aadhaar_verhoeff": {
		meta: ValidatorMeta{
			ID:          "in_aadhaar_verhoeff",
			Label:       "India Aadhaar (Verhoeff)",
			Category:    ValidatorCategoryRegionalPII,
			Description: "Validates 12-digit Indian Aadhaar ([2–9] lead) using the Verhoeff dihedral checksum.",
		},
		fn: ValidateINAadhaarVerhoeff,
	},
	"uk_nhs_mod11": {
		meta: ValidatorMeta{
			ID:          "uk_nhs_mod11",
			Label:       "UK NHS Number (Mod-11)",
			Category:    ValidatorCategoryRegionalPII,
			Description: "Validates 10-digit UK NHS Number weighted Mod-11 check digit.",
		},
		fn: ValidateUKNHSMod11,
	},
	"de_steuer_id": {
		meta: ValidatorMeta{
			ID:          "de_steuer_id",
			Label:       "Germany Steuer-ID (ISO 7064)",
			Category:    ValidatorCategoryRegionalPII,
			Description: "Validates 11-digit German Tax ID digit-frequency rule and ISO 7064 Mod 11,10 check digit.",
		},
		fn: ValidateDESteuerID,
	},
	"es_dni_nie": {
		meta: ValidatorMeta{
			ID:          "es_dni_nie",
			Label:       "Spain DNI / NIE (Mod-23)",
			Category:    ValidatorCategoryRegionalPII,
			Description: "Validates Spanish DNI and NIE (X/Y/Z prefix) Mod-23 control letter.",
		},
		fn: ValidateESDNINIE,
	},
	"it_codice_fiscale": {
		meta: ValidatorMeta{
			ID:          "it_codice_fiscale",
			Label:       "Italy Codice Fiscale",
			Category:    ValidatorCategoryRegionalPII,
			Description: "Validates 16-character Italian Codice Fiscale format and Mod-26 check character.",
		},
		fn: ValidateITCodiceFiscale,
	},
	"fr_insee": {
		meta: ValidatorMeta{
			ID:          "fr_insee",
			Label:       "France NIR / INSEE (Mod-97)",
			Category:    ValidatorCategoryRegionalPII,
			Description: "Validates 15-character French INSEE number (including Corsica 2A/2B) Mod-97 key.",
		},
		fn: ValidateFRINSEE,
	},
	"au_tfn": {
		meta: ValidatorMeta{
			ID:          "au_tfn",
			Label:       "Australia TFN (Mod-11)",
			Category:    ValidatorCategoryRegionalPII,
			Description: "Validates 9-digit Australian Tax File Number weighted Mod-11 checksum.",
		},
		fn: ValidateAUTFN,
	},
}

// LookupValidator resolves a validator ID (case-insensitive, trimmed) from ValidatorRegistry.
func LookupValidator(id string) (MatchValidator, ValidatorMeta, bool) {
	norm := strings.ToLower(strings.TrimSpace(id))
	if norm == "" {
		return nil, ValidatorMeta{}, false
	}
	entry, ok := validatorRegistry[norm]
	if !ok {
		return nil, ValidatorMeta{}, false
	}
	return entry.fn, entry.meta, true
}

// ListValidators returns all registered validators ordered deterministically
// (core global validators first, then regional PII validators, each sorted by ID).
func ListValidators() []ValidatorMeta {
	out := make([]ValidatorMeta, 0, len(validatorRegistry))
	for _, entry := range validatorRegistry {
		out = append(out, entry.meta)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return out[i].Category == ValidatorCategoryCore
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// resolveCompiledValidator resolves an optional validator ID for runtime compilation.
// Unknown non-empty IDs log a warning and fail closed (returning nil MatchValidator so the regex still enforces).
func resolveCompiledValidator(ruleName, rawValidator string) (string, MatchValidator) {
	norm := strings.ToLower(strings.TrimSpace(rawValidator))
	if norm == "" {
		return "", nil
	}
	fn, _, ok := LookupValidator(norm)
	if !ok {
		metrics.Default().IncDLPUnknownValidatorFallback()
		slog.Warn("Unknown DLP rule validator; failing closed without validator",
			slog.String("rule", ruleName),
			slog.String("validator", rawValidator),
		)
		return norm, nil
	}
	return norm, fn
}

// HasContextKeyword reports whether at least one keyword matches either the enclosing fieldKey
// or a ±ContextWindowRunes UTF-8 rune window around text[start:end] (including the match itself).
// An empty keywords slice always returns true.
func HasContextKeyword(text string, start, end int, keywords []string, fieldKey string) bool {
	if len(keywords) == 0 {
		return true
	}
	lower := make([]string, 0, len(keywords))
	for _, kw := range keywords {
		if k := strings.ToLower(strings.TrimSpace(kw)); k != "" {
			lower = append(lower, k)
		}
	}
	return hasContextKeywordLower(text, start, end, lower, fieldKey)
}

func hasContextKeywordLower(text string, start, end int, lowerKeywords []string, fieldKey string) bool {
	if len(lowerKeywords) == 0 {
		return true
	}

	if fieldKey != "" {
		keyLower := strings.ToLower(fieldKey)
		for _, k := range lowerKeywords {
			if strings.Contains(keyLower, k) {
				return true
			}
		}
	}

	if start < 0 {
		start = 0
	}
	if end > len(text) {
		end = len(text)
	}
	if start > end {
		start = end
	}

	winStart := stepRunesBackward(text, start, ContextWindowRunes)
	winEnd := stepRunesForward(text, end, ContextWindowRunes)
	windowLower := strings.ToLower(text[winStart:winEnd])

	for _, k := range lowerKeywords {
		if strings.Contains(windowLower, k) {
			return true
		}
	}
	return false
}

func stepRunesBackward(s string, pos, count int) int {
	for i := 0; i < count && pos > 0; i++ {
		_, size := utf8.DecodeLastRuneInString(s[:pos])
		pos -= size
	}
	return pos
}

func stepRunesForward(s string, pos, count int) int {
	for i := 0; i < count && pos < len(s); i++ {
		_, size := utf8.DecodeRuneInString(s[pos:])
		pos += size
	}
	return pos
}

// ShannonEntropy computes Shannon entropy in bits per byte/character for s.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	length := float64(len(s))
	entropy := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / length
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// IsPlaceholderSecret reports whether s resembles a common documentation placeholder or low-diversity string.
func IsPlaceholderSecret(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return true
	}
	lower := strings.ToLower(trimmed)
	for _, sub := range placeholderSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	var seen [5]rune
	count := 0
	for _, r := range lower {
		found := false
		for i := 0; i < count; i++ {
			if seen[i] == r {
				found = true
				break
			}
		}
		if found {
			continue
		}
		if count == 4 {
			return false
		}
		seen[count] = r
		count++
	}
	return true
}

func stripSeparators(s string, allowedSep func(byte) bool) (string, bool) {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if allowedSep(c) {
			continue
		}
		b.WriteByte(c)
	}
	return b.String(), b.Len() > 0
}

func isSpaceOrHyphen(c byte) bool {
	return c == ' ' || c == '-' || c == '\t'
}

func isSpaceHyphenOrDot(c byte) bool {
	return c == ' ' || c == '-' || c == '.' || c == '\t'
}

func allASCIIDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func allSameByte(s string) bool {
	for i := 1; i < len(s); i++ {
		if s[i] != s[0] {
			return false
		}
	}
	return len(s) > 0
}

// ValidateLuhn validates a numeric string (payment card or SIN) using the Mod-10 Luhn algorithm.
func ValidateLuhn(match string) bool {
	digits, ok := stripSeparators(strings.TrimSpace(match), isSpaceOrHyphen)
	if !ok || len(digits) < 13 || len(digits) > 19 || !allASCIIDigits(digits) || allSameByte(digits) {
		return false
	}
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		n := int(digits[i] - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}

// ValidateIBANMod97 validates an IBAN against ISO 13616 country lengths and Mod-97-10.
func ValidateIBANMod97(match string) bool {
	clean, ok := stripSeparators(strings.TrimSpace(match), isSpaceOrHyphen)
	if !ok || len(clean) < 15 || len(clean) > 34 {
		return false
	}
	upper := strings.ToUpper(clean)
	country := upper[:2]
	expectedLen, known := ibanLengths[country]
	if !known || len(upper) != expectedLen {
		return false
	}
	if upper[2] < '0' || upper[2] > '9' || upper[3] < '0' || upper[3] > '9' {
		return false
	}
	// Streaming Mod-97 over rearranged string (upper[4:] + upper[:4]).
	rem := 0
	feed := func(c byte) bool {
		switch {
		case c >= '0' && c <= '9':
			rem = (rem*10 + int(c-'0')) % 97
			return true
		case c >= 'A' && c <= 'Z':
			val := int(c-'A') + 10
			rem = (rem*100 + val) % 97
			return true
		default:
			return false
		}
	}
	for i := 4; i < len(upper); i++ {
		if !feed(upper[i]) {
			return false
		}
	}
	for i := 0; i < 4; i++ {
		if !feed(upper[i]) {
			return false
		}
	}
	return rem == 1
}

// ValidateTRTCKN validates an 11-digit Turkish National Identity Number (TCKN).
func ValidateTRTCKN(match string) bool {
	s := strings.TrimSpace(match)
	if len(s) != 11 || !allASCIIDigits(s) || s[0] == '0' {
		return false
	}
	var d [11]int
	for i := 0; i < 11; i++ {
		d[i] = int(s[i] - '0')
	}
	if d[10]%2 != 0 {
		return false
	}
	oddSum := d[0] + d[2] + d[4] + d[6] + d[8]
	evenSum := d[1] + d[3] + d[5] + d[7]
	d10 := ((oddSum*7-evenSum)%10 + 10) % 10
	if d10 != d[9] {
		return false
	}
	total := 0
	for i := 0; i < 10; i++ {
		total += d[i]
	}
	return total%10 == d[10]
}

var zeroArgShellCommands = map[string]struct{}{
	"whoami": {}, "uname": {}, "printenv": {}, "hostname": {}, "ifconfig": {}, "pwd": {},
}

var multiTokenShellCommands = map[string]struct{}{
	"sh": {}, "bash": {}, "zsh": {}, "dash": {}, "ksh": {},
	"cmd": {}, "cmd.exe": {}, "powershell": {}, "powershell.exe": {},
	"curl": {}, "wget": {}, "nc": {}, "ncat": {}, "socat": {},
	"cat": {}, "head": {}, "tail": {}, "grep": {}, "awk": {}, "sed": {},
	"find": {}, "xargs": {}, "rm": {}, "cp": {}, "mv": {}, "chmod": {},
	"chown": {}, "kill": {}, "pkill": {}, "ls": {}, "ps": {}, "id": {},
	"whoami": {}, "uname": {}, "hostname": {}, "env": {}, "printenv": {},
	"base64": {}, "openssl": {}, "python": {}, "python2": {}, "python3": {},
	"perl": {}, "ruby": {}, "node": {}, "php": {}, "dig": {}, "nslookup": {}, "ping": {},
	"sudo": {}, "su": {}, "ssh": {}, "scp": {}, "eval": {}, "exec": {},
	"tar": {}, "dd": {}, "tee": {}, "echo": {}, "source": {},
}

func isPathPrefixedExecutable(tok string) bool {
	if strings.HasPrefix(tok, "./") || strings.HasPrefix(tok, "../") {
		return len(tok) > 2
	}
	return strings.HasPrefix(tok, "/bin/") ||
		strings.HasPrefix(tok, "/usr/bin/") ||
		strings.HasPrefix(tok, "/sbin/") ||
		strings.HasPrefix(tok, "/usr/sbin/")
}

// nextShellToken returns the first whitespace-delimited token and the remaining suffix
// without allocating a slice like strings.Fields.
func nextShellToken(s string) (tok, rest string) {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	s = s[i:]
	if s == "" {
		return "", ""
	}
	j := 0
	for j < len(s) && s[j] != ' ' && s[j] != '\t' {
		j++
	}
	return s[:j], s[j:]
}

func isEnvAssignment(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := tok[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func stripLeadingEnvAndEscape(s string) (first, rest string) {
	rem := s
	for {
		tok, next := nextShellToken(rem)
		if tok == "" {
			return "", ""
		}
		if isEnvAssignment(tok) {
			rem = next
			continue
		}
		if len(tok) > 1 && tok[0] == '\\' {
			tok = tok[1:]
		}
		return tok, next
	}
}

var pipeSinkShellCommands = map[string]struct{}{
	"sh": {}, "bash": {}, "zsh": {}, "dash": {}, "ksh": {},
	"python": {}, "python2": {}, "python3": {}, "perl": {}, "ruby": {},
	"node": {}, "php": {}, "eval": {}, "exec": {}, "xargs": {},
	"tee": {}, "nc": {}, "ncat": {}, "socat": {}, "base64": {},
	"openssl": {}, "env": {}, "cat": {}, "grep": {}, "awk": {}, "sed": {},
}

func isRecognizedShellSegment(seg string, allowPipeSink bool) bool {
	first, rest := stripLeadingEnvAndEscape(strings.TrimSpace(seg))
	if first == "" {
		return false
	}
	if isPathPrefixedExecutable(first) {
		return true
	}
	base := first
	if idx := strings.LastIndexByte(base, '/'); idx >= 0 {
		base = base[idx+1:]
	}
	lower := strings.ToLower(base)
	second, _ := nextShellToken(rest)
	if second == "" {
		if _, ok := zeroArgShellCommands[lower]; ok {
			return true
		}
		if allowPipeSink {
			_, ok := pipeSinkShellCommands[lower]
			return ok
		}
		return false
	}
	_, ok := multiTokenShellCommands[lower]
	return ok
}

func hasShellRedirection(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '>' && c != '<' {
			continue
		}
		// Ignore arrows (->, =>) and comparison operators (<=, >=).
		if c == '>' && i > 0 && (s[i-1] == '-' || s[i-1] == '=') {
			continue
		}
		if i+1 < len(s) && s[i+1] == '=' {
			continue
		}
		// Ignore type-parameter generics like Array<string> or Record<string, number>.
		if c == '<' && i > 0 && isIdentChar(s[i-1]) {
			if closeIdx := strings.IndexByte(s[i+1:], '>'); closeIdx >= 0 {
				inside := s[i+1 : i+1+closeIdx]
				if !strings.ContainsAny(inside, "/\\;|") {
					i = i + 1 + closeIdx
					continue
				}
			}
		}
		return true
	}
	return false
}

func isIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

// ValidateShellCmdSubstitution filters candidate command-substitution matches so Markdown
// inline identifiers (e.g., `y_test`, `tier_data`, `zero_division`, bare `id`, `Array<string>`)
// are ignored while real subshells and backtick command executions trigger enforcement.
func ValidateShellCmdSubstitution(match string) bool {
	if strings.HasPrefix(match, "$(") && strings.HasSuffix(match, ")") {
		return strings.TrimSpace(match[2:len(match)-1]) != ""
	}
	if len(match) < 4 || match[0] != '`' || match[len(match)-1] != '`' {
		return false
	}
	inner := match[1 : len(match)-1]
	if strings.ContainsAny(inner, "\r\n") {
		return false
	}
	trimmed := strings.TrimSpace(inner)
	if trimmed == "" {
		return false
	}
	if strings.ContainsRune(trimmed, ';') ||
		strings.Contains(trimmed, "&&") ||
		strings.Contains(trimmed, "||") ||
		strings.Contains(trimmed, "$(") {
		return true
	}
	if strings.ContainsRune(trimmed, '|') {
		rem := trimmed
		idx := 0
		for {
			seg, after, found := strings.Cut(rem, "|")
			if isRecognizedShellSegment(seg, idx > 0) {
				return true
			}
			if !found {
				break
			}
			rem = after
			idx++
		}
		return false
	}
	if hasShellRedirection(trimmed) {
		return true
	}
	return isRecognizedShellSegment(trimmed, false)
}

// ValidateTRVKN validates a 10-digit Turkish Corporate Tax Identification Number (VKN).
func ValidateTRVKN(match string) bool {
	s := strings.TrimSpace(match)
	if len(s) != 10 || !allASCIIDigits(s) || allSameByte(s) {
		return false
	}
	sum := 0
	for i := 0; i < 9; i++ {
		di := int(s[i] - '0')
		v1 := (di + 9 - i) % 10
		v2 := (v1 * (1 << (9 - i))) % 9
		if v1 != 0 && v2 == 0 {
			v2 = 9
		}
		sum += v2
	}
	check := (10 - (sum % 10)) % 10
	return check == int(s[9]-'0')
}

// ValidateQAQID validates an 11-digit Qatar National Identity Number (QID).
func ValidateQAQID(match string) bool {
	s := strings.TrimSpace(match)
	if len(s) != 11 || !allASCIIDigits(s) {
		return false
	}
	if s[0] != '2' && s[0] != '3' {
		return false
	}
	if allSameByte(s[6:]) {
		return false
	}
	isoCode, err := strconv.Atoi(s[3:6])
	if err != nil || isoCode < 4 || isoCode > 894 {
		return false
	}
	return true
}

// ValidateUSSSN performs structural US Social Security Number verification.
func ValidateUSSSN(match string) bool {
	digits, ok := stripSeparators(strings.TrimSpace(match), isSpaceOrHyphen)
	if !ok || len(digits) != 9 || !allASCIIDigits(digits) {
		return false
	}
	if digits == "078051120" || digits == "219099999" {
		return false
	}
	area := digits[:3]
	group := digits[3:5]
	serial := digits[5:]
	if area == "000" || area == "666" || area[0] == '9' {
		return false
	}
	if group == "00" || serial == "0000" {
		return false
	}
	return true
}

// ValidateJWTStructure confirms a candidate token has Base64URL-encoded JSON header/payload
// objects with a non-empty string "alg" claim in the header.
func ValidateJWTStructure(match string) bool {
	trimmed := strings.TrimSpace(match)
	if len(trimmed) == 0 || len(trimmed) > maxJWTBytes {
		return false
	}
	parts := strings.Split(trimmed, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return false
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	payBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var hdr map[string]any
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return false
	}
	alg, ok := hdr["alg"].(string)
	if !ok || strings.TrimSpace(alg) == "" {
		return false
	}
	var pay map[string]any
	if err := json.Unmarshal(payBytes, &pay); err != nil {
		return false
	}
	return len(pay) > 0
}

// ValidateEntropyPlaceholder checks Shannon entropy >= MinSecretEntropy and rejects placeholders.
func ValidateEntropyPlaceholder(match string) bool {
	if IsPlaceholderSecret(match) {
		return false
	}
	return ShannonEntropy(match) >= MinSecretEntropy
}

// ValidateBRCPF validates an 11-digit Brazilian CPF number using dual Mod-11 check digits.
func ValidateBRCPF(match string) bool {
	digits, ok := stripSeparators(strings.TrimSpace(match), isSpaceHyphenOrDot)
	if !ok || len(digits) != 11 || !allASCIIDigits(digits) || allSameByte(digits) {
		return false
	}
	sum1 := 0
	for i := 0; i < 9; i++ {
		sum1 += int(digits[i]-'0') * (10 - i)
	}
	d1 := (sum1 * 10) % 11
	if d1 == 10 {
		d1 = 0
	}
	if d1 != int(digits[9]-'0') {
		return false
	}
	sum2 := 0
	for i := 0; i < 10; i++ {
		sum2 += int(digits[i]-'0') * (11 - i)
	}
	d2 := (sum2 * 10) % 11
	if d2 == 10 {
		d2 = 0
	}
	return d2 == int(digits[10]-'0')
}

var verhoeffD = [10][10]int{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
	{1, 2, 3, 4, 0, 6, 7, 8, 9, 5},
	{2, 3, 4, 0, 1, 7, 8, 9, 5, 6},
	{3, 4, 0, 1, 2, 8, 9, 5, 6, 7},
	{4, 0, 1, 2, 3, 9, 5, 6, 7, 8},
	{5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
	{6, 5, 9, 8, 7, 1, 0, 4, 3, 2},
	{7, 6, 5, 9, 8, 2, 1, 0, 4, 3},
	{8, 7, 6, 5, 9, 3, 2, 1, 0, 4},
	{9, 8, 7, 6, 5, 4, 3, 2, 1, 0},
}

var verhoeffP = [8][10]int{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
	{1, 5, 7, 6, 2, 8, 3, 0, 9, 4},
	{5, 8, 0, 3, 7, 9, 6, 1, 4, 2},
	{8, 9, 1, 6, 0, 4, 3, 5, 2, 7},
	{9, 4, 5, 3, 1, 2, 6, 8, 7, 0},
	{4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
	{2, 7, 9, 3, 8, 0, 6, 4, 1, 5},
	{7, 0, 4, 6, 9, 1, 3, 2, 5, 8},
}

// ValidateINAadhaarVerhoeff validates a 12-digit Indian Aadhaar number using the Verhoeff checksum.
func ValidateINAadhaarVerhoeff(match string) bool {
	digits, ok := stripSeparators(strings.TrimSpace(match), isSpaceOrHyphen)
	if !ok || len(digits) != 12 || !allASCIIDigits(digits) || digits[0] < '2' || allSameByte(digits) {
		return false
	}
	c := 0
	for i := 0; i < len(digits); i++ {
		digit := int(digits[len(digits)-1-i] - '0')
		c = verhoeffD[c][verhoeffP[i%8][digit]]
	}
	return c == 0
}

// ValidateUKNHSMod11 validates a 10-digit UK NHS Number using weighted Mod-11.
func ValidateUKNHSMod11(match string) bool {
	digits, ok := stripSeparators(strings.TrimSpace(match), isSpaceOrHyphen)
	if !ok || len(digits) != 10 || !allASCIIDigits(digits) {
		return false
	}
	sum := 0
	for i := 0; i < 9; i++ {
		sum += int(digits[i]-'0') * (10 - i)
	}
	check := 11 - (sum % 11)
	if check == 11 {
		check = 0
	}
	if check == 10 {
		return false
	}
	return check == int(digits[9]-'0')
}

// ValidateDESteuerID validates an 11-digit German Tax Identification Number (ISO 7064 Mod 11,10).
func ValidateDESteuerID(match string) bool {
	digits, ok := stripSeparators(strings.TrimSpace(match), isSpaceOrHyphen)
	if !ok || len(digits) != 11 || !allASCIIDigits(digits) || digits[0] == '0' {
		return false
	}
	var counts [10]int
	for i := 0; i < 10; i++ {
		counts[digits[i]-'0']++
	}
	multiCount := 0
	for _, c := range counts {
		if c == 2 || c == 3 {
			multiCount++
		} else if c > 3 {
			return false
		}
	}
	if multiCount != 1 {
		return false
	}
	product := 10
	for i := 0; i < 10; i++ {
		sum := (int(digits[i]-'0') + product) % 10
		if sum == 0 {
			sum = 10
		}
		product = (2 * sum) % 11
	}
	check := 11 - product
	if check == 10 {
		check = 0
	}
	return check == int(digits[10]-'0')
}

const esControlLetters = "TRWAGMYFPDXBNJZSQVHLCKE"

// ValidateESDNINIE validates Spanish DNI and NIE identifiers using Mod-23 control letters.
func ValidateESDNINIE(match string) bool {
	clean, ok := stripSeparators(strings.TrimSpace(match), isSpaceOrHyphen)
	if !ok || len(clean) != 9 {
		return false
	}
	upper := strings.ToUpper(clean)
	numStr := upper[:8]
	switch upper[0] {
	case 'X':
		numStr = "0" + upper[1:8]
	case 'Y':
		numStr = "1" + upper[1:8]
	case 'Z':
		numStr = "2" + upper[1:8]
	}
	if !allASCIIDigits(numStr) {
		return false
	}
	n, err := strconv.Atoi(numStr)
	if err != nil {
		return false
	}
	return esControlLetters[n%23] == upper[8]
}

var cfOddMap = map[byte]int{
	'0': 1, '1': 0, '2': 5, '3': 7, '4': 9, '5': 13, '6': 15, '7': 17, '8': 19, '9': 21,
	'A': 1, 'B': 0, 'C': 5, 'D': 7, 'E': 9, 'F': 13, 'G': 15, 'H': 17, 'I': 19, 'J': 21,
	'K': 2, 'L': 4, 'M': 18, 'N': 20, 'O': 11, 'P': 3, 'Q': 6, 'R': 8, 'S': 12, 'T': 14,
	'U': 16, 'V': 10, 'W': 22, 'X': 25, 'Y': 24, 'Z': 23,
}

func isCFDigitOrOmocodia(c byte) bool {
	if c >= '0' && c <= '9' {
		return true
	}
	switch c {
	case 'L', 'M', 'N', 'P', 'Q', 'R', 'S', 'T', 'U', 'V':
		return true
	default:
		return false
	}
}

func isUpperAlpha(c byte) bool {
	return c >= 'A' && c <= 'Z'
}

// ValidateITCodiceFiscale validates a 16-character Italian Codice Fiscale.
func ValidateITCodiceFiscale(match string) bool {
	clean, ok := stripSeparators(strings.TrimSpace(match), isSpaceOrHyphen)
	if !ok || len(clean) != 16 {
		return false
	}
	s := strings.ToUpper(clean)
	for i := 0; i < 6; i++ {
		if !isUpperAlpha(s[i]) {
			return false
		}
	}
	if !isCFDigitOrOmocodia(s[6]) || !isCFDigitOrOmocodia(s[7]) || !isUpperAlpha(s[8]) ||
		!isCFDigitOrOmocodia(s[9]) || !isCFDigitOrOmocodia(s[10]) || !isUpperAlpha(s[11]) ||
		!isCFDigitOrOmocodia(s[12]) || !isCFDigitOrOmocodia(s[13]) || !isCFDigitOrOmocodia(s[14]) ||
		!isUpperAlpha(s[15]) {
		return false
	}
	sum := 0
	for i := 0; i < 15; i++ {
		c := s[i]
		if i%2 == 0 {
			// 1-indexed odd position
			val, found := cfOddMap[c]
			if !found {
				return false
			}
			sum += val
		} else {
			// 1-indexed even position
			if c >= '0' && c <= '9' {
				sum += int(c - '0')
			} else if c >= 'A' && c <= 'Z' {
				sum += int(c - 'A')
			} else {
				return false
			}
		}
	}
	return byte('A'+(sum%26)) == s[15]
}

// ValidateFRINSEE validates a 15-character French NIR/INSEE number (including Corsica 2A/2B).
func ValidateFRINSEE(match string) bool {
	clean, ok := stripSeparators(strings.TrimSpace(match), isSpaceOrHyphen)
	if !ok || len(clean) != 15 {
		return false
	}
	s := strings.ToUpper(clean)
	if s[0] != '1' && s[0] != '2' {
		return false
	}
	month, err := strconv.Atoi(s[3:5])
	if err != nil || !((month >= 1 && month <= 12) || month == 20) {
		return false
	}
	base := s[:13]
	switch base[5:7] {
	case "2A":
		base = base[:5] + "19" + base[7:]
	case "2B":
		base = base[:5] + "18" + base[7:]
	}
	if !allASCIIDigits(base) || !allASCIIDigits(s[13:15]) {
		return false
	}
	num, err := strconv.ParseUint(base, 10, 64)
	if err != nil {
		return false
	}
	key, err := strconv.Atoi(s[13:15])
	if err != nil {
		return false
	}
	return int(97-(num%97)) == key
}

var auTFNWeights = [9]int{1, 4, 3, 7, 5, 8, 6, 9, 10}

// ValidateAUTFN validates a 9-digit Australian Tax File Number using weighted Mod-11.
func ValidateAUTFN(match string) bool {
	digits, ok := stripSeparators(strings.TrimSpace(match), isSpaceOrHyphen)
	if !ok || len(digits) != 9 || !allASCIIDigits(digits) || allSameByte(digits) {
		return false
	}
	sum := 0
	for i := 0; i < 9; i++ {
		sum += int(digits[i]-'0') * auTFNWeights[i]
	}
	return sum%11 == 0
}
