package dlp

import (
	"encoding/json"
	"regexp"
	"testing"
)

func FuzzSanitizeJSONHybrid(f *testing.F) {
	f.Add(`{"tckn":10000000146,"msg":"hello"}`)
	f.Add(`{"a":{"b":"\u0041KIA"}}`)
	f.Add(`{"k1":"v1","k1":"v2"}`)
	f.Add(`"root string 10000000146"`)
	f.Add(`plain text not json`)
	f.Add(`[]`)

	patterns := []CompiledPattern{
		{
			RuleID:      "rule:tr-tckn",
			Name:        "tr_tckn",
			Regex:       regexp.MustCompile(`\b[1-9][0-9]{10}\b`),
			Action:      ActionMask,
			Direction:   DirectionBoth,
			Validator:   "tr_tckn",
			ValidatorFn: ValidateTRTCKN,
		},
		{
			RuleID:    "rule:priv",
			Name:      "priv",
			Regex:     regexp.MustCompile(PrivateKeysRegex),
			Action:    ActionBlock,
			Direction: DirectionBoth,
		},
	}
	for i := range patterns {
		patterns[i].Prepare()
	}

	f.Fuzz(func(t *testing.T, input string) {
		wasValidJSON := json.Valid([]byte(input))
		res, err := SanitizeJSONHybrid(input, patterns, DirectionBoth)
		if err != nil {
			return
		}
		if wasValidJSON && res.Modified && !json.Valid([]byte(res.Output)) {
			t.Fatalf("SanitizeJSONHybrid broke valid JSON:\ninput:  %q\noutput: %q", input, res.Output)
		}
	})
}

func FuzzValidators(f *testing.F) {
	f.Add("10000000146")
	f.Add("TR330006100519786457841326")
	f.Add("4532-0151-1283-0366")
	f.Add("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig")
	f.Add("RSSMRA85M01H501Q")
	f.Add("")

	all := ListValidators()
	f.Fuzz(func(t *testing.T, candidate string) {
		for _, meta := range all {
			fn, _, ok := LookupValidator(meta.ID)
			if !ok {
				t.Fatalf("missing validator %q", meta.ID)
			}
			_ = fn(candidate)
		}
	})
}
