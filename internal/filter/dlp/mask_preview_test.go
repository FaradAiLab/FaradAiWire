package dlp

import (
	"regexp"
	"strings"
	"testing"
)

func TestMaskForPreview(t *testing.T) {
	patterns := []CompiledPattern{
		{Name: "musteri_no", Action: ActionHITL, Regex: regexp.MustCompile(`CUST-\d{6}`)},
		{Name: "iban", Action: ActionMask, Regex: regexp.MustCompile(`TR\d{24}`)},
		{Name: "deny_word", Action: ActionBlock, Regex: regexp.MustCompile(`forbidden-\w+`)},
		{Name: "watch", Action: ActionAudit, Regex: regexp.MustCompile(`watchme`)},
	}
	tests := []struct {
		name     string
		input    string
		contains []string
		absent   []string
	}{
		{"hitl mask block redacted, audit untouched", `CUST-987654 TR330006100519786457841326 forbidden-x watchme`,
			[]string{"[REDACTED:MUSTERI_NO]", "[REDACTED:IBAN]", "[REDACTED:DENY_WORD]", "watchme"},
			[]string{"CUST-987654", "TR3300", "forbidden-x"}},
		{"percent encoded variant redacted", `CUST%2D987654`,
			[]string{"[REDACTED:MUSTERI_NO]"}, []string{"987654"}},
		{"no match unchanged", `hello world`, []string{"hello world"}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := MaskForPreview(tc.input, patterns)
			for _, c := range tc.contains {
				if !strings.Contains(got, c) {
					t.Fatalf("expected %q in %q", c, got)
				}
			}
			for _, a := range tc.absent {
				if strings.Contains(got, a) {
					t.Fatalf("leaked %q in %q", a, got)
				}
			}
		})
	}
}
