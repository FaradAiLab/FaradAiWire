package session

import (
	"regexp"
	"strings"
	"testing"
)

func TestGenerateSessionID(t *testing.T) {
	cases := []struct {
		name   string
		prefix string
		wantRe string
	}{
		{name: "default prefix", prefix: "", wantRe: `^sess_[0-9a-f]{24}$`},
		{name: "sess prefix", prefix: "sess", wantRe: `^sess_[0-9a-f]{24}$`},
		{name: "stdio prefix", prefix: "stdio", wantRe: `^stdio_[0-9a-f]{24}$`},
	}

	seen := make(map[string]struct{}, 64)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			re := regexp.MustCompile(tc.wantRe)
			for i := 0; i < 20; i++ {
				id := GenerateSessionID(tc.prefix)
				if !re.MatchString(id) {
					t.Fatalf("GenerateSessionID(%q) = %q, want match %s", tc.prefix, id, tc.wantRe)
				}
				if !ValidateSessionID(id) {
					t.Fatalf("ValidateSessionID(%q) = false, want true", id)
				}
				if _, dup := seen[id]; dup {
					t.Fatalf("duplicate session ID generated: %q", id)
				}
				seen[id] = struct{}{}
			}
		})
	}
}

func TestValidateSessionID(t *testing.T) {
	cases := []struct {
		name string
		id   string
		want bool
	}{
		{name: "valid generated", id: "sess_0123456789abcdef01234567", want: true},
		{name: "valid custom punctuation", id: "run-42.agent:dev_1", want: true},
		{name: "exactly 128 bytes", id: strings.Repeat("a", MaxSessionIDBytes), want: true},
		{name: "129 bytes rejected", id: strings.Repeat("a", MaxSessionIDBytes+1), want: false},
		{name: "empty rejected", id: "", want: false},
		{name: "space rejected", id: "sess 123", want: false},
		{name: "newline rejected", id: "sess\n123", want: false},
		{name: "cr rejected", id: "sess\r123", want: false},
		{name: "nul rejected", id: "sess\x00123", want: false},
		{name: "del rejected", id: "sess\x7f123", want: false},
		{name: "quote rejected", id: `sess"123`, want: false},
		{name: "slash rejected", id: "sess/123", want: false},
		{name: "unicode nel rejected", id: "sess\u0085123", want: false},
		{name: "unicode line sep rejected", id: "sess\u2028123", want: false},
		{name: "unicode para sep rejected", id: "sess\u2029123", want: false},
		{name: "unicode bidi override rejected", id: "sess\u202e123", want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidateSessionID(tc.id); got != tc.want {
				t.Errorf("ValidateSessionID(%q) = %v, want %v", tc.id, got, tc.want)
			}
		})
	}
}
