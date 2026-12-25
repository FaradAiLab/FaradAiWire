package protocol

import (
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestPreserveMaskedSecret(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		incoming      string
		existing      string
		fillWhenEmpty bool
		want          string
	}{
		{
			name:          "masked placeholder restores existing",
			incoming:      "sec" + SecretMaskPlaceholder + "et",
			existing:      "secret-value-123",
			fillWhenEmpty: false,
			want:          "secret-value-123",
		},
		{
			name:          "short placeholder restores existing",
			incoming:      SecretMaskPlaceholder,
			existing:      "tiny",
			fillWhenEmpty: false,
			want:          "tiny",
		},
		{
			name:          "empty preserves empty when fillWhenEmpty is false",
			incoming:      "",
			existing:      "secret-value-123",
			fillWhenEmpty: false,
			want:          "",
		},
		{
			name:          "empty restores existing when fillWhenEmpty is true",
			incoming:      "",
			existing:      "secret-value-123",
			fillWhenEmpty: true,
			want:          "secret-value-123",
		},
		{
			name:          "explicit new token overwrites existing",
			incoming:      "new-rotated-secret",
			existing:      "secret-value-123",
			fillWhenEmpty: true,
			want:          "new-rotated-secret",
		},
		{
			name:          "env placeholder preserved verbatim",
			incoming:      "${MY_TOKEN}",
			existing:      "secret-value-123",
			fillWhenEmpty: false,
			want:          "${MY_TOKEN}",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := PreserveMaskedSecret(tc.incoming, tc.existing, tc.fillWhenEmpty); got != tc.want {
				t.Fatalf("PreserveMaskedSecret(%q, %q, %v) = %q, want %q", tc.incoming, tc.existing, tc.fillWhenEmpty, got, tc.want)
			}
		})
	}
}

func TestMergeMaskedEnv(t *testing.T) {
	t.Parallel()

	src := []string{
		"API_KEY=real-api-key-999",
		"PLAIN_VAR=hello",
		"MALFORMED_NO_EQUALS",
	}

	t.Run("restores masked values and keeps rotations", func(t *testing.T) {
		t.Parallel()
		dst := []string{
			"API_KEY=rea" + SecretMaskPlaceholder + "99",
			"PLAIN_VAR=updated",
			"NEW_KEY=brand-new",
			"MALFORMED_NO_EQUALS",
		}
		got := MergeMaskedEnv(dst, src, false)
		want := []string{
			"API_KEY=real-api-key-999",
			"PLAIN_VAR=updated",
			"NEW_KEY=brand-new",
			"MALFORMED_NO_EQUALS",
		}
		if !slices.Equal(got, want) {
			t.Fatalf("MergeMaskedEnv() = %v, want %v", got, want)
		}
	})

	t.Run("fillWhenEmpty clones src when dst is empty", func(t *testing.T) {
		t.Parallel()
		got := MergeMaskedEnv(nil, src, true)
		if !slices.Equal(got, src) {
			t.Fatalf("MergeMaskedEnv(nil, src, true) = %v, want %v", got, src)
		}
		got[0] = "MUTATED=1"
		if src[0] != "API_KEY=real-api-key-999" {
			t.Fatal("expected returned slice to be independent of src")
		}
	})

	t.Run("empty dst stays empty when fillWhenEmpty is false", func(t *testing.T) {
		t.Parallel()
		if got := MergeMaskedEnv(nil, src, false); len(got) != 0 {
			t.Fatalf("expected empty env, got %v", got)
		}
	})
}

func TestMergeMaskedHeaders(t *testing.T) {
	t.Parallel()

	src := map[string]string{
		"Authorization": "Bearer secret-abc-123",
		"X-Trace":       "enabled",
	}

	t.Run("restores masked header and keeps new header", func(t *testing.T) {
		t.Parallel()
		dst := map[string]string{
			"Authorization": "Bea" + SecretMaskPlaceholder + "23",
			"X-Trace":       "custom",
			"X-New":         "1",
		}
		got := MergeMaskedHeaders(dst, src, false)
		if got["Authorization"] != "Bearer secret-abc-123" {
			t.Fatalf("expected restored Authorization, got %q", got["Authorization"])
		}
		if got["X-Trace"] != "custom" || got["X-New"] != "1" {
			t.Fatalf("unexpected non-masked headers: %v", got)
		}
	})

	t.Run("fillWhenEmpty clones src when dst is empty", func(t *testing.T) {
		t.Parallel()
		got := MergeMaskedHeaders(nil, src, true)
		if got["Authorization"] != src["Authorization"] {
			t.Fatalf("expected cloned headers, got %v", got)
		}
		got["Authorization"] = "changed"
		if src["Authorization"] != "Bearer secret-abc-123" {
			t.Fatal("expected returned map to be independent of src")
		}
	})
}

func TestProtocol_HydrateMaskedSecrets_RoundTrip(t *testing.T) {
	t.Parallel()

	existing := &Protocol{
		ID:        "github",
		Name:      "GitHub",
		Type:      "http",
		AuthToken: "ghp_supersecret12345",
		Env:       []string{"GITHUB_TOKEN=ghp_envsecret98765", "LOG_LEVEL=info"},
		Headers:   map[string]string{"X-API-Key": "hdr_secret_54321", "X-Env": "prod"},
	}

	masked := existing.MaskSecrets()
	masked.Headers["X-Env"] = "staging" // non-secret modified by caller
	masked.HydrateMaskedSecrets(existing)

	if masked.AuthToken != existing.AuthToken {
		t.Fatalf("AuthToken = %q, want %q", masked.AuthToken, existing.AuthToken)
	}
	if !slices.Equal(masked.Env, existing.Env) {
		t.Fatalf("Env = %v, want %v", masked.Env, existing.Env)
	}
	if masked.Headers["X-API-Key"] != "hdr_secret_54321" || masked.Headers["X-Env"] != "staging" {
		t.Fatalf("unexpected Headers after hydration: %v", masked.Headers)
	}
}

func TestRedactURLCredentials(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "userinfo credentials",
			raw:  "https://alice:supersecret@mcp.example.com/sse",
			want: "https://alice:xxxxx@mcp.example.com/sse",
		},
		{
			name: "sensitive query parameters redacted",
			raw:  "https://mcp.example.com/sse?api_key=sk_live_123&mode=sse&token=tok_abc",
			want: "https://mcp.example.com/sse?api_key=%5BREDACTED%5D&mode=sse&token=%5BREDACTED%5D",
		},
		{
			name: "combined userinfo and sig query param",
			raw:  "https://user:pw@mcp.example.com/hook?access_token=xyz&sig=deadbeef",
			want: "https://user:xxxxx@mcp.example.com/hook?access_token=%5BREDACTED%5D&sig=%5BREDACTED%5D",
		},
		{
			name: "benign url preserved unchanged",
			raw:  "https://mcp.example.com/sse?version=2&profile=default",
			want: "https://mcp.example.com/sse?version=2&profile=default",
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := RedactURLCredentials(tc.raw); got != tc.want {
				t.Fatalf("RedactURLCredentials(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestMaskEnvString_DBAndURICredentials(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		input     string
		mustHide  string
		wantExact string
	}{
		{"POSTGRES_URL", "POSTGRES_URL=postgres://alice:supersecret99@db.local:5432/app", "supersecret99", ""},
		{"DATABASE_URL", "DATABASE_URL=postgresql://admin:dbpass123@localhost/prod", "dbpass123", ""},
		{"REDIS_URL", "REDIS_URL=redis://:redissecret@localhost:6379/0", "redissecret", ""},
		{"MONGO_URI", "MONGO_URI=mongodb+srv://u:mongopass@cluster.example.net/db", "mongopass", ""},
		{"generic inline userinfo", "MY_ENDPOINT=https://user:inlinepass@api.example.com/v1", "inlinepass", ""},
		{"benign TZ preserved", "TZ=UTC", "", "TZ=UTC"},
		{"benign SLACK_TEAM_ID preserved", "SLACK_TEAM_ID=T01234567", "", "SLACK_TEAM_ID=T01234567"},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := MaskEnvString(tc.input)
			if tc.wantExact != "" && got != tc.wantExact {
				t.Fatalf("MaskEnvString(%q) = %q, want %q", tc.input, got, tc.wantExact)
			}
			if tc.mustHide != "" && strings.Contains(got, tc.mustHide) {
				t.Fatalf("MaskEnvString(%q) leaked secret %q in %q", tc.input, tc.mustHide, got)
			}
		})
	}
}

func TestLineRedactor_ThreeLayerRedaction(t *testing.T) {
	t.Parallel()

	env := []string{
		"MY_CUSTOM_TOKEN=xy98z76q54opaque",
		"POSTGRES_URL=postgres://bob:pgsecret77@localhost:5432/db",
		"TZ=UTC",
	}
	r := NewLineRedactor(env)

	lines := []string{
		"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
		"found token faw_live_1234567890abcdef and ghp_abcdefghijklmnopqrstuv",
		"raw custom literal: xy98z76q54opaque",
		"url leak: postgres://bob:pgsecret77@localhost:5432/db",
		"-----BEGIN RSA PRIVATE KEY-----",
		"MIIEowIBAAKCAQEAv1234567890BASE64SECRETBODY",
		"SECONDSECRETBODYLINE9876543210",
		"-----END RSA PRIVATE KEY-----",
		"normal log line after PEM block with TZ=UTC",
	}

	var out []string
	for _, l := range lines {
		out = append(out, r.RedactLine(l))
	}
	joined := strings.Join(out, "\n")

	leaks := []string{
		"eyJhbGciOiJIUzI1NiJ9",
		"faw_live_1234567890abcdef",
		"ghp_abcdefghijklmnopqrstuv",
		"xy98z76q54opaque",
		"pgsecret77",
		"MIIEowIBAAKCAQEAv1234567890BASE64SECRETBODY",
		"SECONDSECRETBODYLINE9876543210",
	}
	for _, leak := range leaks {
		if strings.Contains(joined, leak) {
			t.Errorf("LineRedactor leaked %q in output:\n%s", leak, joined)
		}
	}
	if !strings.Contains(out[len(out)-1], "normal log line after PEM block with TZ=UTC") {
		t.Errorf("expected post-PEM normal line to be preserved, got %q", out[len(out)-1])
	}
}

func TestLineRedactor_PEMCapMultiLineAndConcurrency(t *testing.T) {
	t.Parallel()

	t.Run("unterminated PEM block recovers after maxPEMRedactedLines", func(t *testing.T) {
		t.Parallel()
		r := NewLineRedactor(nil)
		if got := r.RedactLine("-----BEGIN RSA PRIVATE KEY-----"); got != "[REDACTED_PEM_KEY]" {
			t.Fatalf("expected [REDACTED_PEM_KEY], got %q", got)
		}
		for i := 0; i < maxPEMRedactedLines; i++ {
			got := r.RedactLine("SECRET_PEM_BODY_LINE")
			if got != "[REDACTED_PEM_BODY]" {
				t.Fatalf("line %d expected [REDACTED_PEM_BODY], got %q", i, got)
			}
		}
		for i := 0; i < 5; i++ {
			_ = r.RedactLine("post-cap-filler")
		}
		if got := r.RedactLine("recovered-normal-log"); got != "recovered-normal-log" {
			t.Fatalf("expected post-cap recovery to preserve normal log line, got %q", got)
		}
	})

	t.Run("RedactText scrubs multi-line Bearer, DB URL, and PEM block", func(t *testing.T) {
		t.Parallel()
		raw := strings.Join([]string{
			"Authorization: Bearer abcdefghijklmnop1234",
			"db=postgres://svc:superdbpw99@db.internal:5432/core",
			"-----BEGIN EC PRIVATE KEY-----",
			"MHcCAQEEIPEMBODYSECRET987654",
			"-----END EC PRIVATE KEY-----",
			"startup complete",
		}, "\n")
		got := RedactText(raw, []string{"CUSTOM_TOKEN=litsecret7788"})
		for _, leak := range []string{"abcdefghijklmnop1234", "superdbpw99", "MHcCAQEEIPEMBODYSECRET987654"} {
			if strings.Contains(got, leak) {
				t.Fatalf("RedactText leaked %q:\n%s", leak, got)
			}
		}
		if !strings.Contains(got, "startup complete") {
			t.Fatalf("expected benign tail text preserved, got:\n%s", got)
		}
	})

	t.Run("concurrent RedactLine calls are race-free and scrub literals", func(t *testing.T) {
		t.Parallel()
		r := NewLineRedactor([]string{"API_TOKEN=concurrsecret9988"})
		var wg sync.WaitGroup
		errCh := make(chan string, 8)
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 100; i++ {
					out := r.RedactLine("leak concurrsecret9988 Bearer tokenval12345678")
					if strings.Contains(out, "concurrsecret9988") || strings.Contains(out, "tokenval12345678") {
						errCh <- out
						return
					}
				}
			}()
		}
		wg.Wait()
		close(errCh)
		if leaked, ok := <-errCh; ok {
			t.Fatalf("concurrent RedactLine leaked secret: %q", leaked)
		}
	})
}
