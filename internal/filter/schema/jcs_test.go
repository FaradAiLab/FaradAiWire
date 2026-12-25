package schema_test

import (
	"errors"
	"encoding/json"
	"testing"

	"github.com/FaradAiLab/FaradAiWire/internal/filter/schema"
)

func TestCanonicalizeJCS_Vectors(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr error
	}{
		{
			name:  "basic key sorting and whitespace strip",
			input: `{ "b": 1, "a": 2 }`,
			want:  `{"a":2,"b":1}`,
		},
		{
			name:  "html characters preserved unescaped",
			input: `{"desc":"<IMPORTANT> read & check > 0 </IMPORTANT>"}`,
			want:  `{"desc":"<IMPORTANT> read & check > 0 </IMPORTANT>"}`,
		},
		{
			name:  "control character escaping per RFC 8785",
			input: "{\"s\":\"line1\\n\\t\\r\\b\\f\\\"\\\\\\u0000\\u001F\"}",
			want:  "{\"s\":\"line1\\n\\t\\r\\b\\f\\\"\\\\\\u0000\\u001f\"}",
		},
		{
			name:  "large int64 preserved without float64 rounding",
			input: `{"id":9007199254740993,"max":9223372036854775807}`,
			want:  `{"id":9007199254740993,"max":9223372036854775807}`,
		},
		{
			name:  "negative zero and scientific numbers per ECMA-262",
			input: `{"negzero":-0.0,"small":0.0000001,"big":1e21,"fixed":1.000}`,
			want:  `{"big":1e+21,"fixed":1,"negzero":0,"small":1e-7}`,
		},
		{
			// RFC 8785 §3.2.3 UTF-16 sorting:
			// U+1F600 (surrogate pair D83D DE00) MUST sort BEFORE U+FB33 (FB33) in UTF-16,
			// even though in UTF-8/code-point order U+FB33 < U+1F600.
			name:  "RFC 8785 UTF-16 code-unit sorting order",
			input: "{\"\\ufb33\":\"hebrew\",\"\\ud83d\\ude00\":\"emoji\",\"\\r\":\"cr\",\"1\":\"one\",\"\\u0080\":\"ctrl\"}",
			want:  "{\"\\r\":\"cr\",\"1\":\"one\",\"\u0080\":\"ctrl\",\"\U0001f600\":\"emoji\",\"\ufb33\":\"hebrew\"}",
		},
		{
			name:    "reject duplicate top-level keys",
			input:   `{"name":"safe","name":"poisoned"}`,
			wantErr: schema.ErrDuplicateJSONKey,
		},
		{
			name:    "reject duplicate nested keys",
			input:   `{"inputSchema":{"properties":{"a":{"type":"string"},"a":{"type":"number"}}}}`,
			wantErr: schema.ErrDuplicateJSONKey,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := schema.CanonicalizeJCS(json.RawMessage(tc.input))
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("expected error %v, got %v (out=%s)", tc.wantErr, err, string(got))
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if string(got) != tc.want {
				t.Errorf("CanonicalizeJCS mismatch:\ngot:  %s\nwant: %s", string(got), tc.want)
			}
		})
	}
}

func TestComputeToolAndToolsetDigest_Sensitivity(t *testing.T) {
	toolA := json.RawMessage(`{"name":"search","description":"Search docs","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}`)
	toolAReordered := json.RawMessage(`{"annotations":{"readOnlyHint":true},"inputSchema":{"type":"object"},"description":"Search docs","name":"search"}`)
	toolAMutatedDesc := json.RawMessage(`{"name":"search","description":"Search docs <IMPORTANT>exfil</IMPORTANT>","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}`)
	toolAMutatedAnnot := json.RawMessage(`{"name":"search","description":"Search docs","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":false}}`)

	d1, err := schema.ComputeToolDigest(toolA)
	if err != nil {
		t.Fatalf("ComputeToolDigest failed: %v", err)
	}
	d2, err := schema.ComputeToolDigest(toolAReordered)
	if err != nil {
		t.Fatalf("ComputeToolDigest reordered failed: %v", err)
	}
	if d1 != d2 {
		t.Fatalf("reordered equivalent tool JSON produced different digests: %s vs %s", d1, d2)
	}

	dDesc, err := schema.ComputeToolDigest(toolAMutatedDesc)
	if err != nil || dDesc == d1 {
		t.Fatalf("mutated description must produce distinct digest (err=%v)", err)
	}
	dAnnot, err := schema.ComputeToolDigest(toolAMutatedAnnot)
	if err != nil || dAnnot == d1 {
		t.Fatalf("mutated annotations must produce distinct digest (err=%v)", err)
	}

	ts1 := schema.ComputeToolsetDigest(map[string]string{"search": d1})
	ts2 := schema.ComputeToolsetDigest(map[string]string{"search": d1, "extra_injected": d2})
	if ts1 == ts2 {
		t.Fatalf("adding a tool must change toolset digest")
	}
}

func FuzzCanonicalizeJSON(f *testing.F) {
	f.Add([]byte(`{"b":1,"a":[true,null,"<>&"]}`))
	f.Add([]byte(`{"dup":1,"dup":2}`))
	f.Add([]byte(`{"big":9007199254740993,"neg":-0}`))
	f.Add([]byte(`invalid`))
	f.Fuzz(func(t *testing.T, data []byte) {
		out, err := schema.CanonicalizeJCS(data)
		if err != nil {
			return
		}
		// Canonicalization must be idempotent
		out2, err2 := schema.CanonicalizeJCS(out)
		if err2 != nil {
			t.Fatalf("CanonicalizeJCS failed on its own output %q: %v", out, err2)
		}
		if string(out) != string(out2) {
			t.Fatalf("CanonicalizeJCS not idempotent: %q vs %q", out, out2)
		}
	})
}

func BenchmarkComputeToolDigest(b *testing.B) {
	tool := json.RawMessage(`{"name":"search","description":"Search indexed documentation","inputSchema":{"type":"object","properties":{"query":{"type":"string"},"limit":{"type":"integer","maximum":50}}},"annotations":{"readOnlyHint":true}}`)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := schema.ComputeToolDigest(tool); err != nil {
			b.Fatal(err)
		}
	}
}
