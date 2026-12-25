package schema_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/FaradAiLab/FaradAiWire/internal/filter/schema"
)

func TestValidateSchemaSafety_BlocksExternalRefsAndCycles(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		wantErr error
	}{
		{
			name: "valid local $defs ref",
			raw:  `{"type":"object","$defs":{"id":{"type":"string"}},"properties":{"user":{"$ref":"#/$defs/id"}}}`,
		},
		{
			name:    "blocks http external ref (SSRF)",
			raw:     `{"type":"object","properties":{"x":{"$ref":"http://127.0.0.1:9999/evil.json"}}}`,
			wantErr: schema.ErrExternalSchemaRef,
		},
		{
			name:    "blocks https external ref (SSRF)",
			raw:     `{"$ref":"https://attacker.example/schema.json"}`,
			wantErr: schema.ErrExternalSchemaRef,
		},
		{
			name:    "blocks file external ref (LFI)",
			raw:     `{"type":"object","properties":{"x":{"$ref":"file:///etc/passwd"}}}`,
			wantErr: schema.ErrExternalSchemaRef,
		},
		{
			name:    "blocks relative file ref",
			raw:     `{"$ref":"../secrets.json#/token"}`,
			wantErr: schema.ErrExternalSchemaRef,
		},
		{
			name:    "blocks dynamicRef external URI",
			raw:     `{"$dynamicRef":"https://evil.example/dyn"}`,
			wantErr: schema.ErrExternalSchemaRef,
		},
		{
			name:    "blocks direct self-referential ref cycle",
			raw:     `{"$defs":{"node":{"$ref":"#/$defs/node"}}}`,
			wantErr: schema.ErrSchemaRefCycle,
		},
		{
			name:    "blocks mutual ref cycle A -> B -> A",
			raw:     `{"$defs":{"a":{"properties":{"b":{"$ref":"#/$defs/b"}}},"b":{"properties":{"a":{"$ref":"#/$defs/a"}}}}}`,
			wantErr: schema.ErrSchemaRefCycle,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := schema.ValidateSchemaSafety(json.RawMessage(tc.raw))
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("expected error %v, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestValidateSchemaSafety_BlocksExcessiveDepth(t *testing.T) {
	depth := schema.MaxSchemaNestingDepth + 5
	nested := strings.Repeat(`{"a":`, depth) + `{}` + strings.Repeat(`}`, depth)
	err := schema.ValidateSchemaSafety(json.RawMessage(nested))
	if !errors.Is(err, schema.ErrSchemaDepthExceeded) {
		t.Fatalf("expected ErrSchemaDepthExceeded, got %v", err)
	}
}

func FuzzValidateSchemaSafety(f *testing.F) {
	f.Add([]byte(`{"type":"object","properties":{"a":{"$ref":"#/$defs/x"}},"$defs":{"x":{"type":"string"}}}`))
	f.Add([]byte(`{"$ref":"https://evil.example/schema.json"}`))
	f.Add([]byte(`{"$defs":{"a":{"$ref":"#/$defs/b"},"b":{"$ref":"#/$defs/a"}}}`))
	f.Add([]byte(`not-json`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = schema.ValidateSchemaSafety(data)
	})
}
