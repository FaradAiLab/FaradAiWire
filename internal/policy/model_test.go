package policy

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestActionPrecedence(t *testing.T) {
	tests := []struct {
		name     string
		actionA  Action
		actionB  Action
		expected Action
	}{
		{
			name:     "BLOCK overrides MASK",
			actionA:  ActionBlock,
			actionB:  ActionMask,
			expected: ActionBlock,
		},
		{
			name:     "MASK overrides AUDIT",
			actionA:  ActionMask,
			actionB:  ActionAudit,
			expected: ActionMask,
		},
		{
			name:     "BLOCK overrides AUDIT",
			actionA:  ActionAudit,
			actionB:  ActionBlock,
			expected: ActionBlock,
		},
		{
			name:     "BLOCK overrides HITL",
			actionA:  ActionBlock,
			actionB:  ActionHITL,
			expected: ActionBlock,
		},
		{
			name:     "HITL overrides MASK",
			actionA:  ActionHITL,
			actionB:  ActionMask,
			expected: ActionHITL,
		},
		{
			name:     "HITL overrides AUDIT",
			actionA:  ActionAudit,
			actionB:  ActionHITL,
			expected: ActionHITL,
		},
		{
			name:     "Equal actions preserve action",
			actionA:  ActionMask,
			actionB:  ActionMask,
			expected: ActionMask,
		},
		{
			name:     "Equal HITL actions preserve action",
			actionA:  ActionHITL,
			actionB:  ActionHITL,
			expected: ActionHITL,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := MostRestrictiveAction(tt.actionA, tt.actionB)
			if result != tt.expected {
				t.Errorf("MostRestrictiveAction(%q, %q) = %q; want %q", tt.actionA, tt.actionB, result, tt.expected)
			}
		})
	}
}

func TestValidateIdentifier(t *testing.T) {
	tests := []struct {
		name    string
		id      string
		wantErr bool
	}{
		{name: "valid simple id", id: "rule-123", wantErr: false},
		{name: "valid pack id with colon", id: "pack:tr-kvkk", wantErr: false},
		{name: "valid agent id with dot", id: "agent.finance_01", wantErr: false},
		{name: "empty id rejected", id: "", wantErr: true},
		{name: "whitespace only rejected", id: "   ", wantErr: true},
		{name: "path traversal rejected", id: "../etc/passwd", wantErr: true},
		{name: "windows path traversal rejected", id: "..\\windows\\system32", wantErr: true},
		{name: "slash rejected", id: "pack/kvkk", wantErr: true},
		{name: "backslash rejected", id: "pack\\kvkk", wantErr: true},
		{name: "null byte rejected", id: "pack\x00kvkk", wantErr: true},
		{name: "special characters rejected", id: "pack;rm -rf", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateIdentifier(tt.id)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateIdentifier(%q) error = %v, wantErr = %v", tt.id, err, tt.wantErr)
			}
		})
	}
}

func TestValidateRule(t *testing.T) {
	validRule := DlpPatternRule{
		ID:            "rule:tckn",
		Name:          "Turkish ID",
		Description:   "Validates 11-digit Turkish National ID Number",
		Category:      "kvkk",
		Regex:         `\b[1-9][0-9]{10}\b`,
		DefaultAction: ActionMask,
		IsBuiltin:     true,
		CreatedAt:     time.Now(),
		UpdatedAt:     time.Now(),
	}

	tests := []struct {
		name    string
		modify  func(r *DlpPatternRule)
		wantErr bool
	}{
		{
			name:    "valid rule passes",
			modify:  nil,
			wantErr: false,
		},
		{
			name: "valid hitl action rule passes",
			modify: func(r *DlpPatternRule) {
				r.DefaultAction = ActionHITL
			},
			wantErr: false,
		},
		{
			name: "nil rule fails",
			modify: func(r *DlpPatternRule) {
				*r = DlpPatternRule{}
			},
			wantErr: true,
		},
		{
			name: "empty name fails",
			modify: func(r *DlpPatternRule) {
				r.Name = ""
			},
			wantErr: true,
		},
		{
			name: "invalid action fails",
			modify: func(r *DlpPatternRule) {
				r.DefaultAction = "invalid_action"
			},
			wantErr: true,
		},
		{
			name: "empty regex fails",
			modify: func(r *DlpPatternRule) {
				r.Regex = ""
			},
			wantErr: true,
		},
		{
			name: "broken regex syntax fails",
			modify: func(r *DlpPatternRule) {
				r.Regex = `([a-z]+`
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := validRule
			if tt.modify != nil {
				tt.modify(&r)
			}
			err := ValidateRule(&r)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateRule() error = %v, wantErr = %v", err, tt.wantErr)
			}
		})
	}
}

func TestValidateAgentPolicyConfig(t *testing.T) {
	validCfg := AgentPolicyConfig{
		AgentName: "customer-support-agent",
		PackIDs:   []string{"pack:tr-kvkk", "pack:cloud-infra"},
		Overrides: []RuleOverride{
			{
				RuleID:  "rule:tckn",
				Action:  ActionBlock,
				Enabled: true,
			},
			{
				RuleID:  "rule:phone",
				Action:  ActionMask,
				Enabled: false,
			},
		},
		CustomPatterns: []CustomPattern{
			{
				Name:   "Internal Account",
				Regex:  `\bACC-[0-9]{6}\b`,
				Action: ActionMask,
			},
		},
		ToolExemptions: map[string]ToolExemption{
			"trusted_internal_db_query": {Request: true, Response: false},
		},
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}

	t.Run("valid configuration passes", func(t *testing.T) {
		cfg := validCfg
		if err := ValidateAgentPolicyConfig(&cfg); err != nil {
			t.Fatalf("unexpected validation error: %v", err)
		}
	})

	t.Run("invalid agent name fails", func(t *testing.T) {
		cfg := validCfg
		cfg.AgentName = "../bad_name"
		if err := ValidateAgentPolicyConfig(&cfg); err == nil {
			t.Fatal("expected error for path traversal agent name, got nil")
		}
	})

	t.Run("invalid override action fails", func(t *testing.T) {
		cfg := validCfg
		cfg.Overrides = []RuleOverride{{RuleID: "rule:tckn", Action: "drop_table", Enabled: true}}
		if err := ValidateAgentPolicyConfig(&cfg); err == nil {
			t.Fatal("expected error for invalid override action, got nil")
		}
	})

	t.Run("invalid custom pattern regex fails", func(t *testing.T) {
		cfg := validCfg
		cfg.CustomPatterns = []CustomPattern{{Name: "test", Regex: "[unclosed", Action: ActionMask}}
		if err := ValidateAgentPolicyConfig(&cfg); err == nil {
			t.Fatal("expected error for invalid custom pattern regex, got nil")
		}
	})
}

func TestValidateRule_ValidatorAndContextKeywords(t *testing.T) {
	base := DlpPatternRule{
		ID:            "rule:test-validator",
		Name:          "Test Validator Rule",
		Category:      "pii",
		Regex:         `\b[0-9]{10,16}\b`,
		DefaultAction: ActionMask,
		Direction:     DirectionBoth,
	}

	t.Run("accepts core and regional validators", func(t *testing.T) {
		for _, id := range []string{"luhn", "tr_tckn", "br_cpf", "fr_insee"} {
			r := base
			r.Validator = id
			if err := ValidateRule(&r); err != nil {
				t.Errorf("ValidateRule with validator %q failed: %v", id, err)
			}
		}
	})

	t.Run("rejects unknown validator", func(t *testing.T) {
		r := base
		r.Validator = "does_not_exist"
		err := ValidateRule(&r)
		if !errors.Is(err, ErrInvalidValidator) {
			t.Fatalf("expected ErrInvalidValidator, got %v", err)
		}
	})

	t.Run("rejects more than 32 context keywords", func(t *testing.T) {
		r := base
		kws := make([]string, 33)
		for i := range kws {
			kws[i] = "kw" + string(rune('a'+(i%26))) + string(rune('0'+(i/26)))
		}
		r.ContextKeywords = kws
		if err := ValidateRule(&r); !errors.Is(err, ErrInvalidContextKeywords) {
			t.Fatalf("expected ErrInvalidContextKeywords for >32 keywords, got %v", err)
		}
	})

	t.Run("rejects keyword longer than 64 bytes", func(t *testing.T) {
		r := base
		r.ContextKeywords = []string{strings.Repeat("a", 65)}
		if err := ValidateRule(&r); !errors.Is(err, ErrInvalidContextKeywords) {
			t.Fatalf("expected ErrInvalidContextKeywords for >64-byte keyword, got %v", err)
		}
	})

	t.Run("trims and deduplicates context keywords", func(t *testing.T) {
		r := base
		r.Validator = "tr_vkn"
		r.ContextKeywords = []string{"  vkn ", "vergi", "vkn", "", "tax"}
		if err := ValidateRule(&r); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{"vkn", "vergi", "tax"}
		if len(r.ContextKeywords) != len(want) {
			t.Fatalf("ContextKeywords = %v, want %v", r.ContextKeywords, want)
		}
		for i := range want {
			if r.ContextKeywords[i] != want[i] {
				t.Fatalf("ContextKeywords[%d] = %q, want %q", i, r.ContextKeywords[i], want[i])
			}
		}
	})
}

func TestValidateAgentPolicyConfig_CustomPatternValidatorAndKeywords(t *testing.T) {
	baseCfg := func(cp CustomPattern) AgentPolicyConfig {
		return AgentPolicyConfig{
			AgentName:      "validator-agent",
			CustomPatterns: []CustomPattern{cp},
		}
	}

	t.Run("rejects unknown validator on custom pattern", func(t *testing.T) {
		cfg := baseCfg(CustomPattern{
			Name:      "Bad Validator",
			Regex:     `\d{10}`,
			Action:    ActionMask,
			Validator: "unknown_id",
		})
		if err := ValidateAgentPolicyConfig(&cfg); !errors.Is(err, ErrInvalidValidator) {
			t.Fatalf("expected ErrInvalidValidator, got %v", err)
		}
	})

	t.Run("rejects oversized context keyword on custom pattern", func(t *testing.T) {
		cfg := baseCfg(CustomPattern{
			Name:            "Long KW",
			Regex:           `\d{10}`,
			Action:          ActionMask,
			ContextKeywords: []string{strings.Repeat("x", 65)},
		})
		if err := ValidateAgentPolicyConfig(&cfg); !errors.Is(err, ErrInvalidContextKeywords) {
			t.Fatalf("expected ErrInvalidContextKeywords, got %v", err)
		}
	})

	t.Run("normalizes valid custom pattern validator and keywords", func(t *testing.T) {
		cfg := baseCfg(CustomPattern{
			Name:            "Vendor VKN",
			Regex:           `\b[0-9]{10}\b`,
			Action:          ActionMask,
			Validator:       "tr_vkn",
			ContextKeywords: []string{" vkn ", "vergi", "vkn", "  "},
		})
		if err := ValidateAgentPolicyConfig(&cfg); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		got := cfg.CustomPatterns[0]
		if got.Validator != "tr_vkn" || len(got.ContextKeywords) != 2 || got.ContextKeywords[0] != "vkn" || got.ContextKeywords[1] != "vergi" {
			t.Fatalf("unexpected normalized custom pattern: %+v", got)
		}
	})
}
