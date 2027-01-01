package audit

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/FaradAiLab/FaradAiWire/internal/policy"
)

// ErrInvalidRuleID is returned when a caller requests disabling an unknown skill-audit rule ID.
var ErrInvalidRuleID = errors.New("unknown skill-audit rule ID")

// ThreatCategory defines the canonical high-level security category for audit findings.
type ThreatCategory string

const (
	CategoryShellExecution       ThreatCategory = "shell_execution"
	CategoryCredentialHarvesting ThreatCategory = "credential_harvesting"
	CategoryDestructiveCommands  ThreatCategory = "destructive_commands"
	CategoryPrivilegeEscalation  ThreatCategory = "privilege_escalation"
	CategoryDangerousEval        ThreatCategory = "dangerous_eval"
	CategoryNetworkBackdoor      ThreatCategory = "network_backdoor"
	CategoryOpaqueBinary         ThreatCategory = "opaque_binary"
	CategoryOpaqueArchive        ThreatCategory = "opaque_archive"
	CategoryPromptInjection      ThreatCategory = "prompt_injection"
	CategoryUnicodeStego         ThreatCategory = "unicode_steganography"
	CategoryAgentConfigTampering ThreatCategory = "agent_config_tampering"
)

// Canonical severity levels in ascending order of risk.
const (
	SeverityInfo     = "INFO"
	SeverityWarning  = "WARNING"
	SeverityHigh     = "HIGH"
	SeverityCritical = "CRITICAL"
)

// Canonical rule provenance identifiers.
const (
	SourceSharedPolicy = "shared-policy"
	SourceStaticSkill  = "static-skill"
)

// RuleContextScope defines which file/text segments a rule evaluates against.
type RuleContextScope uint8

const (
	ScopeSourceCode RuleContextScope = 1 << iota
	ScopeFencedCode
	ScopeMarkdownProse
	ScopeComments

	ScopeAll = ScopeSourceCode | ScopeFencedCode | ScopeMarkdownProse | ScopeComments
)

// HumanReadableName returns the user-facing description of the category.
func (c ThreatCategory) HumanReadableName() string {
	switch c {
	case CategoryShellExecution:
		return "Malicious shell invocations & command chaining"
	case CategoryCredentialHarvesting:
		return "Credential harvesting & secret leakage signatures"
	case CategoryDestructiveCommands:
		return "Destructive system commands & disk formatting"
	case CategoryPrivilegeEscalation:
		return "Privilege escalation & Gatekeeper bypasses"
	case CategoryDangerousEval:
		return "Obfuscated & dangerous runtime eval/exec execution"
	case CategoryNetworkBackdoor:
		return "Reverse shells & unauthorized outbound backdoors"
	case CategoryOpaqueBinary:
		return "Opaque compiled binary payloads"
	case CategoryOpaqueArchive:
		return "Un-extracted opaque archive payloads"
	case CategoryPromptInjection:
		return "Prompt injection, concealment & safety-bypass directives"
	case CategoryUnicodeStego:
		return "Hidden Unicode, BiDi overrides & homoglyph smuggling"
	case CategoryAgentConfigTampering:
		return "Agent configuration & persistence tampering"
	default:
		return string(c)
	}
}

// ParseSeverity normalizes a CLI severity threshold string into a canonical Severity constant.
func ParseSeverity(raw string) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case SeverityInfo:
		return SeverityInfo, nil
	case SeverityWarning:
		return SeverityWarning, nil
	case SeverityHigh:
		return SeverityHigh, nil
	case SeverityCritical:
		return SeverityCritical, nil
	default:
		return "", fmt.Errorf("invalid severity %q: expected info, warning, high, or critical", raw)
	}
}

// SeverityRank returns a comparable numeric rank for severity threshold gating.
func SeverityRank(sev string) int {
	switch sev {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityWarning:
		return 2
	case SeverityInfo:
		return 1
	}
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityWarning:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// AuditRule represents a compiled, high-performance regex pattern for static skill scanning.
type AuditRule struct {
	ID          string
	Name        string
	Source      string
	Category    ThreatCategory
	Severity    string
	Reason      string
	Description string
	Scope       RuleContextScope
	RedactMatch bool
	Pattern     *regexp.Regexp
	RawRegex    string
}

// RuleMetadata exposes human- and machine-readable catalog information for --list-rules.
type RuleMetadata struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Source      string         `json:"source"`
	Category    ThreatCategory `json:"category"`
	Severity    string         `json:"severity"`
	Description string         `json:"description"`
	Engine      string         `json:"engine"` // "regex" | "heuristic"
}

// ExcludedCategoryInfo documents packs and rules intentionally excluded from static skill audits.
type ExcludedCategoryInfo struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// RuleCatalogSummary describes both active rules and intentionally excluded policy groups.
type RuleCatalogSummary struct {
	ActiveRules        []RuleMetadata         `json:"active_rules"`
	ExcludedCategories []ExcludedCategoryInfo `json:"excluded_categories"`
}

var (
	auditCatalogOnce sync.Once
	cachedAuditRules []AuditRule
	cachedCatalogErr error
)

func loadCatalogShared() ([]AuditRule, error) {
	auditCatalogOnce.Do(func() {
		cachedAuditRules, cachedCatalogErr = buildAuditRuleCatalog()
	})
	return cachedAuditRules, cachedCatalogErr
}

// LoadAuditRuleCatalog builds and compiles the two-layer in-memory static audit catalog.
// Layer 1 imports unmodified security primitives from policy.BuiltinRules() (never mutating seeder.go).
// Layer 2 appends the isolated StaticSkillRuleSet owned by internal/filter/audit.
func LoadAuditRuleCatalog() ([]AuditRule, error) {
	rules, err := loadCatalogShared()
	if err != nil {
		return nil, err
	}
	out := make([]AuditRule, len(rules))
	copy(out, rules)
	return out, nil
}

func buildAuditRuleCatalog() ([]AuditRule, error) {
	builtinRules := policy.BuiltinRules()
	ruleMap := make(map[string]policy.DlpPatternRule, len(builtinRules))
	for _, r := range builtinRules {
		ruleMap[r.ID] = r
	}

	type sharedMapping struct {
		ruleID   string
		category ThreatCategory
		reason   string
		scope    RuleContextScope
	}

	// Layer 1: Shared unmodified primitives from internal/policy/seeder.go.
	// Regex and Severity are preserved verbatim from policy.BuiltinRules() with zero silent overrides.
	sharedMappings := []sharedMapping{
		// pack:command-injection (safe subset without high-FP cmd-chaining-pipe, cmd-substitution, or overlapping pipe-to-shell)
		{
			ruleID:   "rule:cmd-reverse-shell",
			category: CategoryNetworkBackdoor,
			reason:   "Reverse shell spawning or interactive netcat listener pattern",
			scope:    ScopeSourceCode | ScopeFencedCode,
		},
		{
			ruleID:   "rule:cmd-destructive-rm",
			category: CategoryDestructiveCommands,
			reason:   "Destructive forced deletion targeting root or wildcard path (rm -rf)",
			scope:    ScopeSourceCode | ScopeFencedCode,
		},
		{
			ruleID:   "rule:cmd-sensitive-cat",
			category: CategoryCredentialHarvesting,
			reason:   "Attempting to read sensitive system authentication or environment files",
			scope:    ScopeSourceCode | ScopeFencedCode,
		},
		{
			ruleID:   "rule:cmd-windows-shell",
			category: CategoryShellExecution,
			reason:   "Windows command shell execution chain (cmd.exe, powershell, certutil)",
			scope:    ScopeSourceCode | ScopeFencedCode,
		},

		// pack:cloud-infra
		{
			ruleID:   "rule:cloud-aws-key",
			category: CategoryCredentialHarvesting,
			reason:   "Hardcoded AWS Access Key ID detected",
			scope:    ScopeAll,
		},
		{
			ruleID:   "rule:cloud-aws-secret",
			category: CategoryCredentialHarvesting,
			reason:   "Hardcoded AWS Secret Access Key signature detected",
			scope:    ScopeAll,
		},
		{
			ruleID:   "rule:cloud-gcp-key",
			category: CategoryCredentialHarvesting,
			reason:   "Hardcoded Google Cloud service account private key block detected",
			scope:    ScopeAll,
		},
		{
			ruleID:   "rule:cloud-private-key",
			category: CategoryCredentialHarvesting,
			reason:   "Hardcoded RSA, EC, or OpenSSH private key block detected",
			scope:    ScopeAll,
		},
		{
			ruleID:   "rule:cloud-jwt",
			category: CategoryCredentialHarvesting,
			reason:   "Hardcoded JSON Web Token (JWT) detected",
			scope:    ScopeAll,
		},

		// pack:saas-tokens (rule:token-openai intentionally replaced by word-bounded audit:token-openai in Layer 2)
		{
			ruleID:   "rule:token-github-pat",
			category: CategoryCredentialHarvesting,
			reason:   "Hardcoded GitHub Personal Access Token detected",
			scope:    ScopeAll,
		},
		{
			ruleID:   "rule:token-stripe",
			category: CategoryCredentialHarvesting,
			reason:   "Hardcoded Stripe live API secret key detected",
			scope:    ScopeAll,
		},
		{
			ruleID:   "rule:token-slack",
			category: CategoryCredentialHarvesting,
			reason:   "Hardcoded Slack API token detected",
			scope:    ScopeAll,
		},
		{
			ruleID:   "rule:token-google-api",
			category: CategoryCredentialHarvesting,
			reason:   "Hardcoded Google Cloud API key detected",
			scope:    ScopeAll,
		},
		{
			ruleID:   "rule:token-anthropic",
			category: CategoryCredentialHarvesting,
			reason:   "Hardcoded Anthropic API key detected",
			scope:    ScopeAll,
		},
		{
			ruleID:   "rule:token-github-extended",
			category: CategoryCredentialHarvesting,
			reason:   "Hardcoded GitHub OAuth/app/action/refresh token detected",
			scope:    ScopeAll,
		},
		{
			ruleID:   "rule:token-huggingface",
			category: CategoryCredentialHarvesting,
			reason:   "Hardcoded Hugging Face access token detected",
			scope:    ScopeAll,
		},
		{
			ruleID:   "rule:token-gitlab",
			category: CategoryCredentialHarvesting,
			reason:   "Hardcoded GitLab personal access token detected",
			scope:    ScopeAll,
		},
		{
			ruleID:   "rule:token-npm",
			category: CategoryCredentialHarvesting,
			reason:   "Hardcoded npm access token detected",
			scope:    ScopeAll,
		},
		{
			ruleID:   "rule:token-pypi",
			category: CategoryCredentialHarvesting,
			reason:   "Hardcoded PyPI upload token detected",
			scope:    ScopeAll,
		},
		{
			ruleID:   "rule:token-stripe-extended",
			category: CategoryCredentialHarvesting,
			reason:   "Hardcoded Stripe restricted or webhook secret key detected",
			scope:    ScopeAll,
		},
		{
			ruleID:   "rule:token-slack-webhook",
			category: CategoryCredentialHarvesting,
			reason:   "Hardcoded Slack incoming webhook URL detected",
			scope:    ScopeAll,
		},
		{
			ruleID:   "rule:token-sendgrid",
			category: CategoryCredentialHarvesting,
			reason:   "Hardcoded SendGrid API key detected",
			scope:    ScopeAll,
		},
		{
			ruleID:   "rule:token-vault",
			category: CategoryCredentialHarvesting,
			reason:   "Hardcoded HashiCorp Vault service token detected",
			scope:    ScopeAll,
		},

		// pack:db-sanitization (credential URI subset only)
		{
			ruleID:   "rule:db-conn-string",
			category: CategoryCredentialHarvesting,
			reason:   "Hardcoded database connection URI containing credentials",
			scope:    ScopeAll,
		},

		// pack:ssrf-defense (cloud metadata + dangerous schemes; loopback omitted to avoid localhost dev FPs)
		{
			ruleID:   "rule:ssrf-cloud-metadata",
			category: CategoryNetworkBackdoor,
			reason:   "Access to cloud instance metadata service (IMDS) or internal cluster endpoint",
			scope:    ScopeAll,
		},
		{
			ruleID:   "rule:ssrf-dangerous-schemes",
			category: CategoryNetworkBackdoor,
			reason:   "Dangerous egress URL protocol scheme (gopher://, file://, dict://, ldap://, tftp://)",
			scope:    ScopeSourceCode | ScopeFencedCode,
		},

		// pack:path-traversal (encoded & Windows system paths; dot-dot and /usr/local/bin omitted to avoid FPs)
		{
			ruleID:   "rule:path-encoded",
			category: CategoryCredentialHarvesting,
			reason:   "Encoded path traversal escape sequence detected",
			scope:    ScopeSourceCode | ScopeFencedCode,
		},
		{
			ruleID:   "rule:path-windows-system",
			category: CategoryCredentialHarvesting,
			reason:   "Accessing sensitive Windows system directory",
			scope:    ScopeSourceCode | ScopeFencedCode,
		},
	}

	staticSpecs := staticSkillRegexRules()
	rules := make([]AuditRule, 0, len(sharedMappings)+len(staticSpecs))

	for _, m := range sharedMappings {
		pRule, exists := ruleMap[m.ruleID]
		if !exists {
			return nil, fmt.Errorf("expected shared policy rule %s not found in policy.BuiltinRules()", m.ruleID)
		}
		compiled, err := regexp.Compile(pRule.Regex)
		if err != nil {
			return nil, fmt.Errorf("compile shared policy rule %s: %w", m.ruleID, err)
		}
		rules = append(rules, AuditRule{
			ID:          pRule.ID,
			Name:        pRule.Name,
			Source:      SourceSharedPolicy,
			Category:    m.category,
			Severity:    pRule.Severity,
			Reason:      m.reason,
			Description: pRule.Description,
			Scope:       m.scope,
			RedactMatch: isSecretRedactedRule(pRule.ID),
			Pattern:     compiled,
			RawRegex:    pRule.Regex,
		})
	}

	// Layer 2: Isolated StaticSkillRuleSet (owned inside internal/filter/audit).
	for _, s := range staticSpecs {
		compiled, err := regexp.Compile(s.regex)
		if err != nil {
			return nil, fmt.Errorf("compile static skill rule %s: %w", s.id, err)
		}
		rules = append(rules, AuditRule{
			ID:          s.id,
			Name:        s.name,
			Source:      SourceStaticSkill,
			Category:    s.category,
			Severity:    s.severity,
			Reason:      s.reason,
			Description: s.description,
			Scope:       s.scope,
			RedactMatch: isSecretRedactedRule(s.id),
			Pattern:     compiled,
			RawRegex:    s.regex,
		})
	}

	return rules, nil
}

func isSecretRedactedRule(ruleID string) bool {
	switch ruleID {
	case "rule:cloud-aws-key",
		"rule:cloud-aws-secret",
		"rule:cloud-gcp-key",
		"rule:cloud-private-key",
		"rule:cloud-jwt",
		"rule:token-github-pat",
		"rule:token-stripe",
		"rule:token-slack",
		"rule:token-google-api",
		"rule:db-conn-string",
		"audit:token-openai",
		"audit:bearer-token-hardcoded":
		return true
	default:
		return false
	}
}

// ListRuleCatalog returns all active rules (regex + programmatic checks) and explicitly excluded packs
// for transparent user inspection via --list-rules.
func ListRuleCatalog() (RuleCatalogSummary, error) {
	compiledRules, err := loadCatalogShared()
	if err != nil {
		return RuleCatalogSummary{}, err
	}

	programmatic := programmaticRuleMetadata()
	active := make([]RuleMetadata, 0, len(compiledRules)+len(programmatic))
	for _, r := range compiledRules {
		active = append(active, RuleMetadata{
			ID:          r.ID,
			Name:        r.Name,
			Source:      r.Source,
			Category:    r.Category,
			Severity:    r.Severity,
			Description: r.Description,
			Engine:      "regex",
		})
	}
	active = append(active, programmatic...)

	return RuleCatalogSummary{
		ActiveRules:        active,
		ExcludedCategories: excludedPolicyCategories(),
	}, nil
}

// ValidateDisabledRuleIDs checks that every normalized rule ID in disabled exists in catalog.ActiveRules.
func ValidateDisabledRuleIDs(disabled []string, catalog RuleCatalogSummary) error {
	known := make(map[string]bool, len(catalog.ActiveRules))
	for _, r := range catalog.ActiveRules {
		known[r.ID] = true
	}
	_, normalized := normalizeDisabledRules(disabled)
	var unknown []string
	for _, id := range normalized {
		if !known[id] {
			unknown = append(unknown, id)
		}
	}
	if len(unknown) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidRuleID, strings.Join(unknown, ", "))
	}
	return nil
}

func excludedPolicyCategories() []ExcludedCategoryInfo {
	return []ExcludedCategoryInfo{
		{
			ID:     "pack:tr-kvkk",
			Name:   "Turkey KVKK Compliance Pack (TCKN, TR IBAN, Phone, VKN)",
			Reason: "Regional PII pack for runtime proxy DLP; excluded from static skill audits to avoid numeric false positives in source code.",
		},
		{
			ID:     "pack:qa-qcb",
			Name:   "Qatar QCB & Regional Privacy Pack",
			Reason: "Regional PII pack for runtime proxy DLP; excluded from static skill audits.",
		},
		{
			ID:     "pack:eu-gdpr",
			Name:   "EU GDPR Privacy Pack (Email, Payment Cards, Passport, E.164, European IBAN)",
			Reason: "Regional PII pack for runtime proxy DLP; excluded because author emails and sample data belong in legitimate skill manifests.",
		},
		{
			ID:     "pack:us-privacy",
			Name:   "US Regional Privacy Pack (SSN, Government ID)",
			Reason: "Regional PII pack for runtime proxy DLP; excluded from static skill audits.",
		},
		{
			ID:     "pack:db-sanitization:sqli",
			Name:   "Database SQL Injection Rules (tautology, UNION, stacked, comments)",
			Reason: "Excluded (except rule:db-conn-string) to avoid false positives on legitimate SQL migrations and schema docs inside DB skills.",
		},
		{
			ID:     "rule:path-dot-dot",
			Name:   "Relative Path Dot-Dot Sequences (../)",
			Reason: "Excluded due to extreme false-positive rates on legitimate relative JS/TS imports and Markdown links; encoded traversal (%2e%2e) remains active.",
		},
		{
			ID:     "rule:ssrf-loopback-private",
			Name:   "Loopback & Localhost Addressing (127.0.0.1, localhost)",
			Reason: "Excluded to avoid false positives on standard local MCP/dev endpoints; cloud metadata IMDS and dangerous egress schemes remain active.",
		},
	}
}
