package admin

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/FaradAiLab/FaradAiWire/internal/filter/dlp"
	"github.com/FaradAiLab/FaradAiWire/internal/policy"
)

const (
	maxSimulatePayloadBytes = 256 * 1024
	maxSimulateFilterIDs    = 200
	maxSimulateMatches      = 500
)

type simulateAPIError struct {
	status  int
	code    string
	message string
}

// PolicySimulateRequest defines the payload and optional rule/pack scope for stateless Go RE2 DLP simulation.
type PolicySimulateRequest struct {
	Payload string   `json:"payload"`
	RuleIDs []string `json:"rule_ids,omitempty"`
	PackIDs []string `json:"pack_ids,omitempty"`
}

// PolicySimulateMatch describes a single rule match inside the simulated payload using UTF-16 offsets for JS UI parity.
type PolicySimulateMatch struct {
	RuleID        string `json:"rule_id"`
	RuleName      string `json:"rule_name"`
	Category      string `json:"category"`
	Action        string `json:"action"`
	Direction     string `json:"direction,omitempty"`
	Severity      string `json:"severity,omitempty"`
	CWE           string `json:"cwe,omitempty"`
	Validator     string `json:"validator,omitempty"`
	MatchText     string `json:"match_text"`
	Index         int    `json:"index"`
	End           int    `json:"end"`
	Canonicalized bool   `json:"canonicalized,omitempty"`
}

// PolicySimulateResponse returns the Go RE2 DLP evaluation verdict, sanitized output, and individual match details.
type PolicySimulateResponse struct {
	Status         string                `json:"status"`
	Engine         string                `json:"engine"`
	Verdict        string                `json:"verdict"`
	Blocked        bool                  `json:"blocked"`
	BlockingRule   string                `json:"blocking_rule,omitempty"`
	RequiresHITL   bool                  `json:"requires_hitl"`
	HITLRule       string                `json:"hitl_rule,omitempty"`
	Audited        bool                  `json:"audited"`
	AuditedRules   []string              `json:"audited_rules,omitempty"`
	Modified       bool                  `json:"modified"`
	MaskedRules    []string              `json:"masked_rules,omitempty"`
	MaskedText     string                `json:"masked_text"`
	Matches        []PolicySimulateMatch `json:"matches"`
	RulesEvaluated int                   `json:"rules_evaluated"`
}

// handlePolicySimulate executes stateless Go RE2 DLP evaluation against a sample payload:
//
//	POST /admin/policies/simulate
func (a *AdminServer) handlePolicySimulate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	store := a.requirePolicyStore(w)
	if store == nil {
		return
	}

	var req PolicySimulateRequest
	if err := decodeJSON(w, r, maxAdminBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "Failed to decode simulate payload: "+err.Error())
		return
	}

	if len(req.Payload) > maxSimulatePayloadBytes {
		writeError(w, http.StatusBadRequest, "PAYLOAD_TOO_LARGE", "Simulation payload exceeds 256KB limit")
		return
	}

	rules, apiErr := resolveSimulationRules(r.Context(), store, req.RuleIDs, req.PackIDs)
	if apiErr != nil {
		writeError(w, apiErr.status, apiErr.code, apiErr.message)
		return
	}

	compiled := make([]dlp.CompiledPattern, 0, len(rules))
	compiledMeta := make([]policy.DlpPatternRule, 0, len(rules))
	for _, rule := range rules {
		re, err := regexp.Compile(rule.Regex)
		if err != nil {
			continue
		}
		valFn, _, _ := dlp.LookupValidator(rule.Validator)
		cp := dlp.CompiledPattern{
			RuleID:          rule.ID,
			Name:            rule.Name,
			Regex:           re,
			Action:          rule.DefaultAction,
			Direction:       rule.Direction,
			Validator:       rule.Validator,
			ValidatorFn:     valFn,
			ContextKeywords: rule.ContextKeywords,
			CWE:             rule.CWE,
			Severity:        rule.Severity,
		}
		cp.Prepare()
		compiled = append(compiled, cp)
		compiledMeta = append(compiledMeta, rule)
	}

	matches := make([]PolicySimulateMatch, 0)
	if req.Payload != "" {
		pureASCII := isPureASCII(req.Payload)
		var utf16Offsets []int

		canonicalVariants := dlp.CanonicalizePayload(req.Payload)
		var extraVariants []string
		if len(canonicalVariants) > 1 {
			extraVariants = canonicalVariants[1:]
		}

		for i, pat := range compiled {
			if len(matches) >= maxSimulateMatches {
				break
			}
			rule := compiledMeta[i]
			matchedDirect := false

			remaining := maxSimulateMatches - len(matches)
			subMatches := pat.Regex.FindAllStringSubmatchIndex(req.Payload, remaining)
			prefixIdx := pat.Regex.SubexpIndex("prefix")
			for _, m := range subMatches {
				if len(m) < 2 || m[0] >= m[1] {
					continue
				}
				valueStart := m[0]
				if prefixIdx > 0 && 2*prefixIdx+1 < len(m) && m[2*prefixIdx] >= 0 {
					valueStart = m[2*prefixIdx+1]
				}
				if !dlp.MatchPassesPattern(&pat, req.Payload, valueStart, m[1], "") {
					continue
				}
				matchedDirect = true
				startIdx, endIdx := valueStart, m[1]
				if !pureASCII {
					if utf16Offsets == nil {
						utf16Offsets = buildUTF16OffsetTable(req.Payload)
					}
					startIdx = utf16Offsets[valueStart]
					endIdx = utf16Offsets[m[1]]
				}
				matches = append(matches, PolicySimulateMatch{
					RuleID:    rule.ID,
					RuleName:  rule.Name,
					Category:  rule.Category,
					Action:    string(rule.DefaultAction),
					Direction: string(rule.Direction),
					Severity:  rule.Severity,
					CWE:       rule.CWE,
					Validator: rule.Validator,
					MatchText: req.Payload[valueStart:m[1]],
					Index:     startIdx,
					End:       endIdx,
				})
				if len(matches) >= maxSimulateMatches {
					break
				}
			}

			// Canonicalized (URL-decoded) matching mirrors dlp.Sanitize Passes 1/1.5/2
			// (block, hitl, audit); Pass 3 (mask) operates strictly on raw input.
			if !matchedDirect && pat.Action != dlp.ActionMask && len(extraVariants) > 0 && len(matches) < maxSimulateMatches {
				for _, variant := range extraVariants {
					sub := pat.Regex.FindAllStringSubmatchIndex(variant, -1)
					found := false
					for _, m := range sub {
						if len(m) < 2 || m[0] >= m[1] {
							continue
						}
						valueStart := m[0]
						if prefixIdx > 0 && 2*prefixIdx+1 < len(m) && m[2*prefixIdx] >= 0 {
							valueStart = m[2*prefixIdx+1]
						}
						if dlp.MatchPassesPattern(&pat, variant, valueStart, m[1], "") {
							found = true
							break
						}
					}
					if found {
						matches = append(matches, PolicySimulateMatch{
							RuleID:        rule.ID,
							RuleName:      rule.Name,
							Category:      rule.Category,
							Action:        string(rule.DefaultAction),
							Direction:     string(rule.Direction),
							Severity:      rule.Severity,
							CWE:           rule.CWE,
							Validator:     rule.Validator,
							MatchText:     "(URL-decoded match)",
							Index:         -1,
							End:           -1,
							Canonicalized: true,
						})
						break
					}
				}
			}
		}
	}

	san := dlp.Sanitize(req.Payload, compiled)

	verdict := "allow"
	switch {
	case san.Blocked:
		verdict = "block"
	case san.RequiresHITL:
		verdict = "hitl"
	case san.Modified:
		verdict = "mask"
	case san.Audited:
		verdict = "audit"
	}

	writeJSON(w, http.StatusOK, PolicySimulateResponse{
		Status:         "ok",
		Engine:         "go-re2",
		Verdict:        verdict,
		Blocked:        san.Blocked,
		BlockingRule:   san.BlockingRule,
		RequiresHITL:   san.RequiresHITL,
		HITLRule:       san.HITLRule,
		Audited:        san.Audited,
		AuditedRules:   san.AuditedRules,
		Modified:       san.Modified,
		MaskedRules:    san.MaskedRules,
		MaskedText:     san.Output,
		Matches:        matches,
		RulesEvaluated: len(compiled),
	})
}

func validateAndDedupeIDs(ids []string, kind string) ([]string, *simulateAPIError) {
	if len(ids) > maxSimulateFilterIDs {
		return nil, &simulateAPIError{
			status:  http.StatusBadRequest,
			code:    "TOO_MANY_IDS",
			message: "Simulation " + kind + " exceeds maximum limit of 200 items",
		}
	}
	seen := make(map[string]struct{}, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if err := policy.ValidateIdentifier(id); err != nil {
			return nil, &simulateAPIError{
				status:  http.StatusBadRequest,
				code:    "INVALID_IDENTIFIER",
				message: err.Error(),
			}
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out, nil
}

func resolveSimulationRules(
	ctx context.Context,
	store policy.Store,
	ruleIDs []string,
	packIDs []string,
) ([]policy.DlpPatternRule, *simulateAPIError) {
	uniqueRuleIDs, apiErr := validateAndDedupeIDs(ruleIDs, "rule_ids")
	if apiErr != nil {
		return nil, apiErr
	}
	uniquePackIDs, apiErr := validateAndDedupeIDs(packIDs, "pack_ids")
	if apiErr != nil {
		return nil, apiErr
	}

	if len(uniqueRuleIDs) == 0 && len(uniquePackIDs) == 0 {
		rules, err := store.ListRules(ctx, "")
		if err != nil {
			return nil, &simulateAPIError{http.StatusInternalServerError, "LIST_RULES_FAILED", err.Error()}
		}
		return rules, nil
	}

	seenRules := make(map[string]struct{})
	out := make([]policy.DlpPatternRule, 0, len(uniqueRuleIDs))
	addUnique := func(r policy.DlpPatternRule) {
		if _, exists := seenRules[r.ID]; exists {
			return
		}
		seenRules[r.ID] = struct{}{}
		out = append(out, r)
	}

	for _, id := range uniqueRuleIDs {
		rule, err := store.GetRule(ctx, id)
		if err != nil {
			if errors.Is(err, policy.ErrRuleNotFound) {
				return nil, &simulateAPIError{http.StatusNotFound, "RULE_NOT_FOUND", "Rule with ID " + id + " was not found"}
			}
			return nil, &simulateAPIError{http.StatusInternalServerError, "GET_RULE_FAILED", err.Error()}
		}
		addUnique(*rule)
	}

	for _, packID := range uniquePackIDs {
		pack, err := store.GetPack(ctx, packID)
		if err != nil {
			if errors.Is(err, policy.ErrPackNotFound) {
				return nil, &simulateAPIError{http.StatusNotFound, "PACK_NOT_FOUND", "Policy pack with ID " + packID + " was not found"}
			}
			return nil, &simulateAPIError{http.StatusInternalServerError, "GET_PACK_FAILED", err.Error()}
		}
		if len(pack.Rules) > 0 {
			for _, r := range pack.Rules {
				addUnique(r)
			}
			continue
		}
		for _, ruleID := range pack.RuleIDs {
			if _, exists := seenRules[ruleID]; exists {
				continue
			}
			rule, err := store.GetRule(ctx, ruleID)
			if err != nil {
				if errors.Is(err, policy.ErrRuleNotFound) {
					continue
				}
				return nil, &simulateAPIError{http.StatusInternalServerError, "GET_RULE_FAILED", err.Error()}
			}
			addUnique(*rule)
		}
	}

	return out, nil
}

func isPureASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// buildUTF16OffsetTable maps every UTF-8 byte boundary in s to its UTF-16 code unit offset
// so JavaScript String.prototype.substring aligns accurately on non-ASCII text.
func buildUTF16OffsetTable(s string) []int {
	table := make([]int, len(s)+1)
	u16 := 0
	for i, r := range s {
		n := utf16.RuneLen(r)
		if n < 0 {
			n = 1
		}
		table[i] = u16
		u16 += n
	}
	table[len(s)] = u16
	return table
}
