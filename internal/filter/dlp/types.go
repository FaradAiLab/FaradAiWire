package dlp

import (
	"context"
	"fmt"
	"regexp"
	"strings"
)

// Action represents the policy enforcement action when a DLP pattern matches.
type Action string

const (
	ActionMask  Action = "mask"
	ActionBlock Action = "block"
	ActionHITL  Action = "hitl"
	ActionAudit Action = "audit"
)

// ParseAction normalizes and validates a DLP action string.
// Empty string defaults to ActionMask for backward compatibility.
// Unknown actions (including Guard-only "verify") fail closed with an error.
func ParseAction(raw string) (Action, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	if norm == "" {
		return ActionMask, nil
	}
	switch Action(norm) {
	case ActionMask, ActionBlock, ActionHITL, ActionAudit:
		return Action(norm), nil
	default:
		return "", fmt.Errorf("invalid DLP action %q: must be one of mask, block, hitl, audit", raw)
	}
}

// RuleDirection specifies which pipeline phase(s) a rule applies to.
type RuleDirection string

const (
	DirectionBoth     RuleDirection = "both"
	DirectionRequest  RuleDirection = "request"
	DirectionResponse RuleDirection = "response"
)

// NormalizeDirection parses a rule direction string, returning (dir, valid).
// Empty string and "both" map to DirectionBoth (valid=true).
// Unrecognized values fail closed to DirectionBoth with valid=false so callers can warn.
func NormalizeDirection(raw string) (RuleDirection, bool) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	switch norm {
	case "", string(DirectionBoth):
		return DirectionBoth, true
	case string(DirectionRequest):
		return DirectionRequest, true
	case string(DirectionResponse):
		return DirectionResponse, true
	default:
		return DirectionBoth, false
	}
}

// AppliesToRequest reports whether a rule with this direction executes on tool requests.
func (d RuleDirection) AppliesToRequest() bool {
	return d != DirectionResponse
}

// AppliesToResponse reports whether a rule with this direction executes on tool responses.
func (d RuleDirection) AppliesToResponse() bool {
	return d != DirectionRequest
}

// AppliesTo reports whether a rule with this direction executes for the target pipeline direction.
func (d RuleDirection) AppliesTo(dir RuleDirection) bool {
	switch dir {
	case DirectionRequest:
		return d.AppliesToRequest()
	case DirectionResponse:
		return d.AppliesToResponse()
	default:
		return true
	}
}

// CompiledPattern encapsulates an immutable regular expression rule with its associated action, direction, and optional validator guards.
type CompiledPattern struct {
	Regex                *regexp.Regexp
	RuleID               string
	Name                 string
	Action               Action
	Direction            RuleDirection
	Placeholder          string
	Validator            string
	ValidatorFn          MatchValidator
	ContextKeywords      []string
	CWE                  string
	Severity             string
	prepared             bool
	formattedPlaceholder string
	prefixGroupIdx       int
	lowerContextKeywords []string
}

// Prepare precomputes hot-path metadata (placeholder text, prefix capture group index,
// and lowercased context keywords) so per-request scanning avoids repeated allocations.
func (p *CompiledPattern) Prepare() {
	if p == nil {
		return
	}
	p.formattedPlaceholder = FormatPlaceholder(p.Name, p.Placeholder)
	if p.Regex != nil {
		p.prefixGroupIdx = p.Regex.SubexpIndex("prefix")
	} else {
		p.prefixGroupIdx = -1
	}
	if len(p.ContextKeywords) > 0 {
		kws := make([]string, 0, len(p.ContextKeywords))
		for _, kw := range p.ContextKeywords {
			if k := strings.ToLower(strings.TrimSpace(kw)); k != "" {
				kws = append(kws, k)
			}
		}
		p.lowerContextKeywords = kws
	} else {
		p.lowerContextKeywords = nil
	}
	p.prepared = true
}

func (p *CompiledPattern) resolvedPlaceholder() string {
	if p.prepared {
		return p.formattedPlaceholder
	}
	return FormatPlaceholder(p.Name, p.Placeholder)
}

func (p *CompiledPattern) prefixIndex() int {
	if p.prepared {
		return p.prefixGroupIdx
	}
	if p.Regex == nil {
		return -1
	}
	return p.Regex.SubexpIndex("prefix")
}

func (p *CompiledPattern) contextKeywordsLower() []string {
	if p.prepared {
		return p.lowerContextKeywords
	}
	if len(p.ContextKeywords) == 0 {
		return nil
	}
	kws := make([]string, 0, len(p.ContextKeywords))
	for _, kw := range p.ContextKeywords {
		if k := strings.ToLower(strings.TrimSpace(kw)); k != "" {
			kws = append(kws, k)
		}
	}
	return kws
}

// DirectionFlags defines bitmask flags for directional tool exemptions.
type DirectionFlags uint8

const (
	FlagExemptRequest  DirectionFlags = 1 << 0
	FlagExemptResponse DirectionFlags = 1 << 1
)

// RuleSet holds the resolved DLP rules and tool exemptions for an execution context.
type RuleSet struct {
	Enabled        bool
	Patterns       []CompiledPattern
	ToolExemptions map[string]DirectionFlags
}

// IsExempt reports whether the specified tool is exempt in the given direction.
func (r RuleSet) IsExempt(toolName string, flag DirectionFlags) bool {
	if toolName == "" || len(r.ToolExemptions) == 0 {
		return false
	}
	flags, exists := r.ToolExemptions[toolName]
	return exists && (flags&flag != 0)
}

// RuleProvider abstracts the retrieval and caching of DLP rules (Dependency Inversion Principle).
type RuleProvider interface {
	ResolveRules(ctx context.Context) RuleSet
}

// Reloader defines an optional interface for providers supporting manual cache eviction.
type Reloader interface {
	Reload(agentName string)
}

// ReloaderFunc allows using ordinary functions as DLP Reloader implementations.
type ReloaderFunc func(agentName string)

// Reload calls f(agentName).
func (f ReloaderFunc) Reload(agentName string) {
	f(agentName)
}
