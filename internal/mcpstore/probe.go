package mcpstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/FaradAiLab/FaradAiWire/internal/filter/contract"
	"github.com/FaradAiLab/FaradAiWire/internal/mcpprobe"
	"github.com/FaradAiLab/FaradAiWire/internal/revision"
)

// ErrProbeAuthRequired indicates Phase B stopped fail-closed in awaiting_probe_auth and requires
// explicit operator authorization before executing the staged artifact's probe.
var ErrProbeAuthRequired = errors.New("probe requires explicit human authorization (awaiting_probe_auth)")

// ProbeFunc allows injecting a custom sandboxed probe implementation in tests.
type ProbeFunc func(ctx context.Context, req mcpprobe.SandboxedStdioProbeRequest) (*mcpprobe.SandboxedStdioProbeResult, error)

// SetProbeSandbox configures a custom Tier 1 OS probe sandbox (primarily for tests).
func (s *Store) SetProbeSandbox(sb mcpprobe.ProbeSandbox) {
	s.sandbox = sb
}

// SetProbeFunc overrides the Phase B stdio prober (primarily for tests).
func (s *Store) SetProbeFunc(fn ProbeFunc) {
	s.probeFn = fn
}

// ProbePhaseB implements revision.ArtifactStager.ProbePhaseB enforcing the tiered Phase B gate:
//  1. If Phase A produced any CRITICAL or HIGH findings and !opts.AuthorizeUnsandboxed,
//     halt fail-closed in awaiting_probe_auth with zero v2 execution.
//  2. If Tier 1 OS sandbox SelfTest fails and !opts.AuthorizeUnsandboxed,
//     halt fail-closed in awaiting_probe_auth with zero v2 execution.
//  3. Otherwise run credential-free ProbeStdioSandboxed (zero prod secrets / AuthToken).
//  4. If Tier 1 probe fails (e.g. requires network or credentials) and !opts.AuthorizeUnsandboxed,
//     return awaiting_probe_auth so the operator can authorize Tier 2 explicitly.
func (s *Store) ProbePhaseB(ctx context.Context, artifact *revision.StagedArtifact, opts revision.ProbePhaseBOptions) (*revision.PhaseBResult, error) {
	if artifact == nil || artifact.LaunchSpec == nil {
		return nil, errors.New("staged artifact launch_spec is required for Phase B probe")
	}

	// Gate 1: Run Phase A static audit check before any Phase B execution.
	if !opts.AuthorizeUnsandboxed {
		phaseA, err := s.AuditPhaseA(ctx, artifact)
		if err != nil {
			return nil, fmt.Errorf("phase A pre-probe audit failed: %w", err)
		}
		for _, f := range phaseA.Findings {
			if f.Severity == contract.SeverityCritical || f.Severity == contract.SeverityHigh {
				return &revision.PhaseBResult{
					AwaitingProbeAuth: true,
					ProbeAuthReason:   fmt.Sprintf("phase_a_%s_finding:%s", f.Severity, f.RuleID),
				}, nil
			}
		}
	}

	sb := s.sandbox
	if sb == nil {
		sb = mcpprobe.NewOSProbeSandbox()
	}

	// Gate 2: Tier 1 OS sandbox SelfTest check (zero execution if unavailable and unauthorized).
	if !opts.AuthorizeUnsandboxed {
		if sb == nil {
			return &revision.PhaseBResult{
				AwaitingProbeAuth: true,
				ProbeAuthReason:   "tier1_os_sandbox_unavailable",
			}, nil
		}
		if err := sb.SelfTest(ctx); err != nil {
			return &revision.PhaseBResult{
				AwaitingProbeAuth: true,
				ProbeAuthReason:   fmt.Sprintf("tier1_os_sandbox_selftest_failed:%v", err),
			}, nil
		}
	}

	probeFn := s.probeFn
	if probeFn == nil {
		probeFn = mcpprobe.ProbeStdioSandboxed
	}

	probeRes, err := probeFn(ctx, mcpprobe.SandboxedStdioProbeRequest{
		Command:              artifact.LaunchSpec.Command,
		Args:                 artifact.LaunchSpec.BaseArgs,
		VersionDir:           artifact.ArtifactDir,
		AuthorizeUnsandboxed: opts.AuthorizeUnsandboxed,
		Sandbox:              sb,
	})
	if err != nil {
		if errors.Is(err, mcpprobe.ErrSandboxUnavailable) && !opts.AuthorizeUnsandboxed {
			return &revision.PhaseBResult{
				AwaitingProbeAuth: true,
				ProbeAuthReason:   "tier1_os_sandbox_unavailable",
			}, nil
		}
		if !opts.AuthorizeUnsandboxed {
			return &revision.PhaseBResult{
				AwaitingProbeAuth: true,
				ProbeAuthReason:   fmt.Sprintf("tier1_probe_failed:%v", err),
			}, nil
		}
		return nil, fmt.Errorf("phase B probe failed: %w", err)
	}

	rawTools := make([]json.RawMessage, 0, len(probeRes.Tools))
	for _, t := range probeRes.Tools {
		if b, mErr := json.Marshal(t); mErr == nil {
			rawTools = append(rawTools, json.RawMessage(b))
		}
	}

	return &revision.PhaseBResult{
		ProtocolVersion:   "2025-06-18",
		RawTools:          rawTools,
		SandboxTier:       probeRes.SandboxTier,
		AwaitingProbeAuth: false,
	}, nil
}
