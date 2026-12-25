//go:build windows

package mcpprobe

import (
	"context"
	"fmt"
	"os/exec"
)

type windowsProbeSandbox struct{}

func newPlatformProbeSandbox() ProbeSandbox {
	return &windowsProbeSandbox{}
}

func (s *windowsProbeSandbox) BackendName() string {
	return "windows_appcontainer"
}

func (s *windowsProbeSandbox) SelfTest(context.Context) error {
	// AppContainer ACL setup requires explicit runtime profile provisioning;
	// degrade cleanly to Tier 2 (awaiting_probe_auth) fail-closed until configured.
	return fmt.Errorf("%w: Windows AppContainer runtime profile not provisioned; explicit Tier 2 probe authorization required", ErrSandboxUnavailable)
}

func (s *windowsProbeSandbox) WrapCommand(context.Context, string, []string, string, string) (*exec.Cmd, func(), error) {
	return nil, nil, ErrSandboxUnavailable
}
