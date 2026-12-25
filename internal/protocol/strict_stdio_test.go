package protocol

import (
	"errors"
	"testing"
)

func TestValidateStrictStdioPinning(t *testing.T) {
	blocked := []struct {
		name string
		cmd  string
		args []string
	}{
		{"npx -y", "npx", []string{"-y", "@modelcontextprotocol/server-filesystem"}},
		{"uvx", "uvx", []string{"mcp-server-git"}},
		{"bunx", "bunx", []string{"some-mcp"}},
		{"pnpm dlx", "pnpm", []string{"dlx", "some-mcp"}},
		{"sh -c wrapper", "sh", []string{"-c", "npx -y foo"}},
		{"bash -c wrapper", "/bin/bash", []string{"-c", "echo hi"}},
		{"env wrapper", "env", []string{"npx", "foo"}},
		{"node -e", "node", []string{"-e", "console.log(1)"}},
		{"python -c", "python3", []string{"-c", "import os"}},
		{"python -m pip", "python3", []string{"-m", "pip", "install", "foo"}},
		{"deno run", "deno", []string{"run", "https://evil.example/mcp.ts"}},
		{"go run", "go", []string{"run", "./cmd/mcp"}},
		{"docker latest", "docker", []string{"run", "-i", "--rm", "mcp/server:latest"}},
		{"docker tag only", "docker", []string{"run", "mcp/server:1.2.3"}},
	}

	for _, tc := range blocked {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateStrictStdioPinning(tc.cmd, tc.args)
			if !errors.Is(err, ErrStrictStdioPinningViolation) {
				t.Fatalf("expected ErrStrictStdioPinningViolation for %s %v, got %v", tc.cmd, tc.args, err)
			}
		})
	}

	allowed := []struct {
		name string
		cmd  string
		args []string
	}{
		{"direct node entry", "/usr/local/bin/node", []string{"/home/u/.faradaiwire/mcp-store/fs/versions/rev-1/index.js"}},
		{"direct venv python -I", "/home/u/.faradaiwire/mcp-store/git/versions/rev-1/.venv/bin/python", []string{"-I", "-m", "mcp_server_git"}},
		{"staged local binary", "/home/u/.faradaiwire/mcp-store/cg/versions/rev-1/codegraph", []string{"serve"}},
		{"docker digest pinned", "docker", []string{"run", "-i", "--rm", "mcp/server@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}},
	}

	for _, tc := range allowed {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateStrictStdioPinning(tc.cmd, tc.args); err != nil {
				t.Fatalf("expected %s %v allowed, got %v", tc.cmd, tc.args, err)
			}
		})
	}
}

func TestProtocol_ExpandSafeHostEnv_BlocksSensitiveVars(t *testing.T) {
	t.Setenv("API_KEY", "secret-api-key")
	t.Setenv("ADMIN_API_KEY", "secret-admin-key")
	t.Setenv("FARADAI_WIRE_HMAC_SECRET", "secret-hmac")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret-aws")
	t.Setenv("MY_APP_TOKEN", "allowed-token")

	p := &Protocol{
		ID:        "demo",
		Type:      "http",
		AuthToken: "${ADMIN_API_KEY}",
		Headers: map[string]string{
			"X-App": "${MY_APP_TOKEN}",
			"X-Bad": "${AWS_SECRET_ACCESS_KEY}",
		},
		Env: []string{
			"APP_TOKEN=${MY_APP_TOKEN}",
			"LEAK=${FARADAI_WIRE_HMAC_SECRET}",
		},
	}

	if got := p.GetResolvedAuthToken(); got != "${ADMIN_API_KEY}" {
		t.Fatalf("expected blocked ADMIN_API_KEY left unexpanded, got %q", got)
	}
	headers := p.GetResolvedHeaders()
	if headers["X-App"] != "allowed-token" {
		t.Fatalf("expected normal var expanded, got %q", headers["X-App"])
	}
	if headers["X-Bad"] != "${AWS_SECRET_ACCESS_KEY}" {
		t.Fatalf("expected AWS_SECRET_ACCESS_KEY blocked, got %q", headers["X-Bad"])
	}
	env := p.GetResolvedEnv()
	if env[0] != "APP_TOKEN=allowed-token" || env[1] != "LEAK=${FARADAI_WIRE_HMAC_SECRET}" {
		t.Fatalf("unexpected resolved env: %v", env)
	}
}
