package main

import (
	"bytes"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FaradAiLab/FaradAiWire/internal/auth"
)

type mcpRoundTripFunc func(*http.Request) (*http.Response, error)

func (f mcpRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestCLI_MCPRevisionCommands_RouteViaAdminAPI(t *testing.T) {
	var seenMethods, seenPaths, seenAuth []string
	mockClient := &http.Client{
		Transport: mcpRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			seenMethods = append(seenMethods, r.Method)
			seenPaths = append(seenPaths, r.URL.Path)
			seenAuth = append(seenAuth, r.Header.Get("Authorization"))
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"status":"ok"}`)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	cases := []struct {
		subcmd string
		args   []string
		method string
		path   string
	}{
		{"versions", []string{"fs_mcp", "--token", "secret-key"}, http.MethodGet, "/admin/protocols/fs_mcp/revisions"},
		{"promote", []string{"fs_mcp", "rev-2", "--acknowledge-partial-scan", "--token", "secret-key"}, http.MethodPost, "/admin/protocols/fs_mcp/revisions/rev-2/promote"},
		{"rollback", []string{"fs_mcp", "rev-1", "--token", "secret-key"}, http.MethodPost, "/admin/protocols/fs_mcp/revisions/rev-1/rollback"},
		{"revoke", []string{"fs_mcp", "rev-2", "--reason", "cve", "--token", "secret-key"}, http.MethodPost, "/admin/protocols/fs_mcp/revisions/rev-2/revoke"},
	}

	for _, tc := range cases {
		var out, errBuf bytes.Buffer
		code := executeMCPRevisionSubcommand(tc.subcmd, tc.args, &out, &errBuf, mockClient)
		if code != 0 {
			t.Fatalf("%s failed code=%d stderr=%s", tc.subcmd, code, errBuf.String())
		}
	}

	if len(seenPaths) != len(cases) {
		t.Fatalf("expected %d API calls, got %d", len(cases), len(seenPaths))
	}
	for i, tc := range cases {
		if seenMethods[i] != tc.method || seenPaths[i] != tc.path || seenAuth[i] != "Bearer secret-key" {
			t.Errorf("case %s mismatch: method=%s path=%s auth=%s", tc.subcmd, seenMethods[i], seenPaths[i], seenAuth[i])
		}
	}

	// Refuse plaintext HTTP to non-loopback host
	if _, err := newMCPAdminClient("http://evil.example.com:19415", "tok", mockClient); err == nil {
		t.Fatal("expected error refusing plaintext HTTP to non-loopback admin host")
	}
}

func TestNewMCPAdminClient_UnifiedAuthPrecedence(t *testing.T) {
	home := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", home)
	keysPath := filepath.Join(home, "keys", "api_keys.json")
	ks, err := auth.NewFileKeyStore(keysPath)
	if err != nil {
		t.Fatalf("NewFileKeyStore: %v", err)
	}
	localAdminKey, _, err := ks.GenerateKey("bootstrap-admin", auth.DefaultAdminRole, "*")
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	mockClient := &http.Client{
		Transport: mcpRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{}`)), Header: make(http.Header)}, nil
		}),
	}

	t.Run("explicit flag wins over envs and local keystore", func(t *testing.T) {
		t.Setenv("ADMIN_API_KEY", "env-admin-key")
		t.Setenv("FARADAIWIRE_ADMIN_TOKEN", "legacy-env-token")
		cli, err := newMCPAdminClient("http://127.0.0.1:19415", "flag-token", mockClient)
		if err != nil {
			t.Fatalf("newMCPAdminClient: %v", err)
		}
		if cli.token != "flag-token" {
			t.Fatalf("token = %q, want flag-token", cli.token)
		}
	})

	t.Run("ADMIN_API_KEY wins over legacy FARADAIWIRE_ADMIN_TOKEN and local keystore", func(t *testing.T) {
		t.Setenv("ADMIN_API_KEY", "env-admin-key")
		t.Setenv("FARADAIWIRE_ADMIN_TOKEN", "legacy-env-token")
		cli, err := newMCPAdminClient("http://127.0.0.1:19415", "", mockClient)
		if err != nil {
			t.Fatalf("newMCPAdminClient: %v", err)
		}
		if cli.token != "env-admin-key" {
			t.Fatalf("token = %q, want env-admin-key", cli.token)
		}
	})

	t.Run("FARADAIWIRE_ADMIN_TOKEN remains backward-compatible fallback", func(t *testing.T) {
		t.Setenv("ADMIN_API_KEY", "")
		t.Setenv("FARADAIWIRE_ADMIN_TOKEN", "legacy-env-token")
		cli, err := newMCPAdminClient("http://127.0.0.1:19415", "", mockClient)
		if err != nil {
			t.Fatalf("newMCPAdminClient: %v", err)
		}
		if cli.token != "legacy-env-token" {
			t.Fatalf("token = %q, want legacy-env-token", cli.token)
		}
	})

	t.Run("loopback target falls back to local keystore Admin key", func(t *testing.T) {
		t.Setenv("ADMIN_API_KEY", "")
		t.Setenv("FARADAIWIRE_ADMIN_TOKEN", "")
		for _, target := range []string{"http://127.0.0.1:19415", "http://localhost:19415", "http://[::1]:19415"} {
			cli, err := newMCPAdminClient(target, "", mockClient)
			if err != nil {
				t.Fatalf("newMCPAdminClient(%s): %v", target, err)
			}
			if cli.token != localAdminKey {
				t.Fatalf("target %s token = %q, want local keystore Admin key", target, cli.token)
			}
		}
	})

	t.Run("non-loopback target never loads local keystore Admin key", func(t *testing.T) {
		t.Setenv("ADMIN_API_KEY", "")
		t.Setenv("FARADAIWIRE_ADMIN_TOKEN", "")
		cli, err := newMCPAdminClient("https://gateway.example.com:19415", "", mockClient)
		if err != nil {
			t.Fatalf("newMCPAdminClient: %v", err)
		}
		if cli.token != "" {
			t.Fatalf("expected empty token for non-loopback target without explicit/env key, got %q", cli.token)
		}
	})
}
