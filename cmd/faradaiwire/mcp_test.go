package main

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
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
