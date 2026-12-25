package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"
)

type mcpAdminClient struct {
	baseURL string
	token   string
	http    *http.Client
}

func newMCPAdminClient(adminURL, token string, customClient *http.Client) (*mcpAdminClient, error) {
	base := strings.TrimRight(strings.TrimSpace(adminURL), "/")
	if base == "" {
		base = strings.TrimRight(strings.TrimSpace(os.Getenv("FARADAIWIRE_ADMIN_URL")), "/")
	}
	if base == "" {
		base = "http://127.0.0.1:19415"
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid admin URL %q", base)
	}
	host := strings.ToLower(u.Hostname())
	isLoopback := host == "127.0.0.1" || host == "localhost" || host == "::1"
	if strings.EqualFold(u.Scheme, "http") && !isLoopback {
		return nil, fmt.Errorf("refusing plaintext HTTP to non-loopback admin host %q (use https://)", host)
	}
	if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("unsupported admin URL scheme %q", u.Scheme)
	}

	tok := strings.TrimSpace(token)
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv("ADMIN_API_KEY"))
	}
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv("FARADAIWIRE_ADMIN_TOKEN"))
	}
	if tok == "" && isLoopback {
		tok = resolveAdminBearerTokenWithKeysPath(nil, true, "")
	}

	cli := customClient
	if cli == nil {
		cli = &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return &mcpAdminClient{
		baseURL: base,
		token:   tok,
		http:    cli,
	}, nil
}

func (c *mcpAdminClient) doJSON(ctx context.Context, method, path string, body interface{}) (int, []byte, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, r)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	return resp.StatusCode, data, err
}

type mcpRevisionFlags struct {
	adminURL string
	token    string
	version  string
	reason   string
	ackPart  bool
	pos      []string
}

func parseFlagValue(args []string, idx int, name string) (string, int, bool) {
	a := args[idx]
	if a == "--"+name || a == "-"+name {
		if idx+1 < len(args) {
			return args[idx+1], idx + 1, true
		}
		return "", idx, true
	}
	if strings.HasPrefix(a, "--"+name+"=") {
		return strings.TrimPrefix(a, "--"+name+"="), idx, true
	}
	return "", idx, false
}

func parseMCPRevisionFlags(args []string) (mcpRevisionFlags, bool, error) {
	var flags mcpRevisionFlags
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-h" || a == "--help" {
			return flags, true, nil
		}
		if val, next, ok := parseFlagValue(args, i, "admin-url"); ok {
			flags.adminURL, i = val, next
			continue
		}
		if val, next, ok := parseFlagValue(args, i, "token"); ok {
			flags.token, i = val, next
			continue
		}
		if val, next, ok := parseFlagValue(args, i, "version"); ok {
			flags.version, i = val, next
			continue
		}
		if val, next, ok := parseFlagValue(args, i, "reason"); ok {
			flags.reason, i = val, next
			continue
		}
		if a == "--acknowledge-partial-scan" {
			flags.ackPart = true
			continue
		}
		if strings.HasPrefix(a, "-") {
			return flags, false, fmt.Errorf("unknown flag %q", a)
		}
		flags.pos = append(flags.pos, a)
	}
	return flags, false, nil
}

func buildMCPRevisionRequest(subcmd string, flags mcpRevisionFlags) (method, path string, body interface{}, err error) {
	if len(flags.pos) == 0 {
		return "", "", nil, fmt.Errorf("faradaiwire mcp %s requires <tool-source-id>", subcmd)
	}
	base := "/admin/protocols/" + url.PathEscape(flags.pos[0]) + "/revisions"

	switch subcmd {
	case "versions":
		return http.MethodGet, base, nil, nil
	case "check":
		return http.MethodPost, base + "/check", map[string]any{}, nil
	case "stage":
		return http.MethodPost, base + "/stage", map[string]any{
			"pinned_version": flags.version,
			"reason":         flags.reason,
		}, nil
	case "pin":
		if len(flags.pos) < 2 && flags.version == "" {
			return "", "", nil, fmt.Errorf("faradaiwire mcp pin requires <tool-source-id> <version>")
		}
		pinVer := flags.version
		if pinVer == "" {
			pinVer = flags.pos[1]
		}
		return http.MethodPost, base + "/stage", map[string]any{
			"pinned_version": pinVer,
			"reason":         "cli pin " + pinVer,
		}, nil
	case "authorize-probe", "diff", "report", "promote", "reject", "rollback", "revoke":
		revID := "latest"
		if len(flags.pos) >= 2 {
			revID = url.PathEscape(flags.pos[1])
		} else if subcmd != "rollback" {
			return "", "", nil, fmt.Errorf("faradaiwire mcp %s requires <tool-source-id> <revision-id>", subcmd)
		}
		target := base + "/" + revID + "/" + subcmd
		switch subcmd {
		case "diff", "report":
			return http.MethodGet, target, nil, nil
		case "authorize-probe":
			return http.MethodPost, target, map[string]any{}, nil
		case "promote":
			return http.MethodPost, target, map[string]any{
				"acknowledge_partial_scan": flags.ackPart,
				"reason":                   flags.reason,
			}, nil
		default: // reject, rollback, revoke
			return http.MethodPost, target, map[string]any{"reason": flags.reason}, nil
		}
	default:
		return "", "", nil, fmt.Errorf("unknown mcp subcommand: %s", subcmd)
	}
}

func executeMCPRevisionSubcommand(subcmd string, args []string, stdout, stderr io.Writer, customClient *http.Client) int {
	flags, showHelp, err := parseMCPRevisionFlags(args)
	if showHelp {
		printMCPUsage(stdout)
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}

	method, path, body, err := buildMCPRevisionRequest(subcmd, flags)
	if err != nil {
		if strings.HasPrefix(err.Error(), "unknown mcp subcommand:") {
			fmt.Fprintf(stderr, "Unknown mcp subcommand: %s\n", subcmd)
		} else {
			fmt.Fprintf(stderr, "Error: %v\n", err)
		}
		return 1
	}

	client, err := newMCPAdminClient(flags.adminURL, flags.token, customClient)
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}

	status, resp, err := client.doJSON(context.Background(), method, path, body)
	if err != nil {
		fmt.Fprintf(stderr, "Error calling Admin API: %v\n", err)
		return 1
	}
	if status >= 400 {
		fmt.Fprintf(stderr, "Admin API returned HTTP %d: %s\n", status, strings.TrimSpace(string(resp)))
		return 1
	}

	var pretty bytes.Buffer
	if json.Indent(&pretty, resp, "", "  ") == nil {
		_, _ = stdout.Write(pretty.Bytes())
		_, _ = fmt.Fprintln(stdout)
	} else {
		_, _ = stdout.Write(resp)
	}
	return 0
}

func printFullMCPUsage(out io.Writer) {
	fmt.Fprintln(out, "Usage:")
	fmt.Fprintln(out, "  faradaiwire mcp <subcommand> [arguments] [flags]")
	fmt.Fprintln(out)
	fmt.Fprintln(out, "Subcommands:")
	w := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "  versions <id>\tList all revisions for a Tool Source via :19415 Admin API")
	fmt.Fprintln(w, "  check <id>\tRun an on-demand Zero-Egress update check for a Tool Source")
	fmt.Fprintln(w, "  stage <id> [--version <v>]\tStage a new immutable revision without activating it")
	fmt.Fprintln(w, "  authorize-probe <id> <rev>\tApprove Tier 2 unsandboxed probe for awaiting_probe_auth revision")
	fmt.Fprintln(w, "  diff <id> <rev>\tInspect side-by-side ContractDiff and Schema Widening alerts")
	fmt.Fprintln(w, "  report <id> <rev>\tInspect unified Phase A + Phase B security scan reports")
	fmt.Fprintln(w, "  promote <id> <rev>\tPromote a scanned revision to active with graceful cutover")
	fmt.Fprintln(w, "  reject <id> <rev>\tReject and purge a staged revision (preserving DuckDB audit)")
	fmt.Fprintln(w, "  rollback <id> [<rev>]\tRoll back immediately to an archived revision")
	fmt.Fprintln(w, "  revoke <id> <rev>\tRevoke a compromised revision (auto-rollback/suspend + denylist)")
	fmt.Fprintln(w, "  pin <id> <version>\tStage and pin a specific package version for review")
	fmt.Fprintln(w, "  approve-baseline <target-id>\tList, approve, or reset inline stdio-proxy schema baselines")
	_ = w.Flush()
}
