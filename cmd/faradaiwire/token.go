package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/FaradAiLab/FaradAiWire/internal/auth"
	"github.com/FaradAiLab/FaradAiWire/internal/config"
)

func executeToken(args []string, out, errOut io.Writer) int {
	if out == nil {
		out = os.Stdout
	}
	if errOut == nil {
		errOut = os.Stderr
	}

	fs := flag.NewFlagSet("token", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "Path to YAML configuration file")
	jsonOutput := fs.Bool("json", false, "Emit JSON formatted token metadata and Magic Link")
	rotate := fs.Bool("rotate", false, "Atomically revoke existing Admin keys and generate a fresh Bootstrap Master Key")
	hostOverride := fs.String("host", "", "Host name for Magic Link URL (defaults to localhost when bound to 0.0.0.0)")
	portOverride := fs.Int("port", 0, "Admin port override for Magic Link URL")

	if handledHelp, code := parseStrictFlags(fs, args, printTokenUsage, out, errOut); handledHelp || code != 0 {
		return code
	}
	if err := validateExplicitFlagNonEmpty(fs, "config", *cfgPath); err != nil {
		fmt.Fprintf(errOut, "Error: %v\n", err)
		return 1
	}
	if err := validateExplicitPort(fs, "port", *portOverride); err != nil {
		fmt.Fprintf(errOut, "Error: %v\n", err)
		return 1
	}

	cfg, _, cfgErr := loadCLIReadOnlyConfig(*cfgPath)
	if cfgErr != nil {
		fmt.Fprintf(errOut, "Error: Failed to load config: %v\n", cfgErr)
		return 1
	}
	if cfg == nil {
		cfg = &config.Config{}
	}

	keysPath := cfg.GetAPIKeysPath()
	ks, err := auth.NewFileKeyStore(keysPath)
	if err != nil {
		fmt.Fprintf(errOut, "Error: Failed to read keystore at %s: %v\n", keysPath, err)
		return 1
	}

	var adminMeta *auth.KeyMetadata
	if *rotate {
		_, rec, rotErr := ks.RotateAdminKey("bootstrap-admin")
		if rotErr != nil {
			fmt.Fprintf(errOut, "Error: Failed to rotate Bootstrap Master Key in %s: %v\n", keysPath, rotErr)
			return 1
		}
		adminMeta = rec.ToMetadata()
	} else {
		adminMeta = findActiveAdminKey(ks)
	}
	if adminMeta == nil || strings.TrimSpace(adminMeta.RawKey) == "" {
		fmt.Fprintf(errOut, "No active Bootstrap Master Key found in %s. Start FaradAiWire ('faradaiwire run') first.\n", keysPath)
		return 1
	}

	scheme := "http"
	if cfg.AdminTLS.Enabled {
		scheme = "https"
	}
	host := strings.TrimSpace(*hostOverride)
	if host != "" {
		var hostErr error
		host, hostErr = validateAndNormalizeTokenHost(host)
		if hostErr != nil {
			fmt.Fprintf(errOut, "Error: %v\n", hostErr)
			return 1
		}
	} else {
		host = normalizePublicAdminHost(cfg.GetAdminHost())
	}
	port := cfg.GetAdminPort()
	if *portOverride > 0 {
		port = *portOverride
	}

	magicLink := fmt.Sprintf("%s://%s/admin/dashboard?token=%s", scheme, net.JoinHostPort(host, strconv.Itoa(port)), url.QueryEscape(adminMeta.RawKey))

	if *jsonOutput {
		payload := map[string]string{
			"key_id":     adminMeta.ID,
			"name":       adminMeta.Name,
			"role":       adminMeta.Role,
			"agent_name": adminMeta.AgentName,
			"api_key":    adminMeta.RawKey,
			"magic_link": magicLink,
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(payload); err != nil {
			fmt.Fprintf(errOut, "Error: Failed to encode JSON output: %v\n", err)
			return 1
		}
		return 0
	}

	if *rotate {
		fmt.Fprintln(out, "\nFaradAiWire Bootstrap Master Key (Admin) — Rotated")
		fmt.Fprintln(out, "==================================================")
	} else {
		fmt.Fprintln(out, "\nFaradAiWire Bootstrap Master Key (Admin)")
		fmt.Fprintln(out, "========================================")
	}
	fmt.Fprintf(out, "  Key ID      : %s\n", adminMeta.ID)
	fmt.Fprintf(out, "  Role / Scope: %s (%s)\n", adminMeta.Role, adminMeta.AgentName)
	fmt.Fprintf(out, "  API Key     : %s\n", adminMeta.RawKey)
	fmt.Fprintf(out, "  Magic Link  : %s\n", magicLink)
	if !cfg.IsStdioAllowed() && *portOverride <= 0 {
		fmt.Fprintf(out, "  Note        : %s\n", auth.TokenRecoveryPortHint(port))
	}
	fmt.Fprintln(out)
	return 0
}

func validateAndNormalizeTokenHost(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.ContainsAny(trimmed, " \t\r\n/?#@") || strings.Contains(trimmed, "://") {
		return "", fmt.Errorf("invalid --host %q: expected hostname or IP address without scheme, userinfo, or path", raw)
	}
	normalized := normalizePublicAdminHost(trimmed)
	if strings.ContainsAny(normalized, "[]") {
		return "", fmt.Errorf("invalid --host %q: malformed brackets", raw)
	}
	if strings.Contains(normalized, ":") && net.ParseIP(normalized) == nil {
		return "", fmt.Errorf("invalid --host %q: specify port via --port instead", raw)
	}
	return normalized, nil
}

func findActiveAdminKey(ks auth.KeyStore) *auth.KeyMetadata {
	if ks == nil {
		return nil
	}
	var candidates []*auth.KeyMetadata
	for _, k := range ks.ListKeys() {
		if k != nil && !k.Revoked && auth.IsAdminRole(k.Role) && strings.TrimSpace(k.RawKey) != "" {
			candidates = append(candidates, k)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	sort.Slice(candidates, func(i, j int) bool {
		if !candidates[i].CreatedAt.Equal(candidates[j].CreatedAt) {
			return candidates[i].CreatedAt.Before(candidates[j].CreatedAt)
		}
		return candidates[i].ID < candidates[j].ID
	})
	return candidates[0]
}

func normalizePublicAdminHost(host string) string {
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	switch h {
	case "", "0.0.0.0", "::":
		return "localhost"
	default:
		return h
	}
}
