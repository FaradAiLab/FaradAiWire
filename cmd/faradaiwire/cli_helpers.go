package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/config"
)

// parseStrictFlags parses flags with Go's stdlib FlagSet while enforcing the CLI
// entry-point contract: help flags (-h/--help/-help/help) at any position emit
// usage once to stdout and exit 0, and unexpected positional arguments or flag
// errors write to stderr and exit 1.
func parseStrictFlags(
	fs *flag.FlagSet,
	args []string,
	printUsage func(io.Writer),
	stdout, stderr io.Writer,
) (handledHelp bool, exitCode int) {
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}
	if len(args) > 0 && isHelpArg(args[0]) {
		if printUsage != nil {
			printUsage(stdout)
		}
		return true, 0
	}

	fs.SetOutput(io.Discard)
	fs.Usage = func() {}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if printUsage != nil {
				printUsage(stdout)
			}
			return true, 0
		}
		fmt.Fprintf(stderr, "Error: %v\n\n", err)
		if printUsage != nil {
			printUsage(stderr)
		}
		return false, 1
	}

	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "Error: unexpected argument(s): %s\n\n", strings.Join(fs.Args(), " "))
		if printUsage != nil {
			printUsage(stderr)
		}
		return false, 1
	}

	return false, 0
}

// isFlagSet reports whether flagName was explicitly provided on fs.
func isFlagSet(fs *flag.FlagSet, flagName string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == flagName {
			found = true
		}
	})
	return found
}

// validateExplicitFlagNonEmpty fails when an explicitly provided string flag is blank.
func validateExplicitFlagNonEmpty(fs *flag.FlagSet, flagName, val string) error {
	if isFlagSet(fs, flagName) && strings.TrimSpace(val) == "" {
		return fmt.Errorf("flag --%s requires a non-empty value", flagName)
	}
	return nil
}

// validateExplicitPort fails when an explicitly provided port flag is outside 1..65535.
func validateExplicitPort(fs *flag.FlagSet, flagName string, port int) error {
	if isFlagSet(fs, flagName) && (port < 1 || port > 65535) {
		return fmt.Errorf("invalid --%s %d: port must be between 1 and 65535", flagName, port)
	}
	return nil
}

// loadCLIReadOnlyConfig loads configuration without creating files or directories on disk.
// When explicitPath is non-empty, tilde paths are expanded and missing/invalid files fail closed.
// When explicitPath is empty, discovery follows security-hardened precedence:
// ~/.faradaiwire/config.yaml -> ./config.yaml.
func loadCLIReadOnlyConfig(explicitPath string) (*config.Config, bool, error) {
	trimmed := strings.TrimSpace(explicitPath)
	if trimmed != "" {
		expanded := config.ExpandHomePath(trimmed)
		return loadCLIReadOnlyConfigFromPath(expanded, true)
	}

	candidates := []string{
		filepath.Join(config.DefaultFaradAiWireDir(), "config.yaml"),
		"config.yaml",
	}
	for _, cand := range candidates {
		cfg, found, err := loadCLIReadOnlyConfigFromPath(cand, false)
		if err != nil {
			return nil, false, fmt.Errorf("load %s: %w", cand, err)
		}
		if found {
			return cfg, true, nil
		}
	}

	return nil, false, nil
}

// loadCLIHomeOnlyReadOnlyConfig loads only ~/.faradaiwire/config.yaml without touching disk
// or trusting CWD ./config.yaml (for IDE-invoked client commands such as connect).
func loadCLIHomeOnlyReadOnlyConfig() (*config.Config, bool, error) {
	homeCfgPath := filepath.Join(config.DefaultFaradAiWireDir(), "config.yaml")
	cfg, found, err := loadCLIReadOnlyConfigFromPath(homeCfgPath, false)
	if err != nil {
		return nil, false, fmt.Errorf("load %s: %w", homeCfgPath, err)
	}
	return cfg, found, nil
}

func loadCLIReadOnlyConfigFromPath(path string, failIfMissing bool) (*config.Config, bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		if failIfMissing {
			return nil, false, err
		}
		return nil, false, nil
	}
	if info.IsDir() {
		if failIfMissing {
			return nil, false, fmt.Errorf("config path %q is a directory", path)
		}
		return nil, false, nil
	}
	cfg, loadErr := config.NewYAMLConfigProvider(path).Load()
	if loadErr != nil {
		return nil, false, loadErr
	}
	return cfg, true, nil
}

// mergeGuardConfigPath reconciles leading (`guard -config <p> <subcmd>`) and trailing
// (`guard <subcmd> -config <p>`) config flags, failing on conflicting non-empty paths.
func mergeGuardConfigPath(pre, post string) (string, error) {
	if pre == "" {
		return post, nil
	}
	if post != "" && post != pre {
		return "", errors.New("conflicting -config flags before and after guard subcommand")
	}
	return pre, nil
}

// newAdminHTTPTransport creates an isolated transport trusting cfg.AdminTLS.CertFile
// (in addition to system CAs) with TLS 1.2+ enforcement.
func newAdminHTTPTransport(cfg *config.Config, disableKeepAlives bool) *http.Transport {
	transport, ok := http.DefaultTransport.(*http.Transport)
	var cloned *http.Transport
	if ok && transport != nil {
		cloned = transport.Clone()
	} else {
		cloned = &http.Transport{}
	}
	cloned.DisableKeepAlives = disableKeepAlives

	if cfg != nil && cfg.AdminTLS.Enabled && strings.TrimSpace(cfg.AdminTLS.CertFile) != "" {
		certPath := config.ExpandHomePath(strings.TrimSpace(cfg.AdminTLS.CertFile))
		if pemBytes, err := os.ReadFile(certPath); err == nil {
			pool, err := x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if pool.AppendCertsFromPEM(pemBytes) {
				if cloned.TLSClientConfig == nil {
					cloned.TLSClientConfig = &tls.Config{}
				} else {
					cloned.TLSClientConfig = cloned.TLSClientConfig.Clone()
				}
				if cloned.TLSClientConfig.MinVersion < tls.VersionTLS12 {
					cloned.TLSClientConfig.MinVersion = tls.VersionTLS12
				}
				cloned.TLSClientConfig.RootCAs = pool
			}
		}
	}
	return cloned
}

// newAdminHTTPClient creates an HTTP client for Admin API requests that refuses
// cross-host redirects and honors configured self-signed Admin TLS certificates.
func newAdminHTTPClient(cfg *config.Config, timeout time.Duration, disableKeepAlives bool) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		Transport:     newAdminHTTPTransport(cfg, disableKeepAlives),
		CheckRedirect: blockRedirects,
	}
}

// extractGuardPreFlags extracts leading -config / --config / help flags appearing
// before the guard subcommand so both `guard -config <p> list` and `guard list -config <p>` work.
func extractGuardPreFlags(args []string) (configPath string, rest []string, showHelp bool, err error) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if isHelpArg(arg) {
			return "", nil, true, nil
		}
		switch {
		case arg == "-config" || arg == "--config":
			if i+1 >= len(args) {
				return "", nil, false, fmt.Errorf("flag needs an argument: %s", arg)
			}
			next := args[i+1]
			if isHelpArg(next) {
				return "", nil, true, nil
			}
			if strings.HasPrefix(next, "-") || strings.TrimSpace(next) == "" {
				return "", nil, false, fmt.Errorf("flag needs an argument: %s", arg)
			}
			configPath = next
			i++
		case strings.HasPrefix(arg, "-config=") || strings.HasPrefix(arg, "--config="):
			parts := strings.SplitN(arg, "=", 2)
			if strings.TrimSpace(parts[1]) == "" {
				return "", nil, false, fmt.Errorf("flag %s requires a non-empty value", parts[0])
			}
			configPath = parts[1]
		case strings.HasPrefix(arg, "-"):
			return "", nil, false, fmt.Errorf("unknown flag: %s", arg)
		default:
			return configPath, args[i:], false, nil
		}
	}
	return configPath, nil, false, nil
}

// isStrictLoopbackHost returns true only for explicit loopback hostnames or IPs
// (localhost, 127.0.0.0/8, ::1). Unspecified bind addresses (0.0.0.0, ::, empty)
// return false so outbound client commands never treat them as loopback.
func isStrictLoopbackHost(host string) bool {
	trimmed := strings.TrimSpace(host)
	trimmed = strings.TrimPrefix(strings.TrimSuffix(trimmed, "]"), "[")
	if trimmed == "" {
		return false
	}
	lower := strings.TrimSuffix(strings.ToLower(trimmed), ".")
	if lower == "localhost" {
		return true
	}
	if ip := net.ParseIP(trimmed); ip != nil {
		return ip.IsLoopback()
	}
	return false
}
