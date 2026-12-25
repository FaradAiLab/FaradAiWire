package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/config"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/audit"
	"github.com/FaradAiLab/FaradAiWire/internal/gateway"
	"github.com/FaradAiLab/FaradAiWire/internal/logger"
	"github.com/FaradAiLab/FaradAiWire/internal/processguard"
)

var version = config.Version

func init() {
	if v := strings.TrimSpace(version); v != "" && v != config.Version {
		config.RuntimeVersion = v
	}
}

// isHelpArg returns true if the argument represents a standard help request.
func isHelpArg(arg string) bool {
	return arg == "-h" || arg == "--help" || arg == "-help" || arg == "help"
}

type auditCLIOptions struct {
	Targets       []string
	ListRules     bool
	Format        string // "text" | "json" | "sarif"
	FailOn        string
	DisabledRules []string
	Timeout       time.Duration
	ShowHelp      bool
}

// parseAuditArgsV2 extracts targets, output format, severity gate, disabled rules, and timeout independently of flag order.
func parseAuditArgsV2(args []string) (auditCLIOptions, error) {
	opts := auditCLIOptions{
		Format:  "text",
		FailOn:  audit.SeverityHigh,
		Timeout: audit.DefaultRemoteTimeout,
	}

	formatExplicit := false
	jsonExplicit := false
	endOfFlags := false

	takeValue := func(flagName string, i *int) (string, error) {
		if *i+1 >= len(args) {
			return "", fmt.Errorf("flag %s requires a value", flagName)
		}
		*i++
		return args[*i], nil
	}

	readFlagValue := func(arg string, i *int) (string, error) {
		if strings.Contains(arg, "=") {
			return strings.SplitN(arg, "=", 2)[1], nil
		}
		return takeValue(arg, i)
	}

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !endOfFlags {
			if arg == "--" {
				endOfFlags = true
				continue
			}
			if arg == "-h" || arg == "--help" || arg == "-help" {
				opts.ShowHelp = true
				return opts, nil
			}
			if arg == "help" && i == 0 && len(opts.Targets) == 0 && !opts.ListRules {
				if _, statErr := os.Stat(arg); statErr != nil {
					opts.ShowHelp = true
					return opts, nil
				}
			}

			switch {
			case arg == "-list-rules" || arg == "--list-rules":
				opts.ListRules = true
				continue

			case strings.HasPrefix(arg, "-list-rules=") || strings.HasPrefix(arg, "--list-rules="):
				parts := strings.SplitN(arg, "=", 2)
				parsedBool, bErr := strconv.ParseBool(parts[1])
				if bErr != nil {
					return opts, fmt.Errorf("invalid boolean value %q for %s", parts[1], parts[0])
				}
				opts.ListRules = parsedBool
				continue

			case arg == "-json" || arg == "--json":
				if formatExplicit && opts.Format != "json" {
					return opts, fmt.Errorf("conflicting flags: --json cannot be combined with --format %s", opts.Format)
				}
				opts.Format = "json"
				jsonExplicit = true
				continue

			case strings.HasPrefix(arg, "-json=") || strings.HasPrefix(arg, "--json="):
				parts := strings.SplitN(arg, "=", 2)
				parsedBool, bErr := strconv.ParseBool(parts[1])
				if bErr != nil {
					return opts, fmt.Errorf("invalid boolean value %q for %s", parts[1], parts[0])
				}
				if parsedBool {
					if formatExplicit && opts.Format != "json" {
						return opts, fmt.Errorf("conflicting flags: %s cannot be combined with --format %s", arg, opts.Format)
					}
					opts.Format = "json"
					jsonExplicit = true
				} else if !formatExplicit {
					opts.Format = "text"
				}
				continue

			case arg == "-format" || arg == "--format" || strings.HasPrefix(arg, "-format=") || strings.HasPrefix(arg, "--format="):
				val, vErr := readFlagValue(arg, &i)
				if vErr != nil {
					return opts, vErr
				}
				norm := strings.ToLower(strings.TrimSpace(val))
				if norm != "text" && norm != "json" && norm != "sarif" {
					return opts, fmt.Errorf("invalid format %q: expected text, json, or sarif", val)
				}
				if jsonExplicit && norm != "json" {
					return opts, fmt.Errorf("conflicting flags: --json cannot be combined with --format %s", norm)
				}
				opts.Format = norm
				formatExplicit = true
				continue

			case arg == "-fail-on" || arg == "--fail-on" || strings.HasPrefix(arg, "-fail-on=") || strings.HasPrefix(arg, "--fail-on="):
				val, vErr := readFlagValue(arg, &i)
				if vErr != nil {
					return opts, vErr
				}
				sev, sErr := audit.ParseSeverity(val)
				if sErr != nil {
					return opts, sErr
				}
				opts.FailOn = sev
				continue

			case arg == "-disable-rule" || arg == "--disable-rule" || strings.HasPrefix(arg, "-disable-rule=") || strings.HasPrefix(arg, "--disable-rule="):
				val, vErr := readFlagValue(arg, &i)
				if vErr != nil {
					return opts, vErr
				}
				parts := strings.Split(val, ",")
				added := 0
				for _, p := range parts {
					trimmed := strings.TrimSpace(p)
					if trimmed != "" {
						opts.DisabledRules = append(opts.DisabledRules, trimmed)
						added++
					}
				}
				if added == 0 {
					return opts, errors.New("--disable-rule requires a non-empty rule ID")
				}
				continue

			case arg == "-timeout" || arg == "--timeout" || strings.HasPrefix(arg, "-timeout=") || strings.HasPrefix(arg, "--timeout="):
				val, vErr := readFlagValue(arg, &i)
				if vErr != nil {
					return opts, vErr
				}
				dur, dErr := time.ParseDuration(strings.TrimSpace(val))
				if dErr != nil || dur <= 0 {
					return opts, fmt.Errorf("invalid timeout %q: expected positive Go duration (e.g. 30s, 1m)", val)
				}
				opts.Timeout = dur
				continue

			case strings.HasPrefix(arg, "-"):
				return opts, fmt.Errorf("unknown flag: %s", arg)
			}
		}

		opts.Targets = append(opts.Targets, arg)
	}

	if opts.ListRules {
		if len(opts.Targets) > 0 {
			return opts, errors.New("--list-rules does not accept positional target arguments")
		}
		if formatExplicit && opts.Format == "sarif" {
			return opts, errors.New("--list-rules supports text or json output, not --format sarif")
		}
	}

	return opts, nil
}

// parseGuardModelArgs extracts target model ID and optional config path independently of argument ordering.
func parseGuardModelArgs(args []string) (modelID string, configPath string, showHelp bool, err error) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "-h" || arg == "--help" || arg == "-help" || (arg == "help" && i == 0 && modelID == "") {
			return "", "", true, nil
		}
		if arg == "-config" || arg == "--config" {
			if i+1 >= len(args) {
				return "", "", false, fmt.Errorf("flag needs an argument: %s", arg)
			}
			next := args[i+1]
			if next == "-h" || next == "--help" || next == "-help" {
				return "", "", true, nil
			}
			if strings.HasPrefix(next, "-") || strings.TrimSpace(next) == "" {
				return "", "", false, fmt.Errorf("flag needs an argument: %s", arg)
			}
			i++
			configPath = next
		} else if strings.HasPrefix(arg, "-config=") || strings.HasPrefix(arg, "--config=") {
			parts := strings.SplitN(arg, "=", 2)
			if strings.TrimSpace(parts[1]) == "" {
				return "", "", false, fmt.Errorf("flag %s requires a non-empty value", parts[0])
			}
			configPath = parts[1]
		} else if strings.HasPrefix(arg, "-") {
			return "", "", false, fmt.Errorf("unknown flag: %s", arg)
		} else if modelID == "" {
			modelID = arg
		} else {
			return "", "", false, fmt.Errorf("unexpected argument: %s", arg)
		}
	}
	return modelID, configPath, false, nil
}

func main() {
	code := runCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	if code != 0 {
		os.Exit(code)
	}
}

// runCLI parses arguments and dispatches commands. It accepts streams for full unit testability.
func runCLI(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printRootUsage(stderr)
		return 1
	}
	if isHelpArg(args[0]) {
		if args[0] == "help" && len(args) == 2 && !isHelpArg(args[1]) {
			return runCLI([]string{args[1], "--help"}, stdin, stdout, stderr)
		}
		if len(args) > 1 {
			fmt.Fprintf(stderr, "Error: unexpected argument(s): %s\n\n", strings.Join(args[1:], " "))
			printRootUsage(stderr)
			return 1
		}
		printRootUsage(stdout)
		return 0
	}

	switch args[0] {
	case "run":
		opts, showHelp, parseCode := parseRunFlagsWithStreams(args[1:], stdout, stderr)
		if showHelp {
			return 0
		}
		if parseCode != 0 {
			return parseCode
		}
		executeRun(opts)
		return 0

	case "adopt":
		fs := flag.NewFlagSet("adopt", flag.ContinueOnError)
		defaultDataDir := config.DefaultFaradAiWireDir()
		cfgPath := fs.String("config", "", "Path to YAML configuration file")
		rollback := fs.Bool("rollback", false, "Revert client configurations back to pristine pre-adoption backups")
		dryRun := fs.Bool("dry-run", false, "Preview planned adoption changes without mutating files on disk")
		yes := fs.Bool("yes", false, "Automatically accept all adoption prompts without interactive confirmation")
		fs.BoolVar(yes, "y", false, "Alias for --yes")
		allowUnpinned := fs.Bool("allow-unpinned", false, "Allow importing unpinned npx/uvx/bunx stdio servers with unpinned_legacy warning")
		workspace := fs.Bool("workspace", false, "Also scan workspace-local ./.cursor/mcp.json (confirm untrusted workspace commands carefully)")
		servers := fs.String("servers", "", "Comma-separated list of MCP server names to adopt (default: all discovered)")
		probeTimeout := fs.Duration("probe-timeout", 0, "Override per-server MCP tool discovery probe timeout (e.g. 10s)")
		backupDir := fs.String("backup-dir", "", "Custom directory to store client configuration backups")
		protocolsDir := fs.String("protocols-dir", filepath.Join(defaultDataDir, "protocols"), "Directory to store imported Tool Sources")
		agentsDir := fs.String("agents-dir", filepath.Join(defaultDataDir, "agents"), "Directory to store client Security Profiles")
		if handledHelp, code := parseStrictFlags(fs, args[1:], printAdoptUsage, stdout, stderr); handledHelp || code != 0 {
			return code
		}
		if err := validateExplicitFlagNonEmpty(fs, "config", *cfgPath); err != nil {
			fmt.Fprintf(stderr, "Error: %v\n", err)
			return 1
		}
		var protocolsDirExplicit, agentsDirExplicit bool
		var rollbackIncompatible []string
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "protocols-dir":
				protocolsDirExplicit = true
				rollbackIncompatible = append(rollbackIncompatible, "--protocols-dir")
			case "agents-dir":
				agentsDirExplicit = true
				rollbackIncompatible = append(rollbackIncompatible, "--agents-dir")
			case "servers":
				rollbackIncompatible = append(rollbackIncompatible, "--servers")
			case "probe-timeout":
				rollbackIncompatible = append(rollbackIncompatible, "--probe-timeout")
			case "workspace":
				rollbackIncompatible = append(rollbackIncompatible, "--workspace")
			}
		})
		return executeAdoptWithStreams(adoptOptions{
			configPath:           *cfgPath,
			rollback:             *rollback,
			dryRun:               *dryRun,
			yes:                  *yes,
			allowUnpinned:        *allowUnpinned,
			workspace:            *workspace,
			servers:              *servers,
			probeTimeout:         *probeTimeout,
			backupDir:            *backupDir,
			protocolsDir:         *protocolsDir,
			protocolsDirExplicit: protocolsDirExplicit,
			agentsDir:            *agentsDir,
			agentsDirExplicit:    agentsDirExplicit,
			rollbackIncompatible: rollbackIncompatible,
		}, stdin, stdout, stderr)

	case "connect":
		fs := flag.NewFlagSet("connect", flag.ContinueOnError)
		profile := fs.String("profile", "default", "Target Security Profile name to route traffic through")
		host := fs.String("host", "127.0.0.1", "Gateway ingress host address (supports https:// prefix)")
		port := fs.Int("port", 0, "Gateway ingress port (default: configured listen_port or 19410)")
		token := fs.String("token", "", "Optional API bearer token")
		noSpawn := fs.Bool("no-spawn", false, "Do not auto-spawn the background daemon if offline")
		useTLS := fs.Bool("tls", false, "Connect to the gateway over HTTPS/TLS")
		if handledHelp, code := parseStrictFlags(fs, args[1:], printConnectUsage, stdout, stderr); handledHelp || code != 0 {
			return code
		}
		if err := validateExplicitFlagNonEmpty(fs, "profile", *profile); err != nil {
			fmt.Fprintf(stderr, "Error: %v\n", err)
			return 1
		}
		if err := validateExplicitPort(fs, "port", *port); err != nil {
			fmt.Fprintf(stderr, "Error: %v\n", err)
			return 1
		}
		return executeConnectWithOptions(connectOptions{
			profile: *profile,
			host:    *host,
			port:    *port,
			token:   *token,
			noSpawn: *noSpawn,
			useTLS:  *useTLS,
			in:      stdin,
			out:     stdout,
			errOut:  stderr,
		})

	case "export":
		return executeExport(args[1:], stdout, stderr)

	case "doctor":
		fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
		cfgPath := fs.String("config", "", "Path to YAML configuration file")
		if handledHelp, code := parseStrictFlags(fs, args[1:], printDoctorUsage, stdout, stderr); handledHelp || code != 0 {
			return code
		}
		if err := validateExplicitFlagNonEmpty(fs, "config", *cfgPath); err != nil {
			fmt.Fprintf(stderr, "Error: %v\n", err)
			return 1
		}
		return executeDoctor(*cfgPath, stdout)

	case "token":
		return executeToken(args[1:], stdout, stderr)

	case "audit":
		return executeAuditCommand(args[1:], stdout, stderr)

	case "mcp":
		return executeMCPCommand(args[1:], stdout, stderr)

	case "skill-audit":
		opts, err := parseAuditArgsV2(args[1:])
		if opts.ShowHelp {
			printSkillAuditUsage(stdout)
			return 0
		}
		isJSON := opts.Format == "json" || hasJSONFlag(args[1:])
		if err != nil {
			if isJSON {
				emitAuditJSONError(stdout, "", err.Error())
			} else {
				fmt.Fprintf(stderr, "Error: %v\n", err)
				printSkillAuditUsage(stderr)
			}
			return 1
		}
		if !opts.ListRules && len(opts.Targets) == 0 {
			msg := "skill-audit command requires at least one path or URL (or --list-rules). Usage: faradaiwire skill-audit <target>... [flags]"
			if isJSON {
				emitAuditJSONError(stdout, "", msg)
			} else {
				fmt.Fprintf(stderr, "Error: %s\n", msg)
			}
			return 1
		}
		return executeSkillAudit(opts, stdout, stderr)

	case "guard":
		preCfgPath, guardArgs, showHelp, preErr := extractGuardPreFlags(args[1:])
		if showHelp {
			printGuardUsageTo(stdout)
			return 0
		}
		if preErr != nil {
			fmt.Fprintf(stderr, "Error: %v\n\n", preErr)
			printGuardUsageTo(stderr)
			return 1
		}
		if len(guardArgs) == 0 {
			printGuardUsageTo(stderr)
			return 1
		}
		switch guardArgs[0] {
		case "list":
			fs := flag.NewFlagSet("guard list", flag.ContinueOnError)
			cfgPath := fs.String("config", "", "Path to YAML configuration file")
			if handledHelp, code := parseStrictFlags(fs, guardArgs[1:], printGuardListUsage, stdout, stderr); handledHelp || code != 0 {
				return code
			}
			if err := validateExplicitFlagNonEmpty(fs, "config", *cfgPath); err != nil {
				fmt.Fprintf(stderr, "Error: %v\n", err)
				return 1
			}
			effectiveCfg, mErr := mergeGuardConfigPath(preCfgPath, *cfgPath)
			if mErr != nil {
				fmt.Fprintf(stderr, "Error: %v\n", mErr)
				return 1
			}
			return executeGuardListWithStreams(effectiveCfg, stdout, stderr)

		case "status":
			fs := flag.NewFlagSet("guard status", flag.ContinueOnError)
			cfgPath := fs.String("config", "", "Path to YAML configuration file")
			if handledHelp, code := parseStrictFlags(fs, guardArgs[1:], printGuardStatusUsage, stdout, stderr); handledHelp || code != 0 {
				return code
			}
			if err := validateExplicitFlagNonEmpty(fs, "config", *cfgPath); err != nil {
				fmt.Fprintf(stderr, "Error: %v\n", err)
				return 1
			}
			effectiveCfg, mErr := mergeGuardConfigPath(preCfgPath, *cfgPath)
			if mErr != nil {
				fmt.Fprintf(stderr, "Error: %v\n", mErr)
				return 1
			}
			return executeGuardStatusWithStreams(effectiveCfg, stdout, stderr)

		case "install":
			modelID, cfgPath, showHelp, err := parseGuardModelArgs(guardArgs[1:])
			if showHelp {
				printGuardInstallUsage(stdout)
				return 0
			}
			if err != nil {
				fmt.Fprintf(stderr, "Error: %v\n", err)
				printGuardInstallUsage(stderr)
				return 1
			}
			if modelID == "" {
				fmt.Fprintln(stderr, "Error: install command requires a model ID. Usage: faradaiwire guard install <id> [--config <path>]")
				return 1
			}
			effectiveCfg, mErr := mergeGuardConfigPath(preCfgPath, cfgPath)
			if mErr != nil {
				fmt.Fprintf(stderr, "Error: %v\n", mErr)
				return 1
			}
			return executeGuardInstallWithStreams(effectiveCfg, modelID, stdout, stderr)

		case "uninstall":
			modelID, cfgPath, showHelp, err := parseGuardModelArgs(guardArgs[1:])
			if showHelp {
				printGuardUninstallUsage(stdout)
				return 0
			}
			if err != nil {
				fmt.Fprintf(stderr, "Error: %v\n", err)
				printGuardUninstallUsage(stderr)
				return 1
			}
			if modelID == "" {
				fmt.Fprintln(stderr, "Error: uninstall command requires a model ID. Usage: faradaiwire guard uninstall <id> [--config <path>]")
				return 1
			}
			effectiveCfg, mErr := mergeGuardConfigPath(preCfgPath, cfgPath)
			if mErr != nil {
				fmt.Fprintf(stderr, "Error: %v\n", mErr)
				return 1
			}
			return executeGuardUninstallWithStreams(effectiveCfg, modelID, stdout, stderr)

		default:
			fmt.Fprintf(stderr, "Unknown guard subcommand: %s\n\n", guardArgs[0])
			printGuardUsageTo(stderr)
			return 1
		}

	case "version":
		fs := flag.NewFlagSet("version", flag.ContinueOnError)
		if handledHelp, code := parseStrictFlags(fs, args[1:], printVersionUsage, stdout, stderr); handledHelp || code != 0 {
			return code
		}
		fmt.Fprintf(stdout, "FaradAiWire Security Gateway %s\n", version)
		return 0

	default:
		fmt.Fprintf(stderr, "Unknown subcommand: %s\n\n", args[0])
		printRootUsage(stderr)
		return 1
	}
}

type runOptions struct {
	configPath string
	host       string
	port       int
	adminHost  string
	adminPort  int
}

func parseRunFlags(args []string, stderr io.Writer) (runOptions, bool, int) {
	return parseRunFlagsWithStreams(args, os.Stdout, stderr)
}

func parseRunFlagsWithStreams(args []string, stdout, stderr io.Writer) (runOptions, bool, int) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "Path to YAML configuration file")
	host := fs.String("host", "", "Host address to bind HTTP listeners to")
	port := fs.Int("port", 0, "Ingress port to listen on")
	adminHost := fs.String("admin-host", "", "Host address to bind Admin HTTP console listener to")
	adminPort := fs.Int("admin-port", 0, "Admin console port to listen on")
	if handledHelp, code := parseStrictFlags(fs, args, printRunUsage, stdout, stderr); handledHelp {
		return runOptions{}, true, 0
	} else if code != 0 {
		return runOptions{}, false, code
	}
	if err := validateExplicitFlagNonEmpty(fs, "config", *cfgPath); err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return runOptions{}, false, 1
	}
	if err := validateExplicitPort(fs, "port", *port); err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return runOptions{}, false, 1
	}
	if err := validateExplicitPort(fs, "admin-port", *adminPort); err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return runOptions{}, false, 1
	}
	return runOptions{
		configPath: *cfgPath,
		host:       *host,
		port:       *port,
		adminHost:  *adminHost,
		adminPort:  *adminPort,
	}, false, 0
}

func applyRunOverrides(cfg *config.Config, opts runOptions) {
	if strings.TrimSpace(opts.host) != "" {
		cfg.ListenHost = strings.TrimSpace(opts.host)
	}
	if opts.port > 0 {
		cfg.ListenPort = opts.port
	}
	if strings.TrimSpace(opts.adminHost) != "" {
		cfg.AdminHost = strings.TrimSpace(opts.adminHost)
	}
	if opts.adminPort > 0 {
		cfg.AdminPort = opts.adminPort
	}
}

func executeRun(opts runOptions) {
	if code := runGatewayDaemon(opts); code != 0 {
		os.Exit(code)
	}
}

func buildRuntimeLogger(cfg *config.Config, stdout, stderr io.Writer) *slog.Logger {
	out := stdout
	if cfg != nil && strings.EqualFold(strings.TrimSpace(cfg.Mode), "stdio") {
		out = stderr
	}
	if out == nil {
		out = os.Stderr
	}
	level := config.ParseLogLevel(os.Getenv("FARADAI_WIRE_LOG_LEVEL"))
	if cfg != nil {
		level = cfg.GetLogLevel()
	}
	return slog.New(logger.NewContextHandler(slog.NewJSONHandler(out, &slog.HandlerOptions{Level: level})))
}

func runGatewayDaemon(opts runOptions) int {
	// Start on stderr until config is loaded so stdio mode never leaks pre-init logs onto stdout.
	slog.SetDefault(buildRuntimeLogger(nil, os.Stderr, os.Stderr))
	// Buffer capacity 1 ensures signals received during initialization trigger graceful
	// DuckDB CHECKPOINT and lock cleanup rather than queuing a premature forced exit.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	resolvedCfgPath := strings.TrimSpace(opts.configPath)
	if resolvedCfgPath != "" {
		resolvedCfgPath = config.ExpandHomePath(resolvedCfgPath)
		info, statErr := os.Stat(resolvedCfgPath)
		if statErr != nil {
			slog.Error("Configuration file not found", slog.String("config_path", resolvedCfgPath), slog.String("error", statErr.Error()))
			return 1
		}
		if info.IsDir() {
			slog.Error("Configuration path is a directory", slog.String("config_path", resolvedCfgPath))
			return 1
		}
	}

	provider := config.NewYAMLConfigProvider(resolvedCfgPath)
	cfg, err := provider.Load()
	if err != nil {
		slog.Error("Configuration load failed", slog.String("error", err.Error()))
		return 1
	}

	applyRunOverrides(cfg, opts)
	slog.SetDefault(buildRuntimeLogger(cfg, os.Stdout, os.Stderr))

	// Acquire single-instance process lock inside the unified runtime data root
	// before printing the banner or opening DuckDB.
	lockPath := resolveLockFilePath(cfg)
	if err := os.MkdirAll(filepath.Dir(lockPath), 0750); err != nil {
		slog.Warn("Failed to ensure lock directory", slog.String("dir", filepath.Dir(lockPath)), slog.String("error", err.Error()))
	}
	guard := processguard.New(lockPath)
	if err := guard.Acquire(); err != nil {
		slog.Error("Startup aborted: single-instance lock acquisition failed", slog.String("lock_path", lockPath), slog.String("error", err.Error()))
		return 1
	}
	defer func() {
		if err := guard.Release(); err != nil {
			slog.Warn("Failed to release process lock cleanly", slog.String("error", err.Error()))
		}
	}()

	// If a termination signal arrived before database initialization, exit cleanly without opening DuckDB.
	select {
	case sig := <-sigCh:
		slog.Info("Termination signal received, initiating graceful shutdown...", slog.String("signal", sig.String()))
		slog.Info("FaradAiWire stopped cleanly.")
		return 0
	default:
	}

	slog.Info("Starting FaradAiWire",
		slog.String("host", cfg.GetListenHost()),
		slog.Int("port", cfg.GetListenPort()),
		slog.String("admin_host", cfg.GetAdminHost()),
		slog.Int("admin_port", cfg.GetAdminPort()),
		slog.String("config_path", cfg.ConfigPath),
	)

	server, err := gateway.NewServer(cfg, provider)
	if err != nil {
		slog.Error("Server initialization failed", slog.String("error", err.Error()))
		return 1
	}

	var (
		sig          os.Signal
		serverCtx    context.Context
		serverCancel context.CancelFunc
		serverErrCh  chan error
	)

	// Only launch runtime listeners and child subprocesses if no signal arrived during NewServer.
	select {
	case sig = <-sigCh:
	default:
		if isInteractiveTerminal() && !strings.EqualFold(strings.TrimSpace(cfg.Mode), "stdio") {
			printStartupBannerWithRuntime(cfg, os.Stdout, server.KeyStore(), server.GuardCatalog())
		}
		serverCtx, serverCancel = context.WithCancel(context.Background())
		defer serverCancel()

		serverErrCh = make(chan error, 1)
		go func() {
			if err := server.Start(serverCtx); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, context.Canceled) {
				serverErrCh <- err
			}
			close(serverErrCh)
		}()

		select {
		case sig = <-sigCh:
		case err := <-serverErrCh:
			shutdownCtx, sCancel := context.WithTimeout(context.Background(), 15*time.Second)
			shutdownErr := server.Shutdown(shutdownCtx)
			sCancel()
			if err != nil {
				slog.Error("Gateway server terminated with error", slog.String("error", err.Error()))
				if shutdownErr != nil {
					slog.Error("Server shutdown completed with error", slog.String("error", shutdownErr.Error()))
				}
				return 1
			}
			if shutdownErr != nil {
				slog.Error("Server shutdown completed with error", slog.String("error", shutdownErr.Error()))
				return 1
			}
			slog.Info("FaradAiWire stopped cleanly.")
			return 0
		}
	}

	slog.Info("Termination signal received, initiating graceful shutdown...", slog.String("signal", sig.String()))

	// Set up secondary signal trap for immediate forced termination during shutdown drain
	stopSecondTrap := make(chan struct{})
	var secondTrapWg sync.WaitGroup
	secondTrapWg.Add(1)
	go func() {
		defer secondTrapWg.Done()
		select {
		case <-stopSecondTrap:
			return
		case s, ok := <-sigCh:
			select {
			case <-stopSecondTrap:
				return
			default:
			}
			if ok {
				slog.Warn("Second termination signal received, forcing immediate exit", slog.String("signal", s.String()))
				// Do not release the process lock while server.Shutdown is still draining DuckDB;
				// the OS closes the lock descriptor cleanly upon process termination.
				os.Exit(1)
			}
		}
	}()

	stopTrap := func() {
		signal.Stop(sigCh)
		close(stopSecondTrap)
		secondTrapWg.Wait()
	}

	shutdownCtx, sCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer sCancel()

	shutdownErr := server.Shutdown(shutdownCtx)
	if shutdownErr == nil {
		// Data stores and runningWg have already drained cleanly; disarm forced-exit trap before joining Start.
		stopTrap()
		if serverCancel != nil {
			serverCancel()
		}
		if serverErrCh != nil {
			waitTimer := time.NewTimer(2 * time.Second)
			select {
			case <-serverErrCh:
			case <-waitTimer.C:
				slog.Warn("Timed out waiting for server start goroutine to exit after clean shutdown")
			}
			waitTimer.Stop()
		}
	} else {
		if serverCancel != nil {
			serverCancel()
		}
		if serverErrCh != nil {
			waitTimer := time.NewTimer(1 * time.Second)
			select {
			case <-serverErrCh:
			case <-waitTimer.C:
				slog.Warn("Timed out waiting for server start goroutine to exit after shutdown error")
			}
			waitTimer.Stop()
		}
		stopTrap()
		slog.Error("Server shutdown completed with error", slog.String("error", shutdownErr.Error()))
		return 1
	}

	slog.Info("FaradAiWire stopped cleanly.")
	return 0
}

// resolveLockFilePath resolves the single-instance lock file strictly inside the mutable data root
// so read-only config mounts (:ro) never break startup and shared /data volumes remain guarded.
func resolveLockFilePath(cfg *config.Config) string {
	if cfg != nil && strings.TrimSpace(cfg.Telemetry.DBPath) != "" {
		dbPath := strings.TrimSpace(cfg.GetTelemetryDBPath())
		if dbPath != "" && dbPath != ":memory:" {
			return filepath.Join(filepath.Dir(dbPath), ".faradaiwire.lock")
		}
	}
	dataDir := strings.TrimSpace(config.DefaultFaradAiWireDir())
	if dataDir == "" && cfg != nil {
		if dbPath := strings.TrimSpace(cfg.GetTelemetryDBPath()); dbPath != "" && dbPath != ":memory:" {
			dataDir = filepath.Dir(dbPath)
		}
	}
	if dataDir == "" {
		dataDir = "."
	}
	return filepath.Join(dataDir, ".faradaiwire.lock")
}
