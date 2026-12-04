package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/config"
	"github.com/FaradAiLab/FaradAiWire/internal/logger"
	"github.com/FaradAiLab/FaradAiWire/internal/telemetry/duckdb"
)

func emitAuditVerifyError(jsonOutput bool, stdout, stderr io.Writer, errCode, msg string, exitCode int) int {
	if jsonOutput {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"valid": false,
			"error": errCode,
			"hint":  msg,
		})
	} else {
		fmt.Fprintf(stderr, "Error: %s\n", msg)
	}
	return exitCode
}

func executeAuditCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printAuditUsage(stderr)
		return 1
	}
	if isHelpArg(args[0]) {
		if args[0] == "help" && len(args) == 2 && args[1] == "verify" {
			printAuditUsage(stdout)
			return 0
		}
		if len(args) > 1 {
			fmt.Fprintf(stderr, "Error: unexpected argument(s): %s\n\n", strings.Join(args[1:], " "))
			printAuditUsage(stderr)
			return 1
		}
		printAuditUsage(stdout)
		return 0
	}

	switch args[0] {
	case "verify":
		return executeAuditVerify(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "Unknown audit subcommand: %s\n\n", args[0])
		printAuditUsage(stderr)
		return 1
	}
}

func executeAuditVerify(args []string, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)

	var cfgPath string
	var dbPath string
	var jsonlPath string
	var jsonOutput bool
	fs.StringVar(&cfgPath, "config", "", "Path to YAML configuration file")
	fs.StringVar(&dbPath, "db", "", "Path to telemetry DuckDB file")
	fs.StringVar(&jsonlPath, "jsonl", "", "Path to primary audit JSONL file")
	fs.BoolVar(&jsonOutput, "json", false, "Output structured JSON report")

	if handledHelp, code := parseStrictFlags(fs, args, printAuditUsage, stdout, stderr); handledHelp || code != 0 {
		return code
	}
	if err := validateExplicitFlagNonEmpty(fs, "config", cfgPath); err != nil {
		return emitAuditVerifyError(jsonOutput, stdout, stderr, "invalid_config_flag", err.Error(), 1)
	}
	if err := validateExplicitFlagNonEmpty(fs, "db", dbPath); err != nil {
		return emitAuditVerifyError(jsonOutput, stdout, stderr, "invalid_db_flag", err.Error(), 1)
	}
	if err := validateExplicitFlagNonEmpty(fs, "jsonl", jsonlPath); err != nil {
		return emitAuditVerifyError(jsonOutput, stdout, stderr, "invalid_jsonl_flag", err.Error(), 1)
	}

	// Load defaults from config only for flags not explicitly overridden on CLI
	explicitDB := isFlagSet(fs, "db")
	explicitJSONL := isFlagSet(fs, "jsonl")

	var loadedCfg *config.Config
	if (!explicitDB && !explicitJSONL) || strings.TrimSpace(cfgPath) != "" {
		cfg, _, cfgErr := loadCLIReadOnlyConfig(cfgPath)
		if cfgErr != nil {
			return emitAuditVerifyError(jsonOutput, stdout, stderr, "config_load_failed", fmt.Sprintf("failed to load config: %v", cfgErr), 1)
		}
		loadedCfg = cfg
		if cfg != nil {
			if !explicitDB && cfg.IsTelemetryEnabled() {
				dbPath = cfg.GetTelemetryDBPath()
			}
			if !explicitJSONL && cfg.AuditLog.Enabled {
				jsonlPath = cfg.GetAuditLogPath()
			}
		}
	}

	if dbPath == "" && jsonlPath == "" {
		return emitAuditVerifyError(jsonOutput, stdout, stderr, "missing_audit_sources", "specify --db and/or --jsonl, or configure telemetry/audit_log in config.yaml", 1)
	}

	if explicitJSONL {
		if _, statErr := os.Stat(jsonlPath); statErr != nil {
			return emitAuditVerifyError(jsonOutput, stdout, stderr, "jsonl_not_found", fmt.Sprintf("audit JSONL path %q is not accessible: %v", jsonlPath, statErr), 1)
		}
	}

	hmacKey := duckdb.ResolveAuditHMACKey()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var dbReport *duckdb.IntegrityReport
	var jsonlReport *logger.JSONLVerifyReport
	overallValid := true
	dbLocked := false
	var lockedHint string

	if dbPath != "" {
		rep, err := duckdb.VerifyDuckDBFile(ctx, dbPath, hmacKey)
		if err != nil {
			if errors.Is(err, duckdb.ErrDatabaseLocked) {
				dbLocked = true
				hintCfg := loadedCfg
				if hintCfg == nil {
					hintCfg = &config.Config{}
				}
				hintURL := fmt.Sprintf("%s://%s/admin/audit/verify",
					adminScheme(hintCfg),
					net.JoinHostPort(resolveAdminEndpointHost(hintCfg), strconv.Itoa(hintCfg.GetAdminPort())),
				)
				if jsonlPath == "" {
					lockedHint = fmt.Sprintf("DuckDB database %q is locked by a running FaradAiWire daemon. Query GET %s for live in-process verification or pass --jsonl.", dbPath, hintURL)
				} else {
					lockedHint = fmt.Sprintf("DuckDB database %q is locked by a running FaradAiWire daemon. Query GET %s for live in-process verification (JSONL verification still executed).", dbPath, hintURL)
				}
			} else if !errors.Is(err, os.ErrNotExist) || explicitDB {
				return emitAuditVerifyError(jsonOutput, stdout, stderr, "duckdb_verify_failed", fmt.Sprintf("verifying DuckDB %q: %v", dbPath, err), 1)
			}
		} else {
			dbReport = rep
			if !rep.Valid {
				overallValid = false
			}
		}
	}

	if jsonlPath != "" {
		rep, err := logger.VerifyAuditJSONL(jsonlPath, hmacKey)
		if err != nil {
			return emitAuditVerifyError(jsonOutput, stdout, stderr, "jsonl_verify_failed", fmt.Sprintf("verifying JSONL %q: %v", jsonlPath, err), 1)
		}
		jsonlReport = rep
		if !rep.Valid {
			overallValid = false
		}
	}

	if dbLocked {
		if jsonOutput {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(map[string]any{
				"valid": false,
				"error": "database_locked",
				"hint":  lockedHint,
				"jsonl": jsonlReport,
			})
		} else {
			fmt.Fprintln(stderr, "Error:", lockedHint)
			if jsonlReport != nil {
				printHumanVerifyReport(stdout, jsonlReport.Valid, dbPath, jsonlPath, nil, jsonlReport)
			}
		}
		if jsonlReport != nil && !jsonlReport.Valid {
			return 1
		}
		return 2
	}

	if dbReport == nil && jsonlReport == nil {
		return emitAuditVerifyError(jsonOutput, stdout, stderr, "no_audit_sources_verified", "no existing DuckDB or JSONL audit sources found to verify", 1)
	}

	if jsonOutput {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"valid":  overallValid,
			"duckdb": dbReport,
			"jsonl":  jsonlReport,
		})
	} else {
		printHumanVerifyReport(stdout, overallValid, dbPath, jsonlPath, dbReport, jsonlReport)
	}

	if !overallValid {
		return 1
	}
	return 0
}

func printHumanVerifyReport(
	out io.Writer,
	overallValid bool,
	dbPath, jsonlPath string,
	dbRep *duckdb.IntegrityReport,
	jsonlRep *logger.JSONLVerifyReport,
) {
	status := "PASSED"
	if !overallValid {
		status = "FAILED (TAMPERING DETECTED)"
	}
	fmt.Fprintf(out, "Audit Integrity Verification: %s\n", status)
	if dbRep != nil {
		fmt.Fprintf(out, "  DuckDB (%s): valid=%v hmac=%v\n", dbPath, dbRep.Valid, dbRep.HMACEnabled)
		fmt.Fprintf(out, "    tool_audit_logs:      checked=%d v2=%d v1=%d tampered=%d\n",
			dbRep.ToolAuditLogs.Checked, dbRep.ToolAuditLogs.V2Verified, dbRep.ToolAuditLogs.LegacyV1, len(dbRep.ToolAuditLogs.TamperedIDs))
		fmt.Fprintf(out, "    tool_audit_responses: checked=%d v2=%d v1=%d tampered=%d\n",
			dbRep.ToolAuditResponses.Checked, dbRep.ToolAuditResponses.V2Verified, dbRep.ToolAuditResponses.LegacyV1, len(dbRep.ToolAuditResponses.TamperedIDs))
		fmt.Fprintf(out, "    security_audit_logs:  checked=%d v2=%d v1=%d tampered=%d\n",
			dbRep.SecurityAuditLogs.Checked, dbRep.SecurityAuditLogs.V2Verified, dbRep.SecurityAuditLogs.LegacyV1, len(dbRep.SecurityAuditLogs.TamperedIDs))
	}
	if jsonlRep != nil {
		fmt.Fprintf(out, "  JSONL (%s): valid=%v hmac=%v segments=%d entries=%d broken=%d\n",
			jsonlPath, jsonlRep.Valid, jsonlRep.HMACEnabled, jsonlRep.SegmentsChecked, jsonlRep.EntriesChecked, len(jsonlRep.BrokenSegments))
	}
}
