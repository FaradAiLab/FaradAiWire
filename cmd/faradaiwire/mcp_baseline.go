package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/FaradAiLab/FaradAiWire/internal/config"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/schema"
)

func executeMCPCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || isHelpArg(args[0]) {
		printFullMCPUsage(stdout)
		return 0
	}

	switch args[0] {
	case "approve-baseline":
		return executeMCPApproveBaseline(args[1:], stdout, stderr)
	case "versions", "check", "stage", "authorize-probe", "diff", "report", "promote", "reject", "rollback", "revoke", "pin":
		return executeMCPRevisionSubcommand(args[0], args[1:], stdout, stderr, nil)
	default:
		fmt.Fprintf(stderr, "Unknown mcp subcommand: %s\n\n", args[0])
		printFullMCPUsage(stderr)
		return 1
	}
}

func executeMCPApproveBaseline(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp approve-baseline", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	cfgPath := fs.String("config", "", "Path to YAML configuration file")
	schemasDir := fs.String("schemas-dir", "", "Override stdio-proxy baseline directory (default: $FARADAI_WIRE_HOME/schemas/stdio-proxy)")
	listFlag := fs.Bool("list", false, "List all stdio-proxy baselines and quarantined tools")
	resetFlag := fs.Bool("reset", false, "Delete the persisted baseline for the specified target-id")
	jsonOut := fs.Bool("json", false, "Emit JSON output")

	// Allow flags before or after positional <target-id>
	var flagArgs, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-h" || a == "--help" || a == "-help" {
			printMCPApproveBaselineUsage(stdout)
			return 0
		}
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
			if (a == "-config" || a == "--config" || a == "-schemas-dir" || a == "--schemas-dir") && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		positional = append(positional, a)
	}

	if err := fs.Parse(flagArgs); err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		printMCPApproveBaselineUsage(stderr)
		return 1
	}

	baseDir := strings.TrimSpace(*schemasDir)
	if baseDir == "" {
		resolvedSchemas := filepath.Join(config.DefaultFaradAiWireDir(), "schemas")
		if strings.TrimSpace(*cfgPath) != "" {
			if cfg, err := config.NewYAMLConfigProvider(*cfgPath).Load(); err == nil && cfg != nil {
				resolvedSchemas = cfg.GetSchemasDir()
			}
		}
		baseDir = filepath.Join(resolvedSchemas, "stdio-proxy")
	}

	store, err := schema.NewFileBaselineStore(baseDir)
	if err != nil {
		fmt.Fprintf(stderr, "Error: failed to open stdio-proxy baseline store: %v\n", err)
		return 1
	}

	ctx := context.Background()

	if *listFlag {
		docs, err := store.ListTargets(ctx)
		if err != nil {
			fmt.Fprintf(stderr, "Error: failed to list baselines: %v\n", err)
			return 1
		}
		if *jsonOut {
			_ = json.NewEncoder(stdout).Encode(map[string]interface{}{"targets": docs})
			return 0
		}
		if len(docs) == 0 {
			fmt.Fprintln(stdout, "No inline stdio-proxy baselines found.")
			return 0
		}
		w := tabwriter.NewWriter(stdout, 0, 0, 3, ' ', 0)
		fmt.Fprintln(w, "TARGET ID\tPINNED\tTOOLS\tQUARANTINED\tCOMMAND")
		for _, d := range docs {
			cmdStr := d.Command
			if len(d.Args) > 0 {
				cmdStr = cmdStr + " " + strings.Join(d.Args, " ")
			}
			fmt.Fprintf(w, "%s\t%t\t%d\t%d\t%s\n", d.TargetID, d.IsPinned, len(d.Tools), len(d.QuarantinedTools), cmdStr)
		}
		_ = w.Flush()
		return 0
	}

	if len(positional) == 0 {
		fmt.Fprintln(stderr, "Error: missing <target-id>. Use --list to inspect available stdio-proxy targets.")
		printMCPApproveBaselineUsage(stderr)
		return 1
	}
	targetID := strings.TrimSpace(positional[0])

	if *resetFlag {
		if err := store.ResetTarget(ctx, targetID); err != nil {
			fmt.Fprintf(stderr, "Error: failed to reset baseline %q: %v\n", targetID, err)
			return 1
		}
		if *jsonOut {
			_ = json.NewEncoder(stdout).Encode(map[string]interface{}{"target_id": targetID, "status": "reset"})
		} else {
			fmt.Fprintf(stdout, "Reset inline stdio-proxy baseline for %s.\n", targetID)
		}
		return 0
	}

	doc, err := store.ApproveBaseline(ctx, targetID)
	if err != nil {
		if errors.Is(err, schema.ErrSchemaNotFound) {
			fmt.Fprintf(stderr, "Error: baseline for target %q not found in %s\n", targetID, baseDir)
			return 1
		}
		fmt.Fprintf(stderr, "Error: failed to approve baseline %q: %v\n", targetID, err)
		return 1
	}

	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(doc)
		return 0
	}
	fmt.Fprintf(stdout, "Approved baseline for %s (%d pinned tools, toolset digest: %s).\n",
		doc.TargetID, len(doc.Tools), doc.ToolsetDigest)
	return 0
}

func printMCPUsage(out io.Writer) {
	fmt.Fprintln(out, "Usage:")
	fmt.Fprintln(out, "  faradaiwire mcp <subcommand> [flags] [arguments]")
	fmt.Fprintln(out)
	fmt.Fprintln(out, "Subcommands:")
	w := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "  approve-baseline\tList, approve, or reset inline stdio-proxy schema baselines")
	_ = w.Flush()
}

func printMCPApproveBaselineUsage(out io.Writer) {
	fmt.Fprintln(out, "Usage:")
	fmt.Fprintln(out, "  faradaiwire mcp approve-baseline <target-id> [flags]")
	fmt.Fprintln(out, "  faradaiwire mcp approve-baseline --list [flags]")
	fmt.Fprintln(out)
	fmt.Fprintln(out, "Flags:")
	w := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "  --list\tList all persisted inline stdio-proxy baselines and quarantine status")
	fmt.Fprintln(w, "  --reset\tDelete the persisted baseline for <target-id>")
	fmt.Fprintln(w, "  --schemas-dir <path>\tOverride the stdio-proxy baseline storage directory")
	fmt.Fprintln(w, "  --config <path>\tPath to YAML configuration file")
	fmt.Fprintln(w, "  --json\tOutput machine-readable JSON")
	_ = w.Flush()
}
