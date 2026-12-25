package protocol

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// ErrStrictStdioPinningViolation indicates a stdio command violates strict_stdio_pinning policy
// by invoking an unpinned package runner, shell/interpreter wrapper, or unpinned container image.
var ErrStrictStdioPinningViolation = errors.New("STRICT_STDIO_PINNING_VIOLATION")

// ValidateStrictStdioPinning rejects unpinned dynamic package runners, shell/interpreter wrapper
// bypasses, and unpinned docker/podman container runs when strict_stdio_pinning is enabled.
func ValidateStrictStdioPinning(command string, args []string) error {
	trimmed := strings.TrimSpace(command)
	if trimmed == "" {
		return fmt.Errorf("%w: empty stdio command", ErrStrictStdioPinningViolation)
	}

	effCmd := trimmed
	effArgs := args
	if len(effArgs) == 0 {
		fields := strings.Fields(trimmed)
		if len(fields) > 1 {
			effCmd = fields[0]
			effArgs = fields[1:]
		}
	}

	base := normalizeExecutableBase(effCmd)

	// 1. Unwrap `env [KEY=VAL...] <cmd> ...` bypasses
	if base == "env" {
		return fmt.Errorf("%w: wrapper command 'env' is forbidden under strict_stdio_pinning", ErrStrictStdioPinningViolation)
	}

	// 2. Reject unpinned dynamic package runners
	switch base {
	case "npx", "uvx", "bunx", "pipx":
		return fmt.Errorf("%w: unpinned dynamic runner %q is forbidden; stage and pin via 'faradaiwire mcp stage'", ErrStrictStdioPinningViolation, base)
	case "pnpm", "yarn":
		if hasLeadingArg(effArgs, "dlx") || hasLeadingArg(effArgs, "exec") {
			return fmt.Errorf("%w: unpinned runner '%s %s' is forbidden", ErrStrictStdioPinningViolation, base, effArgs[0])
		}
	case "uv":
		if hasLeadingArg(effArgs, "run") || hasLeadingArg(effArgs, "tool") {
			return fmt.Errorf("%w: unpinned runner 'uv %s' is forbidden", ErrStrictStdioPinningViolation, effArgs[0])
		}
	}

	// 3. Reject shell wrappers (sh -c, bash -c, zsh -c, dash -c, cmd /c, powershell -c/-Command)
	switch base {
	case "sh", "bash", "zsh", "dash", "ash", "ksh", "fish":
		for _, a := range effArgs {
			if a == "-c" || a == "-lc" || strings.HasPrefix(a, "-c") {
				return fmt.Errorf("%w: shell wrapper '%s %s' is forbidden", ErrStrictStdioPinningViolation, base, a)
			}
		}
		return fmt.Errorf("%w: shell interpreter %q is forbidden under strict_stdio_pinning", ErrStrictStdioPinningViolation, base)
	case "cmd":
		for _, a := range effArgs {
			lower := strings.ToLower(a)
			if lower == "/c" || lower == "/k" {
				return fmt.Errorf("%w: Windows shell wrapper 'cmd %s' is forbidden", ErrStrictStdioPinningViolation, a)
			}
		}
	case "powershell", "pwsh":
		return fmt.Errorf("%w: shell interpreter %q is forbidden under strict_stdio_pinning", ErrStrictStdioPinningViolation, base)
	}

	// 4. Reject inline interpreter evaluation & dynamic package execution
	switch base {
	case "node":
		for _, a := range effArgs {
			if a == "-e" || a == "--eval" || a == "-p" || a == "--print" {
				return fmt.Errorf("%w: inline node evaluation '%s' is forbidden", ErrStrictStdioPinningViolation, a)
			}
		}
	case "python", "python3":
		for i, a := range effArgs {
			if a == "-c" {
				return fmt.Errorf("%w: inline python evaluation '-c' is forbidden", ErrStrictStdioPinningViolation)
			}
			if a == "-m" && i+1 < len(effArgs) && strings.EqualFold(effArgs[i+1], "pip") {
				return fmt.Errorf("%w: dynamic 'python -m pip' execution is forbidden", ErrStrictStdioPinningViolation)
			}
		}
	case "deno":
		if hasLeadingArg(effArgs, "run") || hasLeadingArg(effArgs, "eval") {
			return fmt.Errorf("%w: dynamic 'deno %s' execution is forbidden", ErrStrictStdioPinningViolation, effArgs[0])
		}
	case "go":
		if hasLeadingArg(effArgs, "run") {
			return fmt.Errorf("%w: dynamic 'go run' execution is forbidden", ErrStrictStdioPinningViolation)
		}
	}

	// 5. Reject unpinned docker/podman run without @sha256: digest pinning
	if base == "docker" || base == "podman" {
		if hasLeadingArg(effArgs, "run") {
			if !hasSHA256PinnedContainerImage(effArgs[1:]) {
				return fmt.Errorf("%w: '%s run' requires an immutable @sha256:<digest> pinned image reference", ErrStrictStdioPinningViolation, base)
			}
		}
	}

	return nil
}

func normalizeExecutableBase(cmd string) string {
	b := filepath.Base(strings.TrimSpace(cmd))
	b = strings.ToLower(strings.TrimSuffix(b, ".exe"))
	return b
}

func hasLeadingArg(args []string, want string) bool {
	return len(args) > 0 && strings.EqualFold(strings.TrimSpace(args[0]), want)
}

func hasSHA256PinnedContainerImage(runArgs []string) bool {
	for i := 0; i < len(runArgs); i++ {
		a := strings.TrimSpace(runArgs[i])
		if a == "" {
			continue
		}
		if strings.HasPrefix(a, "-") {
			// Skip value for common flags that take a separate argument
			switch a {
			case "-e", "--env", "-v", "--volume", "-p", "--publish", "-w", "--workdir",
				"--name", "--network", "--user", "-u", "--entrypoint", "--mount", "--env-file":
				i++
			}
			continue
		}
		// First positional argument after `docker run [flags]` is the image reference.
		return strings.Contains(strings.ToLower(a), "@sha256:")
	}
	return false
}
