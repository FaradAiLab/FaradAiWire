---
title: "faradaiwire version"
description: "Print the compiled FaradAiWire binary version, verify build-time ldflags injection, and confirm parity with the running gateway daemon."
---

# `faradaiwire version`

Prints the compiled `faradaiwire` semantic version string to `stdout` and exits with status `0`.

## Syntax

```bash
faradaiwire version [-h | --help]
```

## Sample Output

```text
FaradAiWire Security Gateway v0.1.10
```

## How Version Resolution Works

1. The default semantic version constant lives in `internal/config/version.go` (`const Version = "v0.1.10"`).
2. Official release builds override `main.version` at link time using Go `-ldflags`:
   ```bash
   go build -ldflags "-X main.version=v0.1.10" -o bin/faradaiwire ./cmd/faradaiwire
   ```
3. `config.GetVersion()` normalizes the active string with a leading `v` prefix for both CLI output and the `/admin/status` API response.

## Verifying Binary and Daemon Parity

After upgrading via Homebrew, `install.sh`, or `install.ps1`, confirm the running background daemon matches the newly installed binary:

```bash
faradaiwire version
curl -s http://127.0.0.1:19415/admin/status | jq -r '.version'
```

If the versions differ, stop the existing `faradaiwire` daemon so the next `faradaiwire run` or `faradaiwire connect` invocation launches the updated executable. For Docker deployments, compare `docker exec faradaiwire faradaiwire version` against the host CLI version before passing `--admin-url` or running `faradaiwire export` against a container gateway.

## Troubleshooting Version Checks

- **Homebrew shows an older version:** Run `brew update && brew upgrade --cask faradaiwire`, then restart any running background daemon so the new binary replaces the old process in memory.
- **Unexpected argument error:** `faradaiwire version` rejects positional arguments and unknown flags. Run `faradaiwire version --help` to inspect usage on `stdout`.

## Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Version string or help output printed successfully. |
| `1` | Unexpected arguments passed to `faradaiwire version`. |

> [!NOTE]
> `version` prints only the banner line (`FaradAiWire Security Gateway <version>`). It does not accept `--config` or `--json`.
