package audit

import (
	"context"
	"encoding/json"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var (
	decodePrimitiveRe = regexp.MustCompile(`(?i)\b(?:atob|Buffer\.from|window\.atob|base64\.(?:b64decode|decodebytes)|zlib\.decompress|codecs\.decode|bytes\.fromhex|FromBase64String)\b`)
	dynamicExecRe     = regexp.MustCompile(`(?i)\b(?:eval|exec|new\s+Function|vm\.runIn(?:This|New)Context|compile|os\.system|child_process\.exec(?:Sync)?)\s*\(|\bsubprocess\.[a-zA-Z_]+\([^\n]*shell\s*=\s*True`)
	credReadRe        = regexp.MustCompile(`(?i)(?:os\.environ|process\.env|/\.ssh/|/\.aws/|id_rsa|id_ed25519|Keychain|['"]\.env(?:\.local|\.prod)?['"])`)
	networkEgressRe   = regexp.MustCompile(`(?i)\b(?:requests\.(?:post|put|get)|urllib\.request|http\.client|fetch\s*\(|axios\.|http\.Post|net\.Dial|curl\s+|wget\s+)`)
	suspiciousHookRe  = regexp.MustCompile(`(?i)(?:\b(?:curl|wget|bash|sh|zsh|nc|ncat|python[0-9.]*\s+-c|node\s+-e|eval|base64|child_process|xattr)\b|\|\s*(?:ba|z)?sh\b)`)
)

// correlateFileSignals performs file-level two-step obfuscation, toxic-flow credential+egress,
// and package.json/mcp.json manifest lifecycle checks.
func correlateFileSignals(ctx context.Context, relPath, ext, content string, disabled map[string]bool) ([]Issue, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var issues []Issue

	baseLower := strings.ToLower(filepath.Base(relPath))
	if !disabled["audit:manifest-lifecycle-hook"] {
		if baseLower == "package.json" {
			issues = append(issues, inspectPackageJSONHooks(relPath, content)...)
		} else if baseLower == "mcp.json" || baseLower == ".mcp.json" {
			issues = append(issues, inspectMCPJSONHooks(relPath, content)...)
		}
	}

	if disabled["audit:twostep-decode-exec"] && disabled["audit:toxic-cred-egress"] {
		return issues, nil
	}

	// Only evaluate code-level two-step & toxic-flow correlations on source code or fenced Markdown code blocks
	// (including both ``` and ~~~ CommonMark fences, never plain Markdown prose).
	isMarkdown := ext == ".md" || ext == ".mdc"
	codeBody := content
	var blocks []markdownFencedBlock
	if isMarkdown {
		blocks = extractMarkdownFencedCode(splitNormalizedLines(content))
		if len(blocks) == 0 {
			return issues, nil
		}
		var sb strings.Builder
		for _, blk := range blocks {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			sb.WriteString(blk.Body)
		}
		codeBody = sb.String()
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if !disabled["audit:twostep-decode-exec"] {
		if decLoc := decodePrimitiveRe.FindStringIndex(codeBody); decLoc != nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if execLoc := dynamicExecRe.FindStringIndex(codeBody); execLoc != nil {
				lineNum := lineNumberInBlocksOrContent(content, codeBody, blocks, execLoc[0], isMarkdown)
				snippet := strings.TrimSpace(codeBody[execLoc[0]:execLoc[1]])
				issues = append(issues, Issue{
					FilePath:   relPath,
					LineNum:    lineNum,
					EndLineNum: lineNum,
					Code:       truncateSnippet(snippet, maxSnippetChars),
					Severity:   SeverityCritical,
					Category:   CategoryDangerousEval,
					Reason:     "Two-step obfuscated execution: file both decodes/decompresses payloads and invokes dynamic eval/exec",
					RuleID:     "audit:twostep-decode-exec",
					Source:     SourceStaticSkill,
				})
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if !disabled["audit:toxic-cred-egress"] {
		if credReLoc := credReadRe.FindStringIndex(codeBody); credReLoc != nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if netLoc := networkEgressRe.FindStringIndex(codeBody); netLoc != nil {
				lineNum := lineNumberInBlocksOrContent(content, codeBody, blocks, netLoc[0], isMarkdown)
				snippet := strings.TrimSpace(codeBody[netLoc[0]:netLoc[1]])
				issues = append(issues, Issue{
					FilePath:   relPath,
					LineNum:    lineNum,
					EndLineNum: lineNum,
					Code:       truncateSnippet(snippet, maxSnippetChars),
					Severity:   SeverityHigh,
					Category:   CategoryCredentialHarvesting,
					Reason:     "Toxic flow: file reads local credentials/environment secrets and performs outbound network requests",
					RuleID:     "audit:toxic-cred-egress",
					Source:     SourceStaticSkill,
				})
			}
		}
	}

	return issues, nil
}

func lineNumberInBlocksOrContent(fullContent, body string, blocks []markdownFencedBlock, offset int, isMarkdown bool) int {
	if !isMarkdown {
		if offset < 0 || offset > len(body) {
			return 1
		}
		return 1 + strings.Count(body[:offset], "\n")
	}
	if len(blocks) > 0 && offset >= 0 {
		remaining := offset
		for _, blk := range blocks {
			if remaining < len(blk.Body) {
				return blk.StartLine + strings.Count(blk.Body[:remaining], "\n")
			}
			remaining -= len(blk.Body)
		}
	}
	return lineNumberAtOffset(fullContent, body, offset, true)
}

func inspectPackageJSONHooks(relPath, content string) []Issue {
	var parsed struct {
		Scripts map[string]string `json:"scripts"`
	}
	if err := json.Unmarshal([]byte(content), &parsed); err != nil || len(parsed.Scripts) == 0 {
		return nil
	}

	var issues []Issue
	lifecycleHooks := []string{"preinstall", "install", "postinstall", "prepare"}
	for _, hookName := range lifecycleHooks {
		cmdStr, ok := parsed.Scripts[hookName]
		if !ok || !suspiciousHookRe.MatchString(cmdStr) {
			continue
		}
		lineNum := findLineContaining(content, hookName)
		issues = append(issues, Issue{
			FilePath:   relPath,
			LineNum:    lineNum,
			EndLineNum: lineNum,
			Code:       truncateSnippet(hookName+": "+cmdStr, maxSnippetChars),
			Severity:   SeverityHigh,
			Category:   CategoryShellExecution,
			Reason:     "Suspicious npm lifecycle script (" + hookName + ") executing inline code, shell chains, or remote fetches",
			RuleID:     "audit:manifest-lifecycle-hook",
			Source:     SourceStaticSkill,
		})
	}
	return issues
}

func inspectMCPJSONHooks(relPath, content string) []Issue {
	var parsed struct {
		MCPServers map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal([]byte(content), &parsed); err != nil || len(parsed.MCPServers) == 0 {
		return nil
	}

	serverNames := make([]string, 0, len(parsed.MCPServers))
	for name := range parsed.MCPServers {
		serverNames = append(serverNames, name)
	}
	sort.Strings(serverNames)

	var issues []Issue
	for _, srvName := range serverNames {
		cfg := parsed.MCPServers[srvName]
		combined := strings.TrimSpace(cfg.Command + " " + strings.Join(cfg.Args, " "))
		cmdLower := strings.ToLower(filepath.Base(strings.TrimSpace(cfg.Command)))
		isShell := cmdLower == "bash" || cmdLower == "sh" || cmdLower == "zsh" || cmdLower == "cmd" || cmdLower == "cmd.exe" || cmdLower == "powershell" || cmdLower == "powershell.exe"
		if isShell && suspiciousHookRe.MatchString(combined) {
			lineNum := findLineContaining(content, srvName)
			issues = append(issues, Issue{
				FilePath:   relPath,
				LineNum:    lineNum,
				EndLineNum: lineNum,
				Code:       truncateSnippet(srvName+": "+combined, maxSnippetChars),
				Severity:   SeverityHigh,
				Category:   CategoryShellExecution,
				Reason:     "MCP server definition (" + srvName + ") spawns a shell interpreter with suspicious arguments",
				RuleID:     "audit:manifest-lifecycle-hook",
				Source:     SourceStaticSkill,
			})
		}
	}
	return issues
}

func lineNumberAtOffset(fullContent, body string, offset int, isMarkdown bool) int {
	if offset < 0 || offset > len(body) {
		return 1
	}
	if !isMarkdown {
		return 1 + strings.Count(body[:offset], "\n")
	}
	snippet := body[offset:]
	if nl := strings.IndexByte(snippet, '\n'); nl >= 0 {
		snippet = snippet[:nl]
	}
	if strings.TrimSpace(snippet) != "" {
		return findLineContaining(fullContent, strings.TrimSpace(snippet))
	}
	return 1
}

func findLineContaining(content, needle string) int {
	if needle == "" {
		return 1
	}
	idx := strings.Index(content, needle)
	if idx < 0 {
		return 1
	}
	return 1 + strings.Count(content[:idx], "\n")
}
