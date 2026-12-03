package mcpconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/FaradAiLab/FaradAiWire/internal/config"
	"github.com/FaradAiLab/FaradAiWire/internal/pathguard"
)

// expandPath expands leading '~/' (or '~') as well as $VAR/${VAR} and %VAR% environment variables.
func expandPath(p string) string {
	if p == "" {
		return ""
	}

	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "~\\") {
		home, err := os.UserHomeDir()
		if err == nil {
			rest := strings.TrimPrefix(strings.TrimPrefix(p[1:], "/"), "\\")
			p = filepath.Join(home, rest)
		}
	}

	p = expandPercentVars(os.ExpandEnv(p))
	return filepath.Clean(p)
}

func expandPercentVars(p string) string {
	if !strings.ContainsRune(p, '%') {
		return p
	}
	var b strings.Builder
	b.Grow(len(p))
	for i := 0; i < len(p); {
		if p[i] == '%' {
			if end := strings.IndexByte(p[i+1:], '%'); end > 0 {
				varName := p[i+1 : i+1+end]
				if val, ok := os.LookupEnv(varName); ok {
					b.WriteString(val)
					i = i + 1 + end + 1
					continue
				}
			}
		}
		b.WriteByte(p[i])
		i++
	}
	return b.String()
}

// isSelfReference checks if an MCP server definition points to FaradAiWire itself,
// preventing infinite forwarding loops, circular recursion, and duplicate re-adoption cycles.
func isSelfReference(name string, cmd string, args []string, url string) bool {
	// 1. Check server name
	lowerName := strings.ToLower(name)
	if strings.HasPrefix(lowerName, "farad-ai") ||
		strings.HasPrefix(lowerName, "faradai") ||
		strings.Contains(lowerName, "faradaiwire") ||
		strings.Contains(lowerName, "faradaimcp") {
		return true
	}

	// 2. Check binary command
	if cmd != "" {
		lowerCmd := strings.ToLower(filepath.Base(cmd))
		if lowerCmd == "faradaiwire" || strings.HasPrefix(lowerCmd, "faradaiwire") {
			return true
		}
	}

	// 3. Check CLI arguments (e.g. wrapper script invoking connect subcommand)
	for _, arg := range args {
		if arg == "connect" {
			for _, a := range args {
				if a == "--profile" || a == "-profile" ||
					strings.HasPrefix(a, "--profile=") || strings.HasPrefix(a, "-profile=") {
					return true
				}
			}
		}
	}

	// 4. Check URL / Ingress loopback port (active/env port, canonical 19410, and legacy 8090)
	if isSelfReferenceURL(url) {
		return true
	}

	return false
}

func isSelfReferenceURL(rawURL string) bool {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return false
	}
	candidate := trimmed
	if !strings.Contains(candidate, "://") {
		candidate = "http://" + candidate
	}
	parsed, err := url.Parse(candidate)
	if err != nil {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return false
	}
	portStr := parsed.Port()
	if portStr == "" {
		return false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return false
	}
	activePort := (&config.Config{}).GetListenPort()
	return port == activePort || port == config.DefaultListenPort || port == 8090
}

const maxConfigFileBytes int64 = 10 << 20 // 10 MiB safety ceiling for client MCP configs

// readBoundedRegularFile reads up to maxBytes from a regular file, rejecting
// non-regular files (directories, FIFOs, devices) and oversized configs.
func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	// Stat before open so non-regular files like FIFOs/devices cannot block on open().
	preInfo, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !preInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file (mode %s)", preInfo.Mode().Type())
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = f.Close()
	}()

	// Re-stat the open descriptor to prevent TOCTOU swaps and enforce size limits.
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file (mode %s)", fi.Mode().Type())
	}
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("file size %d exceeds maximum allowed %d bytes", fi.Size(), maxBytes)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file size exceeds maximum allowed %d bytes", maxBytes)
	}
	return data, nil
}

// readConfigFile reads and deserializes a client JSON/JSONC configuration file.
func readConfigFile(path string) (map[string]interface{}, []DiscoveredServer, error) {
	data, err := readBoundedRegularFile(path, maxConfigFileBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("read config file '%s': %w", path, err)
	}

	cleaned, err := StripCommentsAndTrailingCommas(data)
	if err != nil {
		return nil, nil, fmt.Errorf("strip comments in '%s': %w", path, err)
	}

	// Some clients (e.g. Google Antigravity on fresh install) leave an empty or
	// comment-only config file before any MCP server is added; treat it as empty.
	if len(bytes.TrimSpace(cleaned)) == 0 {
		return map[string]interface{}{}, nil, nil
	}

	var rawMap map[string]interface{}
	if err := json.Unmarshal(cleaned, &rawMap); err != nil {
		return nil, nil, fmt.Errorf("unmarshal config '%s': %w", path, err)
	}

	var servers []DiscoveredServer
	mcpServersRaw, ok := rawMap["mcpServers"].(map[string]interface{})
	if ok {
		for name, serverVal := range mcpServersRaw {
			serverMap, sOk := serverVal.(map[string]interface{})
			if !sOk {
				continue
			}

			ds := DiscoveredServer{
				Name: name,
			}

			if cmd, cOk := serverMap["command"].(string); cOk {
				ds.Command = cmd
			}
			if argsRaw, aOk := serverMap["args"].([]interface{}); aOk {
				for _, arg := range argsRaw {
					if argStr, ok := arg.(string); ok {
						ds.Args = append(ds.Args, argStr)
					}
				}
			}
			if envRaw, eOk := serverMap["env"].(map[string]interface{}); eOk {
				ds.Env = make(map[string]string, len(envRaw))
				for k, v := range envRaw {
					if vStr, ok := v.(string); ok {
						ds.Env[k] = vStr
					}
				}
			}
			if urlStr, uOk := serverMap["url"].(string); uOk {
				ds.URL = urlStr
			} else if sUrlStr, suOk := serverMap["serverUrl"].(string); suOk {
				ds.URL = sUrlStr
			}
			if headersRaw, hOk := serverMap["headers"].(map[string]interface{}); hOk {
				ds.Headers = make(map[string]string, len(headersRaw))
				for k, v := range headersRaw {
					if vStr, ok := v.(string); ok {
						ds.Headers[k] = vStr
					}
				}
			}

			// Skip self-references to FaradAiWire (by name, binary command, args, or port 8090)
			if isSelfReference(ds.Name, ds.Command, ds.Args, ds.URL) {
				continue
			}

			servers = append(servers, ds)
		}
	}

	// Sort servers deterministically by name
	sort.Slice(servers, func(i, j int) bool {
		return servers[i].Name < servers[j].Name
	})

	return rawMap, servers, nil
}

func resolveBoundProfileFromFile(path string) (string, bool, error) {
	rawMap, _, err := readConfigFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		return "", false, err
	}
	return extractBoundProfile(rawMap)
}

func extractBoundProfile(rawMap map[string]interface{}) (string, bool, error) {
	if rawMap == nil {
		return "", false, nil
	}
	mcpServers, ok := rawMap["mcpServers"].(map[string]interface{})
	if !ok || len(mcpServers) == 0 {
		return "", false, nil
	}

	var selfKeys []string
	hasCanonical := false
	for name, val := range mcpServers {
		sMap, ok := val.(map[string]interface{})
		if !ok {
			continue
		}
		cmd, args, urlStr := extractServerFields(sMap)
		if !isSelfReference(name, cmd, args, urlStr) {
			continue
		}
		if name == "farad-ai-wire" {
			hasCanonical = true
		} else {
			selfKeys = append(selfKeys, name)
		}
	}

	sort.Strings(selfKeys)
	if hasCanonical {
		selfKeys = append([]string{"farad-ai-wire"}, selfKeys...)
	}

	for _, key := range selfKeys {
		sMap, ok := mcpServers[key].(map[string]interface{})
		if !ok {
			continue
		}
		_, args, urlStr := extractServerFields(sMap)
		profile, found, err := extractProfileFromArgsAndURL(args, urlStr)
		if err != nil {
			return "", true, fmt.Errorf("invalid bound profile in %q: %w", key, err)
		}
		if found {
			if err := pathguard.ValidateSafeIdentifier(profile); err != nil {
				return "", true, fmt.Errorf("invalid bound profile identifier %q in %q: %w", profile, key, err)
			}
			return profile, true, nil
		}
	}

	return "", false, nil
}

func extractServerFields(serverMap map[string]interface{}) (string, []string, string) {
	cmd, _ := serverMap["command"].(string)
	var args []string
	if aRaw, ok := serverMap["args"].([]interface{}); ok {
		for _, a := range aRaw {
			if aStr, ok := a.(string); ok {
				args = append(args, aStr)
			}
		}
	}
	urlStr, _ := serverMap["url"].(string)
	if urlStr == "" {
		urlStr, _ = serverMap["serverUrl"].(string)
	}
	return cmd, args, urlStr
}

func extractProfileFromArgsAndURL(args []string, rawURL string) (string, bool, error) {
	hasConnect := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "connect" {
			hasConnect = true
			continue
		}
		switch {
		case arg == "--profile" || arg == "-profile":
			if i+1 >= len(args) {
				return "", true, fmt.Errorf("missing value after %s flag", arg)
			}
			val := strings.TrimSpace(args[i+1])
			if val == "" {
				return "", true, fmt.Errorf("empty value after %s flag", arg)
			}
			return val, true, nil
		case strings.HasPrefix(arg, "--profile="):
			val := strings.TrimSpace(strings.TrimPrefix(arg, "--profile="))
			if val == "" {
				return "", true, fmt.Errorf("empty value in --profile= flag")
			}
			return val, true, nil
		case strings.HasPrefix(arg, "-profile="):
			val := strings.TrimSpace(strings.TrimPrefix(arg, "-profile="))
			if val == "" {
				return "", true, fmt.Errorf("empty value in -profile= flag")
			}
			return val, true, nil
		}
	}

	if hasConnect {
		return "default", true, nil
	}

	return extractProfileFromURL(rawURL)
}

func extractProfileFromURL(rawURL string) (string, bool, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", false, nil
	}
	candidate := trimmed
	if !strings.Contains(candidate, "://") {
		candidate = "http://" + candidate
	}
	parsed, err := url.Parse(candidate)
	if err != nil {
		return "", false, nil
	}
	if qp := strings.TrimSpace(parsed.Query().Get("profile")); qp != "" {
		return qp, true, nil
	}
	trimmedPath := strings.Trim(parsed.Path, "/")
	if trimmedPath == "" {
		return "", false, nil
	}
	segs := strings.Split(trimmedPath, "/")
	if len(segs) >= 2 && (segs[0] == "sse" || segs[0] == "mcp") && segs[1] != "" {
		return segs[1], true, nil
	}
	return "", false, nil
}

// mutateConfigFile updates the target file by removing adoptedServerNames and injecting farad-ai-wire.
func mutateConfigFile(configPath string, profileName string, adoptedServerNames []string) error {
	rawMap, _, err := readConfigFile(configPath)
	if err != nil {
		return err
	}

	if rawMap == nil {
		rawMap = make(map[string]interface{})
	}

	mcpServers, ok := rawMap["mcpServers"].(map[string]interface{})
	if !ok {
		mcpServers = make(map[string]interface{})
		rawMap["mcpServers"] = mcpServers
	}

	adoptedSet := make(map[string]struct{}, len(adoptedServerNames))
	for _, name := range adoptedServerNames {
		adoptedSet[name] = struct{}{}
	}

	// Remove adopted servers from active mcpServers
	for name := range mcpServers {
		if _, shouldRemove := adoptedSet[name]; shouldRemove {
			delete(mcpServers, name)
		}
	}

	// Clean up any legacy, duplicate or alternate self-references (e.g. "faradaimcp")
	// to ensure only one clean canonical "farad-ai-wire" bridge remains.
	for name, val := range mcpServers {
		if name == "farad-ai-wire" {
			continue
		}
		if sMap, ok := val.(map[string]interface{}); ok {
			cmd, _ := sMap["command"].(string)
			url, _ := sMap["url"].(string)
			if url == "" {
				url, _ = sMap["serverUrl"].(string)
			}
			var args []string
			if aRaw, aOk := sMap["args"].([]interface{}); aOk {
				for _, a := range aRaw {
					if aStr, ok := a.(string); ok {
						args = append(args, aStr)
					}
				}
			}
			if isSelfReference(name, cmd, args, url) {
				delete(mcpServers, name)
			}
		}
	}

	// Inject FaradAiWire single connection only when no farad-ai-wire entry already exists,
	// preserving user-customized CLI flags, env, or HTTP/SSE settings verbatim.
	if _, exists := mcpServers["farad-ai-wire"]; !exists {
		mcpServers["farad-ai-wire"] = map[string]interface{}{
			"command": "faradaiwire",
			"args":    []string{"connect", "--profile", profileName},
		}
	}

	// Write formatted JSON back to file
	formatted, err := json.MarshalIndent(rawMap, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal mutated config: %w", err)
	}

	// Preserve existing file permissions if present; fallback to 0600
	perm := os.FileMode(0600)
	if fi, err := os.Stat(configPath); err == nil {
		perm = fi.Mode().Perm()
	}

	// Atomic write via unpredictable temp file with symlink check and fsync
	return atomicWriteFile(configPath, formatted, perm)
}

// restoreConfigFile restores configPath directly from backupPath.
func restoreConfigFile(configPath, backupPath string) error {
	data, err := os.ReadFile(backupPath)
	if err != nil {
		return fmt.Errorf("read backup '%s': %w", backupPath, err)
	}

	// Preserve existing file permissions if present; fallback to 0600
	perm := os.FileMode(0600)
	if fi, err := os.Stat(configPath); err == nil {
		perm = fi.Mode().Perm()
	} else if fi, err := os.Stat(backupPath); err == nil {
		perm = fi.Mode().Perm()
	}

	return atomicWriteFile(configPath, data, perm)
}

// atomicWriteFile safely writes data to path via a unique temp file in the target directory,
// refusing to overwrite symlinks, enforcing explicit permissions, syncing to disk, and renaming.
func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to write through symlink %q", path)
	}

	dir := filepath.Dir(path)
	tmpFile, err := os.CreateTemp(dir, "."+filepath.Base(path)+".faw-*")
	if err != nil {
		return fmt.Errorf("create temp file in '%s': %w", dir, err)
	}
	tmpPath := tmpFile.Name()
	defer func() {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(perm); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("chmod temp file '%s': %w", tmpPath, err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write temp file '%s': %w", tmpPath, err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("sync temp file '%s': %w", tmpPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp file '%s': %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("commit file '%s': %w", path, err)
	}
	tmpPath = ""
	return nil
}
