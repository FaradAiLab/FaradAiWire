package audit

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// ErrSSRFBlocked is returned when a remote repository URL resolves to a restricted local/private/metadata network.
var ErrSSRFBlocked = errors.New("remote URL blocked by SSRF protection (loopback, private, link-local, or cloud metadata address)")

type ipLookupFunc func(ctx context.Context, host string) ([]net.IP, error)

var remoteCredsInTextRe = regexp.MustCompile(`(?i)\b(https?|ssh)://[^\s/@]+@`)

var blockedRemotePrefixes = func() []netip.Prefix {
	cidrs := []string{
		"127.0.0.0/8",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"100.64.0.0/10",
		"169.254.0.0/16",
		"0.0.0.0/8",
		"192.0.2.0/24",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"198.18.0.0/15",
		"224.0.0.0/4",
		"255.255.255.255/32",
		"::1/128",
		"::/128",
		"64:ff9b::/96",
		"64:ff9b:1::/48",
		"100::/64",
		"2001::/32",
		"2002::/16",
		"fc00::/7",
		"fe80::/10",
		"ff00::/8",
		"fd00:ec2::254/128",
	}
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		prefixes = append(prefixes, netip.MustParsePrefix(c))
	}
	return prefixes
}()

// RedactRemoteURL strips embedded userinfo (username/password/token) from remote repository URLs
// before logging, returning errors, or emitting CLI/JSON/SARIF reports.
func RedactRemoteURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.HasPrefix(trimmed, "git@") {
		return trimmed
	}
	if parsed, err := url.Parse(trimmed); err == nil && parsed.User != nil {
		return parsed.Redacted()
	}
	return remoteCredsInTextRe.ReplaceAllString(trimmed, "${1}://[REDACTED]@")
}

func redactCredentialsInText(s string) string {
	return remoteCredsInTextRe.ReplaceAllString(s, "${1}://[REDACTED]@")
}

// IsRemoteTarget returns true if target uses an allowed remote repository scheme
// (http://, https://, git@, or ssh://). file:// is intentionally excluded.
func IsRemoteTarget(target string) bool {
	trimmed := strings.TrimSpace(target)
	return strings.HasPrefix(trimmed, "http://") ||
		strings.HasPrefix(trimmed, "https://") ||
		strings.HasPrefix(trimmed, "git@") ||
		strings.HasPrefix(trimmed, "ssh://")
}

// IsFileSchemeTarget returns true if target uses a file:// URL.
func IsFileSchemeTarget(target string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(target)), "file://")
}

func defaultIPLookup(ctx context.Context, host string) ([]net.IP, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.IP)
	}
	return ips, nil
}

func isRestrictedHostname(host string) bool {
	lowerHost := strings.ToLower(strings.TrimSuffix(host, "."))
	return lowerHost == "localhost" ||
		lowerHost == "metadata.google.internal" ||
		strings.HasSuffix(lowerHost, ".internal") ||
		strings.HasSuffix(lowerHost, ".local")
}

func validateRemoteURL(ctx context.Context, rawURL string, lookupFn ipLookupFunc) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cleanURL := strings.TrimSpace(rawURL)
	if cleanURL == "" {
		return errors.New("remote URL is empty")
	}
	if strings.ContainsAny(cleanURL, "\r\n\x00") || strings.HasPrefix(cleanURL, "-") {
		return errors.New("malformed remote URL contains illegal characters or option prefixes")
	}
	if IsFileSchemeTarget(cleanURL) {
		return errors.New("file:// URLs are not supported in remote sandbox mode; pass the local filesystem path directly")
	}
	if !IsRemoteTarget(cleanURL) {
		return fmt.Errorf("unsupported remote URL scheme: %s", RedactRemoteURL(rawURL))
	}

	host := ""
	if strings.HasPrefix(cleanURL, "git@") {
		rest := strings.TrimPrefix(cleanURL, "git@")
		colonIdx := strings.IndexByte(rest, ':')
		if colonIdx <= 0 || colonIdx == len(rest)-1 {
			return fmt.Errorf("invalid SCP-style git remote URL: %s", RedactRemoteURL(rawURL))
		}
		host = rest[:colonIdx]
	} else {
		parsed, err := url.Parse(cleanURL)
		if err != nil {
			return fmt.Errorf("invalid remote repository URL: %w", err)
		}
		if parsed.Host == "" {
			return errors.New("invalid remote repository URL: missing host")
		}
		if parsed.User != nil && strings.HasPrefix(parsed.User.Username(), "-") {
			return errors.New("invalid remote repository URL: username cannot start with '-'")
		}
		host = parsed.Hostname()
	}

	if host == "" {
		return errors.New("remote repository URL has empty host")
	}
	if strings.HasPrefix(host, "-") {
		return errors.New("invalid remote repository URL: host cannot start with '-'")
	}
	if isRestrictedHostname(host) {
		return fmt.Errorf("%w: restricted host %q", ErrSSRFBlocked, host)
	}

	if lookupFn == nil {
		lookupFn = defaultIPLookup
	}

	// If host is an IP literal, validate directly; otherwise resolve DNS and validate every IP.
	if ip := net.ParseIP(host); ip != nil {
		if isBlockedRemoteIP(ip) {
			return fmt.Errorf("%w: %s", ErrSSRFBlocked, ip.String())
		}
		return nil
	}

	ips, err := lookupFn(ctx, host)
	if err != nil {
		return fmt.Errorf("resolve remote host %q: %w", host, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("%w: no IP addresses resolved for %q", ErrSSRFBlocked, host)
	}
	for _, ip := range ips {
		if isBlockedRemoteIP(ip) {
			return fmt.Errorf("%w: %s resolved to restricted IP %s", ErrSSRFBlocked, host, ip.String())
		}
	}
	return nil
}

func isBlockedRemoteIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	for _, p := range blockedRemotePrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func validateGitRefName(ref string) error {
	if ref == "" {
		return errors.New("git ref name cannot be empty")
	}
	if strings.HasPrefix(ref, "-") || strings.HasSuffix(ref, "/") || strings.HasSuffix(ref, ".lock") {
		return fmt.Errorf("invalid or unsafe git ref name %q", ref)
	}
	if strings.Contains(ref, "..") || strings.Contains(ref, "@{") || strings.ContainsAny(ref, " \t\r\n\x00\\~^:?*[]") {
		return fmt.Errorf("invalid characters in git ref name %q", ref)
	}
	return nil
}

// parseGitHubTreeURL splits https://github.com/<owner>/<repo>/tree/<rest> into the cloneable
// repository URL and the raw <ref>/<subdir> tail.
func parseGitHubTreeURL(rawURL string) (repoURL string, treeRemainder string, isTree bool, err error) {
	cleanURL := strings.TrimSpace(rawURL)
	parsed, parseErr := url.Parse(cleanURL)
	if parseErr != nil {
		return "", "", false, fmt.Errorf("parse URL: %w", parseErr)
	}
	if !strings.EqualFold(parsed.Hostname(), "github.com") {
		return cleanURL, "", false, nil
	}

	trimmedPath := strings.Trim(parsed.Path, "/")
	parts := strings.Split(trimmedPath, "/")
	if len(parts) < 4 || parts[2] != "tree" {
		return cleanURL, "", false, nil
	}

	owner := parts[0]
	repo := strings.TrimSuffix(parts[1], ".git")
	rest := strings.Join(parts[3:], "/")
	if owner == "" || repo == "" || rest == "" {
		return "", "", false, fmt.Errorf("malformed GitHub tree URL: %s", RedactRemoteURL(rawURL))
	}
	if strings.Contains(owner, "..") || strings.Contains(repo, "..") {
		return "", "", false, errors.New("invalid owner or repository segment in URL")
	}

	u := url.URL{
		Scheme: parsed.Scheme,
		User:   parsed.User,
		Host:   parsed.Host,
		Path:   fmt.Sprintf("/%s/%s.git", owner, repo),
	}
	return u.String(), rest, true, nil
}

// resolveGitHubSubdirRef matches the longest valid branch/tag name from ls-remote refs
// against treeRemainder so refs containing '/' (e.g. feature/auth/v2) resolve unambiguously.
func resolveGitHubSubdirRef(ctx context.Context, repoURL, treeRemainder string, lsRemoteFn func(context.Context, string) ([]string, error)) (string, string, error) {
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	if strings.ContainsAny(treeRemainder, "\r\n\x00\\") {
		return "", "", errors.New("illegal characters in GitHub tree path")
	}

	refs, err := lsRemoteFn(ctx, repoURL)
	if err != nil {
		return "", "", fmt.Errorf("query remote refs for %s: %w", RedactRemoteURL(repoURL), err)
	}

	bestRef := ""
	bestSubdir := ""
	for _, candidate := range refs {
		candidate = strings.Trim(candidate, "/")
		if candidate == "" || validateGitRefName(candidate) != nil {
			continue
		}
		if treeRemainder == candidate {
			if len(candidate) > len(bestRef) {
				bestRef = candidate
				bestSubdir = "."
			}
			continue
		}
		prefix := candidate + "/"
		if strings.HasPrefix(treeRemainder, prefix) && len(candidate) > len(bestRef) {
			bestRef = candidate
			bestSubdir = strings.TrimPrefix(treeRemainder, prefix)
		}
	}

	if bestRef == "" {
		return "", "", fmt.Errorf("could not resolve remote branch or tag for tree path %q", treeRemainder)
	}

	if bestSubdir != "." {
		if strings.ContainsAny(bestSubdir, "*?[]") {
			return "", "", fmt.Errorf("unsafe glob character in subdirectory path %q", bestSubdir)
		}
		for _, seg := range strings.Split(bestSubdir, "/") {
			if seg == ".." || seg == "." || seg == "" || seg == ".git" {
				return "", "", fmt.Errorf("unsafe subdirectory segment %q in tree URL", bestSubdir)
			}
		}
		cleaned := path.Clean(bestSubdir)
		if strings.HasPrefix(cleaned, "..") || path.IsAbs(cleaned) || cleaned == ".git" {
			return "", "", fmt.Errorf("unsafe subdirectory path %q", bestSubdir)
		}
		bestSubdir = cleaned
	}

	return bestRef, bestSubdir, nil
}
