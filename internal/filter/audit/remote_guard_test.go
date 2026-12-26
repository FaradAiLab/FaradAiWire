package audit

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

func TestRemoteGuard_SchemeAllowlistAndFileRejection(t *testing.T) {
	tests := []struct {
		target   string
		isRemote bool
		isFile   bool
	}{
		{"https://github.com/FaradAiLab/FaradAiWire", true, false},
		{"http://gitlab.example.com/org/repo.git", true, false},
		{"git@github.com:FaradAiLab/FaradAiWire.git", true, false},
		{"ssh://git@custom.host/repo", true, false},
		{"file:///tmp/some-repo", false, true},
		{"./local/skill", false, false},
		{"", false, false},
	}

	for _, tc := range tests {
		if got := IsRemoteTarget(tc.target); got != tc.isRemote {
			t.Errorf("IsRemoteTarget(%q) = %v, want %v", tc.target, got, tc.isRemote)
		}
		if got := IsFileSchemeTarget(tc.target); got != tc.isFile {
			t.Errorf("IsFileSchemeTarget(%q) = %v, want %v", tc.target, got, tc.isFile)
		}
	}

	ctx := context.Background()
	publicLookup := func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("140.82.121.4")}, nil
	}

	for _, bad := range []string{
		"file:///tmp/repo",
		"--upload-pack=calc.exe",
		"https://github.com/evil/repo\nrm -rf /",
		"https:///missing-host/repo",
	} {
		if err := validateRemoteURL(ctx, bad, publicLookup); err == nil {
			t.Errorf("validateRemoteURL(%q) expected error, got nil", bad)
		}
	}
}

func TestRemoteGuard_SSRFProtection(t *testing.T) {
	ctx := context.Background()

	blockedCases := []struct {
		name string
		url  string
		ip   string
	}{
		{"loopback IPv4", "http://127.0.0.1/repo.git", "127.0.0.1"},
		{"loopback IPv6", "http://[::1]/repo.git", "::1"},
		{"localhost hostname", "https://localhost/repo.git", "127.0.0.1"},
		{"RFC1918 10.x", "https://internal.corp/repo.git", "10.0.0.5"},
		{"RFC1918 172.16.x", "https://internal.corp/repo.git", "172.16.10.2"},
		{"RFC1918 192.168.x", "https://internal.corp/repo.git", "192.168.1.50"},
		{"AWS/GCP IMDSv1", "http://169.254.169.254/latest/meta-data/", "169.254.169.254"},
		{"AWS IMDSv2 IPv6", "http://[fd00:ec2::254]/repo", "fd00:ec2::254"},
		{"CGNAT 100.64/10", "https://cgnat.internal/repo", "100.64.0.1"},
		{"GCP metadata host", "http://metadata.google.internal/computeMetadata/v1/", "140.82.121.4"},
	}

	for _, tc := range blockedCases {
		t.Run(tc.name, func(t *testing.T) {
			lookup := func(context.Context, string) ([]net.IP, error) {
				return []net.IP{net.ParseIP(tc.ip)}, nil
			}
			if err := validateRemoteURL(ctx, tc.url, lookup); err == nil {
				t.Errorf("expected SSRF error for %s (%s), got nil", tc.url, tc.ip)
			}
		})
	}

	publicLookup := func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("140.82.121.4")}, nil
	}
	if err := validateRemoteURL(ctx, "https://github.com/FaradAiLab/FaradAiWire", publicLookup); err != nil {
		t.Errorf("expected public GitHub URL to pass SSRF guard, got: %v", err)
	}
}

func TestRemoteGuard_GitHubTreeURLAndSubdirRefResolution(t *testing.T) {
	ctx := context.Background()

	repoURL, treeRest, isTree, err := parseGitHubTreeURL("https://github.com/org/skills-pack/tree/feature/auth/v2/skills/oauth")
	if err != nil || !isTree {
		t.Fatalf("parseGitHubTreeURL failed: isTree=%v err=%v", isTree, err)
	}
	if repoURL != "https://github.com/org/skills-pack.git" {
		t.Errorf("repoURL = %q, want https://github.com/org/skills-pack.git", repoURL)
	}

	lsRemote := func(context.Context, string) ([]string, error) {
		return []string{
			"main",
			"feature/auth",
			"feature/auth/v2",
			"v1.0.0",
		}, nil
	}

	ref, subdir, err := resolveGitHubSubdirRef(ctx, repoURL, treeRest, lsRemote)
	if err != nil {
		t.Fatalf("resolveGitHubSubdirRef error: %v", err)
	}
	if ref != "feature/auth/v2" || subdir != "skills/oauth" {
		t.Errorf("got ref=%q subdir=%q; want ref=%q subdir=%q", ref, subdir, "feature/auth/v2", "skills/oauth")
	}

	// Reject .. traversal in subdir
	_, badRest, isTree, err := parseGitHubTreeURL("https://github.com/org/skills-pack/tree/main/../../etc/passwd")
	if err == nil && isTree {
		if _, _, rErr := resolveGitHubSubdirRef(ctx, "https://github.com/org/skills-pack.git", badRest, lsRemote); rErr == nil {
			t.Errorf("expected .. traversal in subdir to be rejected")
		}
	}
}

func TestRemoteGuard_HardeningEdgeCases(t *testing.T) {
	ctx := context.Background()

	// 1. Missing host returns clean error without %!w(<nil>)
	if err := validateRemoteURL(ctx, "https:///path", nil); err == nil || strings.Contains(err.Error(), "%!w") {
		t.Errorf("expected clean missing-host error without %%!w(<nil>), got %v", err)
	}

	// 2. RedactRemoteURL strips credentials from URLs and text
	redacted := RedactRemoteURL("https://user:ghp_secret@github.com/org/repo.git")
	if strings.Contains(redacted, "ghp_secret") {
		t.Errorf("RedactRemoteURL leaked password/token: %q", redacted)
	}

	// 3. Leading '-' git refs rejected against argument injection
	if err := validateGitRefName("--pathspec-from-file=/etc/passwd"); err == nil {
		t.Errorf("expected leading '-' ref to be rejected")
	}
	if err := validateGitRefName("feature/auth/v2"); err != nil {
		t.Errorf("valid slash ref rejected: %v", err)
	}

	// 4. resolveGitHubSubdirRef rejects .git subdir and glob characters and ignores '-' refs
	_, badSubdir, isTree, err := parseGitHubTreeURL("https://github.com/org/repo/tree/main/.git")
	if err == nil && isTree {
		ls := func(context.Context, string) ([]string, error) { return []string{"main", "--upload-pack=evil"}, nil }
		if _, _, rErr := resolveGitHubSubdirRef(ctx, "https://github.com/org/repo.git", badSubdir, ls); rErr == nil {
			t.Errorf("expected .git subdir to be rejected")
		}
		if _, _, rErr := resolveGitHubSubdirRef(ctx, "https://github.com/org/repo.git", "--upload-pack=evil", ls); rErr == nil {
			t.Errorf("expected dangerous ref starting with '-' to be ignored/rejected")
		}
		if _, _, rErr := resolveGitHubSubdirRef(ctx, "https://github.com/org/repo.git", "main/skills/*", ls); rErr == nil {
			t.Errorf("expected glob metacharacter '*' in subdir to be rejected")
		}
	}

	// 5. Pinned dialer blocks DNS rebinding resolution to private/IMDS IP
	rebindingDial := newPinnedDialer(func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("169.254.169.254")}, nil
	})
	if _, dErr := rebindingDial(ctx, "tcp", "attacker.example:443"); !errors.Is(dErr, ErrSSRFBlocked) {
		t.Errorf("expected ErrSSRFBlocked on rebinding lookup, got %v", dErr)
	}

	// 6. Hardened git config args enforce redirect disabling, protocol allowlist, and isolated SSH
	args := strings.Join(buildHardenedConfigArgs(false), " ")
	for _, want := range []string{
		"http.followRedirects=false",
		"protocol.allow=never",
		"protocol.https.allow=always",
		"core.sshCommand=ssh -F /dev/null",
		"fetch.fsckObjects=true",
	} {
		if !strings.Contains(args, want) {
			t.Errorf("hardened config args missing %q in %q", want, args)
		}
	}
}

func TestRedactRemoteURL_PreservesWindowsPaths(t *testing.T) {
	paths := []string{
		`C:\Users\RUNNER~1\AppData\Local\Temp\TestSkillAuditSARIF\001`,
		`D:/Workspace/My Skill`,
	}
	for _, p := range paths {
		if got := RedactRemoteURL(p); got != p {
			t.Errorf("RedactRemoteURL(%q) = %q, want unchanged local path", p, got)
		}
	}

	if got := RedactRemoteURL("https://user:ghp_secret@github.com/org/repo.git?token=abc"); strings.Contains(got, "ghp_secret") || strings.Contains(got, "abc") {
		t.Errorf("RedactRemoteURL leaked credentials from remote URL: %q", got)
	}
}
