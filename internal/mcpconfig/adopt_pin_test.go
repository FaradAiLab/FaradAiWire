package mcpconfig

import "testing"

func TestDetectUnpinnedStdioRunner(t *testing.T) {
	cases := []struct {
		cmd     string
		args    []string
		eco     string
		pkg     string
		ver     string
		unpin   bool
	}{
		{"npx", []string{"-y", "@modelcontextprotocol/server-filesystem", "."}, "npm", "@modelcontextprotocol/server-filesystem", "", true},
		{"npx", []string{"-y", "@modelcontextprotocol/server-filesystem@1.2.3"}, "npm", "@modelcontextprotocol/server-filesystem", "1.2.3", false},
		{"npx", []string{"-y", "my-mcp@latest"}, "npm", "my-mcp", "latest", true},
		{"uvx", []string{"mcp-server-git"}, "pypi", "mcp-server-git", "", true},
		{"uvx", []string{"mcp-server-git==0.6.1"}, "pypi", "mcp-server-git", "0.6.1", false},
		{"bunx", []string{"foo-mcp"}, "npm", "foo-mcp", "", true},
		{"/usr/local/bin/node", []string{"server.js"}, "", "", "", false},
	}

	for _, tc := range cases {
		info := DetectUnpinnedStdioRunner(tc.cmd, tc.args)
		if info.Ecosystem != tc.eco || info.PackageName != tc.pkg || info.PinnedVersion != tc.ver || info.IsUnpinned != tc.unpin {
			t.Errorf("DetectUnpinnedStdioRunner(%q, %v) = %+v, want eco=%q pkg=%q ver=%q unpin=%v",
				tc.cmd, tc.args, info, tc.eco, tc.pkg, tc.ver, tc.unpin)
		}
	}
}
