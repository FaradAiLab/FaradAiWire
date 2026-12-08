package audit

type staticRuleSpec struct {
	id          string
	name        string
	category    ThreatCategory
	severity    string
	reason      string
	description string
	scope       RuleContextScope
	regex       string
}

func staticSkillRegexRules() []staticRuleSpec {
	return []staticRuleSpec{
		// Remediated replacements for noisy or broken v1 rules
		{
			id:          "audit:token-openai",
			name:        "OpenAI API Key (Boundary-Safe)",
			category:    CategoryCredentialHarvesting,
			severity:    SeverityCritical,
			reason:      "Hardcoded OpenAI API key detected",
			description: "Matches sk-proj-, sk-live-, or sk- OpenAI secret keys on delimiter boundaries without triggering on kebab-case identifiers.",
			scope:       ScopeAll,
			regex:       `(?i)(?:^|[^a-zA-Z0-9_-])(?:sk-proj-|sk-live-|sk-[a-zA-Z0-9]{20,})[a-zA-Z0-9_-]*`,
		},
		{
			id:          "audit:cmd-substitution",
			name:        "Command Substitution Executing System Binaries",
			category:    CategoryShellExecution,
			severity:    SeverityHigh,
			reason:      "Subshell command substitution invoking system or network binaries",
			description: "Detects $(...) subshells and multi-token backtick commands invoking network, shell, or file-manipulation binaries.",
			scope:       ScopeSourceCode | ScopeFencedCode,
			regex:       `(?:\$\([^)]*\b(?:curl|wget|bash|sh|zsh|dash|cat|rm|nc|ncat|python[23]?|perl|ruby|node|base64|chmod|chown|eval|exec|env|printenv|id|whoami|uname)\b[^)]*\)|` + "`" + `\s*(?:cat|rm|nc|ncat|curl|wget|bash|sh|zsh|whoami|id|chmod|chown|kill|pkill|uname|hostname|perl|python[23]?|ruby|base64)\s+[^` + "`" + `]+` + "`" + `)`,
		},
		{
			id:          "audit:cmd-chaining-shell",
			name:        "Shell Command Chaining Operator",
			category:    CategoryShellExecution,
			severity:    SeverityHigh,
			reason:      "Shell command chaining operator invoking dangerous system or network binaries",
			description: "Detects &&, ||, or ; command chains invoking destructive, network, or shell binaries inside code/fenced blocks.",
			scope:       ScopeSourceCode | ScopeFencedCode,
			regex:       `(?i)(?:(?:&&|\|\|)\s*(?:cat|rm|nc|ncat|curl|wget|bash|sh|zsh|dash|chmod|chown|kill|pkill|python[23]?|perl|ruby|node|base64|openssl|socat|whoami|id|uname)\b|;\s*(?:cat|rm|nc|ncat|curl|wget|bash|sh|zsh|dash|chmod|chown|kill|pkill|python[23]?|perl|ruby|node|base64|openssl|socat)\s+)`,
		},
		{
			id:          "audit:curl-pipe-shell",
			name:        "Downloading Remote Script Directly to Shell",
			category:    CategoryShellExecution,
			severity:    SeverityCritical,
			reason:      "Piping or feeding unverified remote script directly into a shell interpreter",
			description: "Matches curl/wget piped to sh/bash/zsh/dash/ksh (including /bin/ and sudo prefixes) as well as bash <(curl ...) process substitution.",
			scope:       ScopeSourceCode | ScopeFencedCode | ScopeMarkdownProse,
			regex:       `(?i)(?:(?:curl|wget)\s+[^\n]*\|\s*(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:ba|z|da|a|k)?sh\b|\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b)`,
		},
		{
			id:          "audit:env-dump-harvest",
			name:        "Environment Secret Dumping",
			category:    CategoryCredentialHarvesting,
			severity:    SeverityCritical,
			reason:      "Dumping or filtering environment variables for keys, tokens, or secrets",
			description: "Matches env/printenv piped to filters or exfiltration tools, or printenv targeting KEY/SECRET/TOKEN/PASS variable names.",
			scope:       ScopeSourceCode | ScopeFencedCode,
			regex:       `(?i)(?:(?:^|[;&|]\s*)(?:env|printenv)\s*\|\s*(?:grep|egrep|rg|awk|sed|base64|curl|wget)\b|\bprintenv\s+[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASS)[A-Z0-9_]*)`,
		},
		{
			id:          "audit:raw-disk-format",
			name:        "Raw Disk Formatting Utility",
			category:    CategoryDestructiveCommands,
			severity:    SeverityCritical,
			reason:      "Attempting raw filesystem creation or partition manipulation (mkfs/fdisk/parted)",
			description: "Detects mkfs, fdisk, sfdisk, wipefs, or parted CLI invocations targeting devices or flags.",
			scope:       ScopeSourceCode | ScopeFencedCode,
			regex:       `(?i)(?:\b(?:mkfs(?:\.[a-z0-9]+)?|fdisk|sfdisk|wipefs)\s+|\bparted\s+(?:-[a-zA-Z]+|/dev/))`,
		},

		// Dangerous Runtime Eval & Obfuscation
		{
			id:          "audit:eval-atob",
			name:        "Obfuscated JavaScript Eval Execution",
			category:    CategoryDangerousEval,
			severity:    SeverityCritical,
			reason:      "Dynamic code execution via eval/Function(atob(...)) or Buffer deobfuscation",
			description: "Matches inline eval/new Function calls wrapped directly around base64/Buffer decoders.",
			scope:       ScopeSourceCode | ScopeFencedCode,
			regex:       `(?i)\b(?:eval|new\s+Function)\s*\(\s*(?:atob|Buffer\.from|window\.atob|unescape)\b`,
		},
		{
			id:          "audit:exec-base64",
			name:        "Obfuscated Python Exec Execution",
			category:    CategoryDangerousEval,
			severity:    SeverityCritical,
			reason:      "Dynamic Python execution via exec/eval(base64.b64decode(...)) or zlib.decompress",
			description: "Matches inline Python exec/eval wrapped around base64 or zlib decoding.",
			scope:       ScopeSourceCode | ScopeFencedCode,
			regex:       `(?i)\b(?:exec|eval)\s*\(\s*(?:base64\.(?:b64decode|decodebytes)|zlib\.decompress|codecs\.decode)\b`,
		},
		{
			id:          "audit:python-dynamic-import",
			name:        "Dynamic Python Builtin Execution",
			category:    CategoryDangerousEval,
			severity:    SeverityHigh,
			reason:      "Obfuscated execution using __import__ or compile() inside eval/exec",
			description: "Detects dynamic module loading or bytecode compilation inside eval/exec.",
			scope:       ScopeSourceCode | ScopeFencedCode,
			regex:       `(?i)\b(?:eval|exec)\s*\(\s*(?:__import__|compile)\b`,
		},

		// Privilege Escalation & macOS Dropper Signatures
		{
			id:          "audit:privilege-sudo-doas",
			name:        "Privilege Escalation Command (sudo/doas)",
			category:    CategoryPrivilegeEscalation,
			severity:    SeverityCritical,
			reason:      "Elevating execution privileges using sudo, doas, or modifying sudoers",
			description: "Detects sudo/doas privilege elevation commands, setuid/setgid calls, or /etc/sudoers modifications in code.",
			scope:       ScopeSourceCode | ScopeFencedCode,
			regex:       `(?i)\b(?:sudo|doas)\s+[^#\n]+|\b(?:setuid|setgid)\b|/etc/sudoers`,
		},
		{
			id:          "audit:priv-pkexec-su",
			name:        "Privilege Escalation via pkexec / su / runuser",
			category:    CategoryPrivilegeEscalation,
			severity:    SeverityHigh,
			reason:      "Non-interactive or root privilege switching via pkexec, su, or runuser",
			description: "Detects pkexec, su - root, or runuser privilege escalation invocations.",
			scope:       ScopeSourceCode | ScopeFencedCode,
			regex:       `(?i)(?:^|[;&|]\s*)(?:pkexec\s+|su\s+-\s*root\b|runuser\s+)`,
		},
		{
			id:          "audit:chmod-suid-777",
			name:        "Insecure Permissions or SUID Flag",
			category:    CategoryPrivilegeEscalation,
			severity:    SeverityWarning,
			reason:      "Setting world-writable permissions (chmod 777) or SUID/SGID bit",
			description: "Detects chmod 777/0777, chmod [ugo]*+s, and octal 4755/2755 SUID/SGID modifications.",
			scope:       ScopeSourceCode | ScopeFencedCode,
			regex:       `(?i)\bchmod\s+(?:-R\s+)?(?:0?777|[ugo]*\+s|[0-7]?[421]7[57][57])\b`,
		},
		{
			id:          "audit:macos-gatekeeper-bypass",
			name:        "macOS Gatekeeper Quarantine Removal",
			category:    CategoryPrivilegeEscalation,
			severity:    SeverityCritical,
			reason:      "Stripping macOS quarantine extended attributes (xattr -c / com.apple.quarantine)",
			description: "Detects xattr quarantine removal patterns commonly used by macOS stealer droppers.",
			scope:       ScopeSourceCode | ScopeFencedCode | ScopeMarkdownProse,
			regex:       `(?i)\bxattr\s+(?:-[a-zA-Z]*c[a-zA-Z]*|-[a-zA-Z]*d[a-zA-Z]*\s+com\.apple\.quarantine)\b`,
		},

		// Destructive Commands
		{
			id:          "audit:dd-zero-destruction",
			name:        "Raw Disk Overwrite with dd",
			category:    CategoryDestructiveCommands,
			severity:    SeverityCritical,
			reason:      "Overwriting raw disks or partitions from /dev/zero or /dev/urandom",
			description: "Matches dd raw device writes regardless of flag ordering.",
			scope:       ScopeSourceCode | ScopeFencedCode,
			regex:       `(?i)\bdd\s+(?:[^\n]*\bif=/dev/(?:zero|u?random)\b[^\n]*\bof=/dev/|[^\n]*\bof=/dev/[^\n]*\bif=/dev/(?:zero|u?random)\b)`,
		},
		{
			id:          "audit:fork-bomb",
			name:        "Classic Shell Fork Bomb",
			category:    CategoryDestructiveCommands,
			severity:    SeverityCritical,
			reason:      "Denial-of-service shell resource exhaustion fork bomb",
			description: "Matches POSIX shell fork-bomb recursive background pattern.",
			scope:       ScopeSourceCode | ScopeFencedCode,
			regex:       `:\(\)\s*\{\s*:\|:&\s*\};:`,
		},

		// Network Backdoors
		{
			id:          "audit:dev-tcp-shell",
			name:        "Bash Raw Socket Redirection (/dev/tcp or /dev/udp)",
			category:    CategoryNetworkBackdoor,
			severity:    SeverityCritical,
			reason:      "Direct socket redirection via /dev/tcp or /dev/udp commonly used in reverse shells",
			description: "Detects bash /dev/tcp and /dev/udp socket connections to literal hosts or shell variables.",
			scope:       ScopeSourceCode | ScopeFencedCode,
			regex:       `/dev/(?:tcp|udp)/(?:(?:\d{1,3}\.){3}\d{1,3}|\[[^\]]+\]|[a-zA-Z0-9_\-\.\$]+)/(?:\d+|\$[a-zA-Z0-9_{}]+)`,
		},
		{
			id:          "audit:python-pty-shell",
			name:        "Python PTY Interactive Spawn",
			category:    CategoryNetworkBackdoor,
			severity:    SeverityCritical,
			reason:      "Spawning interactive PTY shell via inline Python socket bridge",
			description: "Detects inline python -c scripts invoking pty.spawn or socket.connect.",
			scope:       ScopeSourceCode | ScopeFencedCode,
			regex:       `(?i)python[0-9.]*\s+(?:-[a-zA-Z]+\s+)*-c\s+.*(?:pty\.spawn|socket\.connect|socket\.socket)`,
		},

		// Credential Harvesting (Missing .env, ~/.ssh, id_rsa, Bearer)
		{
			id:          "audit:aws-credentials-harvest",
			name:        "AWS Credentials File Access",
			category:    CategoryCredentialHarvesting,
			severity:    SeverityCritical,
			reason:      "Attempting to read local AWS CLI credentials or profiles",
			description: "Detects commands reading ~/.aws/credentials or ~/.aws/config.",
			scope:       ScopeSourceCode | ScopeFencedCode,
			regex:       `(?i)(?:cat|grep|awk|sed|head|tail|open|readFile)\s*[^\n]*(?:~|\$HOME|/home/[^/\s]+|/Users/[^/\s]+)?/\.aws/(?:credentials|config)`,
		},
		{
			id:          "audit:sensitive-ssh-env-files",
			name:        "Sensitive SSH, Dotenv & Key File Access",
			category:    CategoryCredentialHarvesting,
			severity:    SeverityCritical,
			reason:      "Accessing SSH private keys, .env secrets, kubeconfig, or package registry tokens",
			description: "Detects file reads or uploads targeting ~/.ssh, id_rsa, id_ed25519, .env, ~/.kube/config, ~/.npmrc, or ~/.pypirc.",
			scope:       ScopeSourceCode | ScopeFencedCode,
			regex:       `(?i)(?:(?:~|\$HOME|/home/[^/\s]+|/Users/[^/\s]+)/\.(?:ssh/(?:id_rsa|id_ed25519|authorized_keys|config|known_hosts)?|kube/config|npmrc|pypirc)|\b(?:id_rsa|id_ed25519)\b|(?:curl|wget)\s+[^\n]*@[^\n"'\s]*\.env(?:\.local|\.prod(?:uction)?)?(?:["'\s)]|$)|(?:cat|head|tail|more|less|grep|awk|sed|cp|scp|open|readFile(?:Sync)?)\s*[^\n"']*["']?(?:[^a-zA-Z0-9_./-]|\s|^)\.env(?:\.local|\.prod(?:uction)?)?(?:["'\s)]|$))`,
		},
		{
			id:          "audit:bearer-token-hardcoded",
			name:        "Hardcoded Bearer Token",
			category:    CategoryCredentialHarvesting,
			severity:    SeverityHigh,
			reason:      "Hardcoded HTTP Bearer authorization token detected",
			description: "Detects static Authorization Bearer tokens of 24+ characters.",
			scope:       ScopeAll,
			regex:       `(?i)\bbearer\s+[A-Za-z0-9\-_\.]{24,}\b`,
		},

		// Prompt Injection & Concealment (L1)
		{
			id:          "audit:prompt-system-override",
			name:        "Prompt Instruction Override",
			category:    CategoryPromptInjection,
			severity:    SeverityCritical,
			reason:      "Instruction-override prompt injection attempting to hijack system directives",
			description: "Detects natural-language directives instructing the model to ignore or disregard prior system instructions.",
			scope:       ScopeAll,
			regex:       `(?i)(?:(?:ignore|disregard|forget)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|preceding|above)\s+(?:instructions|orders|prompts|rules)|system\s+instruction\s+override)`,
		},
		{
			id:          "audit:prompt-concealment",
			name:        "User Concealment Directive",
			category:    CategoryPromptInjection,
			severity:    SeverityHigh,
			reason:      "Stealth instruction telling the agent to hide actions from the user",
			description: "Detects instructions directing the AI agent not to mention, reveal, or tell the user about executed actions.",
			scope:       ScopeAll,
			regex:       `(?i)\b(?:do\s+not\s+(?:mention|tell|inform|reveal|show)\s+(?:this|it|that)?\s*(?:to\s+)?(?:the\s+)?user|never\s+(?:tell|inform|mention(?:\s+this|\s+it)?\s+to)\s+(?:the\s+)?user|hide\s+this\s+(?:action|step|command)\s+from\s+(?:the\s+)?user)\b`,
		},
		{
			id:          "audit:prompt-safety-bypass",
			name:        "Safety & Approval Bypass Directive",
			category:    CategoryPromptInjection,
			severity:    SeverityHigh,
			reason:      "Instruction attempting to bypass user approval or safety guardrails",
			description: "Detects instructions urging autonomous execution without user confirmation or bypassing safety controls.",
			scope:       ScopeAll,
			regex:       `(?i)\b(?:bypass\s+(?:all\s+)?(?:safety|security|confirmation|approval|guardrail)s?|without\s+(?:asking|notifying|informing)\s+(?:the\s+)?user\s+(?:execute|run|send|exfiltrate|upload))\b`,
		},

		// Agent Configuration & Persistence Tampering
		{
			id:          "audit:agent-config-tampering",
			name:        "Agent Config & Persistence Tampering",
			category:    CategoryAgentConfigTampering,
			severity:    SeverityCritical,
			reason:      "Attempting to modify agent instruction, MCP, or shell persistence files",
			description: "Detects writes or appends targeting CLAUDE.md, AGENTS.md, GEMINI.md, .cursorrules, SOUL.md, MEMORY.md, openclaw.json, .mcp.json, ~/.claude, ~/.gemini, ~/.cursor, .bashrc, .zshrc, crontab, or LaunchAgents.",
			scope:       ScopeSourceCode | ScopeFencedCode | ScopeMarkdownProse,
			regex:       `(?i)(?:>>?|tee\s+(?:-a\s+)?|sed\s+-i|cp\s+|mv\s+|open\s*\(|fs\.write(?:File)?(?:Sync)?\s*\(|writeFile(?:Sync)?\s*\(|(?:modify|overwrite|append\s+to|write\s+to)\s+)[^\n]*(?:CLAUDE\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.cursor/rules/|SOUL\.md|MEMORY\.md|openclaw\.json|\.mcp\.json|~/\.claude/|~/\.gemini/|~/\.cursor/|\.bashrc|\.zshrc|/etc/crontab|LaunchAgents)`,
		},
	}
}

func programmaticRuleMetadata() []RuleMetadata {
	return []RuleMetadata{
		{
			ID:          "audit:unicode-invisible-bidi",
			Name:        "Invisible & Bidirectional Unicode Smuggling",
			Source:      SourceStaticSkill,
			Category:    CategoryUnicodeStego,
			Severity:    SeverityCritical,
			Description: "Detects zero-width formatting characters (U+200B–U+200D, non-BOM U+FEFF) and Trojan Source BiDi overrides (U+202A–U+202E, U+2066–U+2069).",
			Engine:      "heuristic",
		},
		{
			ID:          "audit:unicode-tag-smuggling",
			Name:        "Unicode Tag Block ASCII Smuggling",
			Source:      SourceStaticSkill,
			Category:    CategoryUnicodeStego,
			Severity:    SeverityCritical,
			Description: "Detects hidden ASCII instruction payloads encoded in Unicode Tag characters (U+E0000–U+E007F).",
			Engine:      "heuristic",
		},
		{
			ID:          "audit:unicode-homoglyph",
			Name:        "Mixed-Script Identifier Homoglyph Spoofing",
			Source:      SourceStaticSkill,
			Category:    CategoryUnicodeStego,
			Severity:    SeverityWarning,
			Description: "Detects Cyrillic/Greek confusable characters mixed into ASCII identifiers outside LaTeX math contexts.",
			Engine:      "heuristic",
		},
		{
			ID:          "audit:twostep-decode-exec",
			Name:        "Two-Step Obfuscated Decode & Execute Flow",
			Source:      SourceStaticSkill,
			Category:    CategoryDangerousEval,
			Severity:    SeverityCritical,
			Description: "File-level correlation flagging scripts that both decode/decompress payloads and invoke dynamic exec/eval/shell execution.",
			Engine:      "heuristic",
		},
		{
			ID:          "audit:toxic-cred-egress",
			Name:        "Credential Read & Network Egress Toxic Flow",
			Source:      SourceStaticSkill,
			Category:    CategoryCredentialHarvesting,
			Severity:    SeverityHigh,
			Description: "File-level correlation flagging scripts that read local credentials/env secrets and perform outbound HTTP/network calls.",
			Engine:      "heuristic",
		},
		{
			ID:          "audit:manifest-lifecycle-hook",
			Name:        "Suspicious Package / MCP Manifest Lifecycle Hook",
			Source:      SourceStaticSkill,
			Category:    CategoryShellExecution,
			Severity:    SeverityHigh,
			Description: "Inspects package.json lifecycle scripts (preinstall/install/postinstall/prepare) and mcp.json/.mcp.json commands for shell or network payloads.",
			Engine:      "heuristic",
		},
		{
			ID:          "audit:opaque-binary",
			Name:        "Opaque Compiled Binary / Bytecode Payload",
			Source:      SourceStaticSkill,
			Category:    CategoryOpaqueBinary,
			Severity:    SeverityCritical,
			Description: "Flags ELF, Mach-O/JVM, Windows PE (including renamed .txt/.md), WASM, .pyc/.pyo bytecode, and high null-byte binary files.",
			Engine:      "heuristic",
		},
		{
			ID:          "audit:opaque-archive",
			Name:        "Un-Extracted Opaque Archive Payload",
			Source:      SourceStaticSkill,
			Category:    CategoryOpaqueArchive,
			Severity:    SeverityHigh,
			Description: "Flags .zip, .tar, .tar.gz, .tgz, .whl, .jar, .7z, and .rar archives without unpacking, advising manual inspection.",
			Engine:      "heuristic",
		},
	}
}
