package policy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

func defaultBuiltinDirection(r DlpPatternRule) Direction {
	if r.Category == "security" || strings.HasPrefix(r.ID, "rule:db-sql-") || r.ID == "rule:db-dump-query" {
		return DirectionRequest
	}
	return DirectionBoth
}

// Standard built-in rule definitions for regional compliance and technical domains.
func builtinRules() []DlpPatternRule {
	now := time.Now()
	return []DlpPatternRule{
		// 1. Turkey KVKK Rules
		{
			ID:            "rule:tr-tckn",
			Name:          "Turkey TCKN (Kimlik Numarası)",
			Description:   "Matches 11-digit Turkish National Identity Number (checksum validated)",
			Category:      "kvkk",
			Regex:         `\b[1-9][0-9]{10}\b`,
			DefaultAction: ActionMask,
			Validator:     "tr_tckn",
			CWE:           "CWE-359",
			Severity:      "HIGH",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:tr-iban",
			Name:          "Turkey IBAN",
			Description:   "Matches Turkish International Bank Account Number (ISO 13616 Mod-97 validated)",
			Category:      "kvkk",
			Regex:         `(?i)\bTR[0-9]{2}(?:[\s-]?[0-9A-Z]){22}\b`,
			DefaultAction: ActionMask,
			Validator:     "iban_mod97",
			CWE:           "CWE-359",
			Severity:      "HIGH",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:              "rule:tr-phone",
			Name:            "Turkey Mobile Phone",
			Description:     "Matches Turkish mobile phone numbers (+90 5xx; prefixless requires context keywords)",
			Category:        "kvkk",
			Regex:           `(?:\+?90|0)?5[0-9]{2}[\s\-]?[0-9]{3}[\s\-]?[0-9]{2}[\s\-]?[0-9]{2}\b`,
			DefaultAction:   ActionMask,
			ContextKeywords: []string{"+90", "tel", "phone", "telefon", "mobile", "gsm", "cep", "whatsapp", "call"},
			CWE:             "CWE-359",
			Severity:        "MEDIUM",
			IsBuiltin:       true,
			CreatedAt:       now,
			UpdatedAt:       now,
		},
		{
			ID:              "rule:tr-vkn",
			Name:            "Turkey Tax ID (VKN)",
			Description:     "Matches 10-digit Turkish Corporate Tax Number (checksum + context guarded)",
			Category:        "kvkk",
			Regex:           `\b[0-9]{10}\b`,
			DefaultAction:   ActionMask,
			Validator:       "tr_vkn",
			ContextKeywords: []string{"vkn", "vergi", "tax", "tin", "fatura", "mersis"},
			CWE:             "CWE-359",
			Severity:        "MEDIUM",
			IsBuiltin:       true,
			CreatedAt:       now,
			UpdatedAt:       now,
		},

		// 2. Qatar QCB & Regional Rules
		{
			ID:            "rule:qa-qid",
			Name:          "Qatar National ID (QID)",
			Description:   "Matches 11-digit Qatari National Identity Card Number (structurally validated)",
			Category:      "qatar_qcb",
			Regex:         `\b[23][0-9]{10}\b`,
			DefaultAction: ActionMask,
			Validator:     "qa_qid",
			CWE:           "CWE-359",
			Severity:      "HIGH",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:qa-iban",
			Name:          "Qatar IBAN",
			Description:   "Matches 29-character Qatari Central Bank IBAN (ISO 13616 Mod-97 validated)",
			Category:      "qatar_qcb",
			Regex:         `(?i)\bQA[0-9]{2}[\s-]?[A-Z]{4}(?:[\s-]?[0-9A-Z]){21}\b`,
			DefaultAction: ActionMask,
			Validator:     "iban_mod97",
			CWE:           "CWE-359",
			Severity:      "HIGH",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:              "rule:qa-phone",
			Name:            "Qatar Mobile Phone",
			Description:     "Matches 8-digit Qatari mobile phone numbers (prefixless requires context keywords)",
			Category:        "qatar_qcb",
			Regex:           `(?:\+?974[\s\-]?)?[3567][0-9]{7}\b`,
			DefaultAction:   ActionMask,
			ContextKeywords: []string{"+974", "tel", "phone", "mobile", "gsm", "whatsapp", "call"},
			CWE:             "CWE-359",
			Severity:        "MEDIUM",
			IsBuiltin:       true,
			CreatedAt:       now,
			UpdatedAt:       now,
		},
		{
			ID:            "rule:qa-credit-card",
			Name:          "Qatari Bank Payment Card",
			Description:   "Matches payment card numbers issued in GCC/Qatar (Luhn validated)",
			Category:      "qatar_qcb",
			Regex:         `\b(?:4(?:[\s\-]?[0-9]){12,15}|5[1-5](?:[\s\-]?[0-9]){14}|3[47](?:[\s\-]?[0-9]){13})\b`,
			DefaultAction: ActionBlock,
			Validator:     "luhn",
			CWE:           "CWE-311",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},

		// 3. EU GDPR Rules
		{
			ID:            "rule:eu-email",
			Name:          "Personal Email Address",
			Description:   "Matches personal and corporate email addresses",
			Category:      "gdpr",
			Regex:         `\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b`,
			DefaultAction: ActionMask,
			CWE:           "CWE-359",
			Severity:      "LOW",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:eu-credit-card",
			Name:          "Payment Card Number (PCI-DSS / GDPR)",
			Description:   "Matches Visa, MasterCard, Amex, and Discover numbers (Luhn validated)",
			Category:      "gdpr",
			Regex:         `\b(?:4(?:[\s\-]?[0-9]){12,15}|5[1-5](?:[\s\-]?[0-9]){14}|6(?:011|5[0-9]{2})(?:[\s\-]?[0-9]){12}|3[47](?:[\s\-]?[0-9]){13})\b`,
			DefaultAction: ActionBlock,
			Validator:     "luhn",
			CWE:           "CWE-311",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:              "rule:eu-passport",
			Name:            "EU Passport Number",
			Description:     "Matches European Union passport identification numbers (context guarded)",
			Category:        "gdpr",
			Regex:           `\b[A-Z0-9]{2}[0-9]{7}\b`,
			DefaultAction:   ActionMask,
			ContextKeywords: []string{"passport", "pasaport", "reisepass", "passeport", "pasaporte", "pass", "document"},
			CWE:             "CWE-359",
			Severity:        "HIGH",
			IsBuiltin:       true,
			CreatedAt:       now,
			UpdatedAt:       now,
		},
		{
			ID:            "rule:eu-phone",
			Name:          "International Phone Number (E.164)",
			Description:   "Matches international format phone numbers",
			Category:      "gdpr",
			Regex:         `(?P<prefix>^|[^\w+])\+[1-9][0-9]{1,3}[\s\-]?[0-9]{6,12}\b`,
			DefaultAction: ActionMask,
			CWE:           "CWE-359",
			Severity:      "MEDIUM",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:eu-iban",
			Name:          "European IBAN (EU/EEA/UK/CH)",
			Description:   "Matches European/EEA, UK, and Swiss IBANs with per-country exact length (ISO 13616 Mod-97 validated, excludes TR/QA)",
			Category:      "gdpr",
			Regex:         `\b(?:NO[0-9]{2}(?:[ \t-]?[0-9A-Z]){11}|BE[0-9]{2}(?:[ \t-]?[0-9A-Z]){12}|(?:DK|FI|FO|GL|NL)[0-9]{2}(?:[ \t-]?[0-9A-Z]){14}|SI[0-9]{2}(?:[ \t-]?[0-9A-Z]){15}|(?:AT|EE|LT|LU)[0-9]{2}(?:[ \t-]?[0-9A-Z]){16}|(?:CH|HR|LI|LV)[0-9]{2}(?:[ \t-]?[0-9A-Z]){17}|(?:BG|DE|GB|IE|VA)[0-9]{2}(?:[ \t-]?[0-9A-Z]){18}|GI[0-9]{2}(?:[ \t-]?[0-9A-Z]){19}|(?:AD|CZ|ES|RO|SE|SK)[0-9]{2}(?:[ \t-]?[0-9A-Z]){20}|PT[0-9]{2}(?:[ \t-]?[0-9A-Z]){21}|IS[0-9]{2}(?:[ \t-]?[0-9A-Z]){22}|(?:FR|GR|IT|MC|SM)[0-9]{2}(?:[ \t-]?[0-9A-Z]){23}|(?:CY|HU|PL)[0-9]{2}(?:[ \t-]?[0-9A-Z]){24}|MT[0-9]{2}(?:[ \t-]?[0-9A-Z]){27})\b`,
			DefaultAction: ActionMask,
			Validator:     "iban_mod97",
			CWE:           "CWE-359",
			Severity:      "HIGH",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},

		// 4. Cloud Infrastructure & Secrets Rules
		{
			ID:            "rule:cloud-aws-key",
			Name:          "AWS Access Key ID",
			Description:   "Matches 20-character AWS standard access key identifiers",
			Category:      "cloud",
			Regex:         `\b(AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}\b`,
			DefaultAction: ActionBlock,
			CWE:           "CWE-798",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:cloud-aws-secret",
			Name:          "AWS Secret Access Key",
			Description:   "Matches 40-character AWS secret access keys",
			Category:      "cloud",
			Regex:         `(?i)\baws[_\-\s]?secret[_\-\s]?(?:access)?[_\-\s]?key[\s:=]+["']?([A-Za-z0-9/+=]{40})["']?\b`,
			DefaultAction: ActionBlock,
			CWE:           "CWE-798",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:cloud-gcp-key",
			Name:          "GCP Service Account Private Key",
			Description:   "Matches Google Cloud Service Account JSON private key blocks",
			Category:      "cloud",
			Regex:         `"private_key":\s*"-----BEGIN PRIVATE KEY-----`,
			DefaultAction: ActionBlock,
			CWE:           "CWE-798",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:cloud-jwt",
			Name:          "JSON Web Token (JWT)",
			Description:   "Matches signed Bearer / API JSON Web Tokens (structure validated)",
			Category:      "cloud",
			Regex:         `\beyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\b`,
			DefaultAction: ActionBlock,
			Validator:     "jwt_structure",
			CWE:           "CWE-312",
			Severity:      "HIGH",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:cloud-private-key",
			Name:          "RSA / EC Private Key Block",
			Description:   "Matches PEM-encoded asymmetric private key headers (PKCS#8, Encrypted, RSA, EC, OpenSSH, DSA, PGP)",
			Category:      "cloud",
			Regex:         `-----BEGIN (?:(?:RSA|EC|OPENSSH|DSA|PGP|ENCRYPTED) )?PRIVATE KEY-----`,
			DefaultAction: ActionBlock,
			CWE:           "CWE-312",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},

		// 5. Database Sanitization Rules
		{
			ID:            "rule:db-conn-string",
			Name:          "Database Connection URI with Credentials",
			Description:   "Matches PostgreSQL, MySQL, MariaDB, MongoDB, Redis, AMQP, MSSQL, Oracle, and JDBC URIs containing passwords",
			Category:      "database",
			Regex:         `(?:jdbc:)?(?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|rediss?|mssql|sqlserver|oracle|amqps?):\/\/[a-zA-Z0-9_\-\.]+:[^@\s]+@[a-zA-Z0-9_\-\.]+`,
			DefaultAction: ActionBlock,
			CWE:           "CWE-312",
			Severity:      "HIGH",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:db-sql-injection",
			Name:          "High-Risk SQL Injection Patterns (Deprecated)",
			Description:   "Legacy composite SQLi pattern (deprecated in favor of modular SQLi rules)",
			Category:      "database",
			Regex:         `(?i)(?:UNION\s+SELECT|DROP\s+(?:DATABASE|TABLE)|TRUNCATE\s+TABLE|ALTER\s+TABLE|OR\s+1\s*=\s*1|EXEC\s*\(\s*xp_cmdshell)`,
			DefaultAction: ActionAudit,
			CWE:           "CWE-89",
			Severity:      "HIGH",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:db-sql-tautology",
			Name:          "SQL Injection Tautology (OR 1=1)",
			Description:   "Matches classic boolean tautologies such as OR 1=1 or OR 'a'='a'",
			Category:      "database",
			Regex:         `(?i)\b(?:OR|AND)\s+['"]?1['"]?\s*=\s*['"]?1['"]?|\bOR\s+\d+=\d+\b|'\s*OR\s*'\w+'\s*=\s*'\w+`,
			DefaultAction: ActionAudit,
			CWE:           "CWE-89",
			Severity:      "HIGH",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:db-sql-union",
			Name:          "SQL Injection UNION SELECT Exfiltration",
			Description:   "Matches UNION and UNION ALL SELECT statements used for data extraction",
			Category:      "database",
			Regex:         `(?i)\bUNION\s+(?:ALL\s+)?SELECT\b`,
			DefaultAction: ActionAudit,
			CWE:           "CWE-89",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:db-sql-stacked",
			Name:          "SQL Injection Stacked Destruction Query",
			Description:   "Matches stacked destructive queries including DROP, DELETE, TRUNCATE, ALTER, and UPDATE",
			Category:      "database",
			Regex:         `(?i);\s*(?:DROP\s+TABLE|DELETE\s+FROM|TRUNCATE\s+TABLE|ALTER\s+TABLE|UPDATE\s+\w+\s+SET)\b`,
			DefaultAction: ActionAudit,
			CWE:           "CWE-89",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:db-sql-comment",
			Name:          "SQL Injection Query Truncation Comments",
			Description:   "Matches SQL inline comments (-- , /* */, #) used to truncate query logic",
			Category:      "database",
			Regex:         `(?im)(?:--\s*$|/\*.*?\*/|#\s*$|;--)`,
			DefaultAction: ActionAudit,
			CWE:           "CWE-89",
			Severity:      "MEDIUM",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:db-sql-blind-delay",
			Name:          "Time-Based Blind SQL Injection Delay",
			Description:   "Matches sleep/delay primitives including SLEEP, BENCHMARK, PG_SLEEP, and WAITFOR DELAY",
			Category:      "database",
			Regex:         `(?i)\b(?:(?:SLEEP|BENCHMARK|PG_SLEEP)\s*\(|WAITFOR\s+DELAY\b)`,
			DefaultAction: ActionAudit,
			CWE:           "CWE-89",
			Severity:      "HIGH",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:db-dump-query",
			Name:          "Database Schema & Catalog Probing",
			Description:   "Matches queries targeting information_schema, sys.tables, sqlite_master, or pg_catalog",
			Category:      "database",
			Regex:         `(?i)\bFROM\s+(?:information_schema\.|sys\.tables|sqlite_master|pg_catalog\.)\b`,
			DefaultAction: ActionAudit,
			CWE:           "CWE-89",
			Severity:      "HIGH",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:db-password-in-query",
			Name:          "Cleartext Password in SQL Query",
			Description:   "Matches cleartext password assignments within SQL statements",
			Category:      "database",
			Regex:         `(?i)\b(?:password|passwd|secret)\s*=\s*['"][^'"]{4,}['"]`,
			DefaultAction: ActionMask,
			CWE:           "CWE-312",
			Severity:      "MEDIUM",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},

		// 6. Command Injection Rules (FAB)
		{
			ID:            "rule:cmd-chaining-pipe",
			Name:          "Command Chaining and Pipe Metacharacters",
			Description:   "Matches shell command chaining operators followed by system reconnaissance or execution binaries",
			Category:      "security",
			Regex:         `(?i)(?:[;&|` + "`" + `$]|\$\()\s*(?:cat|rm|nc|curl|wget|bash|sh|whoami|id|echo|chmod|chown|kill|pkill|uname|hostname|perl|python|ruby)\b`,
			DefaultAction: ActionAudit,
			CWE:           "CWE-78",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:cmd-substitution",
			Name:          "Command Substitution Syntax",
			Description:   "Matches executable backtick or $(...) command substitution patterns (validated against Markdown inline identifiers)",
			Category:      "security",
			Regex:         `(?:` + "`" + `[^` + "`" + `\r\n]{2,}` + "`" + `|\$\([^)\r\n]+\))`,
			DefaultAction: ActionAudit,
			Validator:     "shell_cmd_substitution",
			CWE:           "CWE-78",
			Severity:      "HIGH",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:cmd-reverse-shell",
			Name:          "Reverse Shell Spawning Pattern",
			Description:   "Matches interactive shell redirection and netcat listener spawning",
			Category:      "security",
			Regex:         `(?i)(?:\bnc(?:\.traditional)?\s+-[el]\b|\b(?:/bin/)?(?:bash|sh)\s+-i\b|bash\s+-i\s*>&|sh\s+-i\s*>&)`,
			DefaultAction: ActionAudit,
			CWE:           "CWE-78",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:cmd-destructive-rm",
			Name:          "Destructive File Removal (rm -rf)",
			Description:   "Matches recursive and forced file deletion commands targeting root or wildcard directories",
			Category:      "security",
			Regex:         `(?i)\brm\s+-(?:[a-zA-Z]*r[a-zA-Z]*f|[a-zA-Z]*f[a-zA-Z]*r)\s+[/~*]`,
			DefaultAction: ActionAudit,
			CWE:           "CWE-78",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:cmd-sensitive-cat",
			Name:          "Sensitive System File Concatenation",
			Description:   "Matches commands reading /etc/passwd, /etc/shadow, /etc/hosts, or /proc/self/environ",
			Category:      "security",
			Regex:         `(?i)\b(?:cat|head|tail|more|less|grep)\s+/(?:etc/(?:passwd|shadow|hosts|group)|proc/self/environ)`,
			DefaultAction: ActionAudit,
			CWE:           "CWE-78",
			Severity:      "HIGH",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:cmd-pipe-to-shell",
			Name:          "Piping Content Directly to Shell",
			Description:   "Matches pipes directing execution directly into bash or sh interpreters",
			Category:      "security",
			Regex:         `(?i)\|\s*(?:/bin/)?(?:ba)?sh\b`,
			DefaultAction: ActionAudit,
			CWE:           "CWE-78",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:cmd-windows-shell",
			Name:          "Windows Shell Execution Chain",
			Description:   "Matches chained execution of cmd.exe, PowerShell, certutil, or bitsadmin",
			Category:      "security",
			Regex:         `(?i)(?:&|&&|\||\|\|)\s*(?:cmd(?:\.exe)?|powershell(?:\.exe)?|certutil|bitsadmin|type\s+[A-Za-z]:\\)\b`,
			DefaultAction: ActionAudit,
			CWE:           "CWE-78",
			Severity:      "HIGH",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},

		// 7. Path Traversal Rules (FAB)
		{
			ID:            "rule:path-dot-dot",
			Name:          "Relative Path Directory Traversal (../)",
			Description:   "Matches directory traversal sequences escaping working directories",
			Category:      "security",
			Regex:         `(?:\.\.[/\\])+`,
			DefaultAction: ActionAudit,
			CWE:           "CWE-22",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:path-encoded",
			Name:          "Encoded Path Traversal Sequences",
			Description:   "Matches percent-encoded traversal sequences (%2e%2e, %252e%252e, %c0%af)",
			Category:      "security",
			Regex:         `(?i)(?:%2e%2e(?:%2f|%5c)|%252e%252e|\.\.%2f|\.\.%5c|\.\.%c0%af)`,
			DefaultAction: ActionAudit,
			CWE:           "CWE-22",
			Severity:      "HIGH",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:path-sensitive-unix",
			Name:          "Sensitive Unix Filesystem Paths",
			Description:   "Matches access to /etc, /var/log, /proc, /var/run/secrets, and user .ssh directories",
			Category:      "security",
			Regex:         `(?i)/(?:etc/(?:[a-z0-9_.-]+/)*[a-z0-9_.-]+|var/(?:log|spool)/(?:[a-z0-9_.-]+/)*[a-z0-9_.-]+|proc/(?:self|sys|version|\d+)/|var/run/secrets|(?:root|(?:Users|home)/[^/\s]+)/\.ssh/|usr/local/(?:etc|logs|bin)/)`,
			DefaultAction: ActionAudit,
			CWE:           "CWE-22",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:path-windows-system",
			Name:          "Windows System Directory Access",
			Description:   "Matches access to Windows system root directories (C:\\Windows, System32)",
			Category:      "security",
			Regex:         `(?i)[A-Za-z]:[/\\](?:windows|winnt|xampp|wamp|inetpub|program\s+files(?:\s*\(x86\))?)(?:[/\\]|$)`,
			DefaultAction: ActionAudit,
			CWE:           "CWE-22",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},

		// 8. SSRF Defense Rules (FAB)
		{
			ID:            "rule:ssrf-cloud-metadata",
			Name:          "Cloud Instance Metadata Service (IMDS)",
			Description:   "Matches AWS/GCP/Azure/Kubernetes metadata endpoints (169.254.169.254, metadata.google.internal)",
			Category:      "security",
			Regex:         `(?i)\b(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|instance-data|kubernetes\.default\.svc|cluster\.local)\b`,
			DefaultAction: ActionAudit,
			CWE:           "CWE-918",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:ssrf-loopback-private",
			Name:          "Loopback and Localhost Addressing",
			Description:   "Matches loopback IPv4/IPv6 addresses (127.0.0.1, localhost, [::1])",
			Category:      "security",
			Regex:         `(?i)(?:(?:^|[^\w])\[::1\](?::\d+)?(?:$|[^\w])|\b(?:127\.0\.0\.1|localhost|0\.0\.0\.0)(?::\d+)?\b)`,
			DefaultAction: ActionAudit,
			CWE:           "CWE-918",
			Severity:      "HIGH",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:ssrf-dangerous-schemes",
			Name:          "Dangerous URL Protocol Schemes",
			Description:   "Matches dangerous egress protocols including gopher://, file://, dict://, ldap://, tftp://",
			Category:      "security",
			Regex:         `(?i)\b(?:gopher|file|dict|ldap|tftp):\/\/`,
			DefaultAction: ActionAudit,
			CWE:           "CWE-918",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},

		// 9. SaaS and API Token Rules (FAB + ADR-0075 High-Confidence Mask Defaults)
		{
			ID:            "rule:token-openai",
			Name:          "OpenAI API Key",
			Description:   "Matches OpenAI standard, service account, and project API secret keys (boundary-safe, excludes sk-ant-)",
			Category:      "cloud",
			Regex:         `(?i)(?P<prefix>^|[^a-zA-Z0-9_-])(?:sk-proj-|sk-svcacct-|sk-live-)[a-zA-Z0-9_-]{16,}|(?i)(?P<prefix>^|[^a-zA-Z0-9_-])sk-[a-zA-Z0-9]{20,}`,
			DefaultAction: ActionMask,
			CWE:           "CWE-532",
			Severity:      "HIGH",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:token-github-pat",
			Name:          "GitHub Personal Access Token",
			Description:   "Matches GitHub classic PATs (ghp_) and fine-grained access tokens (github_pat_)",
			Category:      "cloud",
			Regex:         `(?i)\b(?:ghp_[a-zA-Z0-9]{20,45}|github_pat_[a-zA-Z0-9_]{30,})\b`,
			DefaultAction: ActionMask,
			CWE:           "CWE-532",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:token-stripe",
			Name:          "Stripe Live API Key",
			Description:   "Matches Stripe live secret API keys (sk_live_)",
			Category:      "cloud",
			Regex:         `\bsk_live_[0-9a-zA-Z]{24,}\b`,
			DefaultAction: ActionMask,
			CWE:           "CWE-532",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:token-slack",
			Name:          "Slack Bot and User Token",
			Description:   "Matches Slack bot, user, and app OAuth tokens (xoxb-, xoxp-, xoxa-, xoxr-)",
			Category:      "cloud",
			Regex:         `\bxox[baprs]-[0-9a-zA-Z-]{20,}\b`,
			DefaultAction: ActionMask,
			CWE:           "CWE-532",
			Severity:      "HIGH",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:token-google-api",
			Name:          "Google Cloud API Key",
			Description:   "Matches standard 39-character Google Cloud API keys (AIza)",
			Category:      "cloud",
			Regex:         `\bAIza[0-9A-Za-z-_]{35}\b`,
			DefaultAction: ActionMask,
			CWE:           "CWE-532",
			Severity:      "HIGH",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:token-anthropic",
			Name:          "Anthropic API Key",
			Description:   "Matches Anthropic Claude API secret keys (sk-ant-)",
			Category:      "cloud",
			Regex:         `(?i)(?P<prefix>^|[^a-zA-Z0-9_-])sk-ant-(?:api03-)?[a-zA-Z0-9_-]{20,}`,
			DefaultAction: ActionMask,
			CWE:           "CWE-532",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:token-github-extended",
			Name:          "GitHub Extended OAuth / App Token",
			Description:   "Matches GitHub OAuth (gho_), user (ghu_), Actions (ghs_), and refresh (ghr_) tokens",
			Category:      "cloud",
			Regex:         `\b(?:gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b`,
			DefaultAction: ActionMask,
			CWE:           "CWE-532",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:token-huggingface",
			Name:          "Hugging Face Access Token",
			Description:   "Matches Hugging Face user and fine-grained access tokens (hf_)",
			Category:      "cloud",
			Regex:         `\bhf_[A-Za-z0-9]{30,}\b`,
			DefaultAction: ActionMask,
			CWE:           "CWE-532",
			Severity:      "HIGH",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:token-gitlab",
			Name:          "GitLab Personal Access Token",
			Description:   "Matches GitLab personal, group, and project access tokens (glpat-)",
			Category:      "cloud",
			Regex:         `\bglpat-[A-Za-z0-9_-]{20,}\b`,
			DefaultAction: ActionMask,
			CWE:           "CWE-532",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:token-npm",
			Name:          "npm Access Token",
			Description:   "Matches npm automation and publish access tokens (npm_)",
			Category:      "cloud",
			Regex:         `\bnpm_[A-Za-z0-9]{36}\b`,
			DefaultAction: ActionMask,
			CWE:           "CWE-532",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:token-pypi",
			Name:          "PyPI Upload Token",
			Description:   "Matches PyPI API upload tokens (pypi-AgEI...)",
			Category:      "cloud",
			Regex:         `\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}\b`,
			DefaultAction: ActionMask,
			CWE:           "CWE-532",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:token-stripe-extended",
			Name:          "Stripe Restricted / Webhook Secret",
			Description:   "Matches Stripe restricted keys (rk_live_) and webhook signing secrets (whsec_)",
			Category:      "cloud",
			Regex:         `\b(?:rk_live_|whsec_)[0-9A-Za-z]{24,}\b`,
			DefaultAction: ActionMask,
			CWE:           "CWE-532",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:token-slack-webhook",
			Name:          "Slack Incoming Webhook URL",
			Description:   "Matches Slack incoming webhook URLs (hooks.slack.com/services/...)",
			Category:      "cloud",
			Regex:         `https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+`,
			DefaultAction: ActionMask,
			CWE:           "CWE-532",
			Severity:      "HIGH",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:token-sendgrid",
			Name:          "SendGrid API Key",
			Description:   "Matches SendGrid v3 API keys (SG.<id>.<secret>)",
			Category:      "cloud",
			Regex:         `\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b`,
			DefaultAction: ActionMask,
			CWE:           "CWE-532",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:token-vault",
			Name:          "HashiCorp Vault Service Token",
			Description:   "Matches HashiCorp Vault service tokens (hvs.)",
			Category:      "cloud",
			Regex:         `\bhvs\.[A-Za-z0-9_-]{24,}\b`,
			DefaultAction: ActionMask,
			CWE:           "CWE-532",
			Severity:      "CRITICAL",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},

		// 10. US Privacy Rules (FAB)
		{
			ID:            "rule:us-ssn",
			Name:          "US Social Security Number (SSN)",
			Description:   "Matches 9-digit United States Social Security Numbers (structurally validated)",
			Category:      "regional",
			Regex:         `\b\d{3}-\d{2}-\d{4}\b`,
			DefaultAction: ActionAudit,
			Validator:     "us_ssn",
			CWE:           "CWE-359",
			Severity:      "HIGH",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "rule:us-gov-id",
			Name:          "US Government & Passenger ID",
			Description:   "Matches 9-digit US government identity numbers and passport identifiers",
			Category:      "regional",
			Regex:         `(?i)(?:passenger_id|government_id|id_number)[\"'\s]*[:=][\"'\s]*\d{9}\b`,
			DefaultAction: ActionAudit,
			CWE:           "CWE-359",
			Severity:      "MEDIUM",
			IsBuiltin:     true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
	}
}

// BuiltinRules returns an immutable snapshot of all canonical built-in DLP pattern rules.
func BuiltinRules() []DlpPatternRule {
	rules := builtinRules()
	result := make([]DlpPatternRule, len(rules))
	for i, r := range rules {
		if r.Direction == "" {
			r.Direction = defaultBuiltinDirection(r)
		}
		result[i] = r
	}
	return result
}

// BuiltinPacks defines the 10 canonical policy packs for regional compliance and security domains.
func BuiltinPacks() []PolicyPack {
	now := time.Now()
	return []PolicyPack{
		{
			ID:          "pack:tr-kvkk",
			Name:        "Turkey KVKK Compliance Pack",
			Description: "Masks and protects Turkish personal data including TCKN, IBAN, Phone numbers, and Tax IDs per Law No. 6698.",
			Category:    "regional",
			RuleIDs: []string{
				"rule:tr-tckn",
				"rule:tr-iban",
				"rule:tr-phone",
				"rule:tr-vkn",
			},
			IsBuiltin: true,
			CreatedAt: now,
			UpdatedAt: now,
		},
		{
			ID:          "pack:qa-qcb",
			Name:        "Qatar QCB & Regional Pack",
			Description: "Complies with Qatar Central Bank and NIA privacy standards covering QIDs, QCB IBANs, and local payment cards.",
			Category:    "regional",
			RuleIDs: []string{
				"rule:qa-qid",
				"rule:qa-iban",
				"rule:qa-phone",
				"rule:qa-credit-card",
			},
			IsBuiltin: true,
			CreatedAt: now,
			UpdatedAt: now,
		},
		{
			ID:          "pack:eu-gdpr",
			Name:        "EU GDPR Privacy Pack",
			Description: "Enforces GDPR Art. 4 privacy protection for European citizens, guarding email addresses, payment cards, passports, phones, and European IBANs.",
			Category:    "regional",
			RuleIDs: []string{
				"rule:eu-email",
				"rule:eu-credit-card",
				"rule:eu-passport",
				"rule:eu-phone",
				"rule:eu-iban",
			},
			IsBuiltin: true,
			CreatedAt: now,
			UpdatedAt: now,
		},
		{
			ID:          "pack:us-privacy",
			Name:        "US Regional Privacy Pack",
			Description: "Guards American personal identifiers including Social Security Numbers and government identity credentials.",
			Category:    "regional",
			RuleIDs: []string{
				"rule:us-ssn",
				"rule:us-gov-id",
			},
			IsBuiltin: true,
			CreatedAt: now,
			UpdatedAt: now,
		},
		{
			ID:          "pack:cloud-infra",
			Name:        "Cloud Infrastructure & Secrets Pack",
			Description: "Blocks leakage of high-privilege credentials including AWS keys, GCP service account keys, JWTs, and private keys.",
			Category:    "domain",
			RuleIDs: []string{
				"rule:cloud-aws-key",
				"rule:cloud-aws-secret",
				"rule:cloud-gcp-key",
				"rule:cloud-jwt",
				"rule:cloud-private-key",
			},
			IsBuiltin: true,
			CreatedAt: now,
			UpdatedAt: now,
		},
		{
			ID:          "pack:saas-tokens",
			Name:        "SaaS & Developer API Tokens Pack",
			Description: "Prevents exposure of third-party SaaS credentials including OpenAI, GitHub PATs, Stripe keys, and Slack tokens.",
			Category:    "cloud",
			RuleIDs: []string{
				"rule:token-openai",
				"rule:token-anthropic",
				"rule:token-github-pat",
				"rule:token-github-extended",
				"rule:token-huggingface",
				"rule:token-gitlab",
				"rule:token-npm",
				"rule:token-pypi",
				"rule:token-stripe",
				"rule:token-stripe-extended",
				"rule:token-slack",
				"rule:token-slack-webhook",
				"rule:token-google-api",
				"rule:token-sendgrid",
				"rule:token-vault",
			},
			IsBuiltin: true,
			CreatedAt: now,
			UpdatedAt: now,
		},
		{
			ID:          "pack:db-sanitization",
			Name:        "Database Sanitization Pack",
			Description: "Guards relational and NoSQL databases from injection tautologies, UNION exfiltration, stacked queries, and credential exposure.",
			Category:    "domain",
			RuleIDs: []string{
				"rule:db-conn-string",
				"rule:db-sql-tautology",
				"rule:db-sql-union",
				"rule:db-sql-stacked",
				"rule:db-sql-comment",
				"rule:db-sql-blind-delay",
				"rule:db-dump-query",
				"rule:db-password-in-query",
			},
			IsBuiltin: true,
			CreatedAt: now,
			UpdatedAt: now,
		},
		{
			ID:          "pack:command-injection",
			Name:        "Command & Shell Injection Defense Pack",
			Description: "Detects OS command chaining, subshell execution, reverse shells, and destructive deletion payloads.",
			Category:    "security",
			RuleIDs: []string{
				"rule:cmd-chaining-pipe",
				"rule:cmd-substitution",
				"rule:cmd-reverse-shell",
				"rule:cmd-destructive-rm",
				"rule:cmd-sensitive-cat",
				"rule:cmd-pipe-to-shell",
				"rule:cmd-windows-shell",
			},
			IsBuiltin: true,
			CreatedAt: now,
			UpdatedAt: now,
		},
		{
			ID:          "pack:path-traversal",
			Name:        "Path Traversal & Local File Inclusion Pack",
			Description: "Defends against directory traversal escapes, percent-encoded path sequences, and sensitive system directory access.",
			Category:    "security",
			RuleIDs: []string{
				"rule:path-dot-dot",
				"rule:path-encoded",
				"rule:path-sensitive-unix",
				"rule:path-windows-system",
			},
			IsBuiltin: true,
			CreatedAt: now,
			UpdatedAt: now,
		},
		{
			ID:          "pack:ssrf-defense",
			Name:        "Server-Side Request Forgery (SSRF) Defense Pack",
			Description: "Blocks egress to cloud metadata services (IMDS), loopback/internal hosts, and dangerous protocol schemes.",
			Category:    "security",
			RuleIDs: []string{
				"rule:ssrf-cloud-metadata",
				"rule:ssrf-loopback-private",
				"rule:ssrf-dangerous-schemes",
			},
			IsBuiltin: true,
			CreatedAt: now,
			UpdatedAt: now,
		},
	}
}

func builtinRuleDiffers(existing, desired DlpPatternRule) bool {
	return existing.Name != desired.Name ||
		existing.Description != desired.Description ||
		existing.Category != desired.Category ||
		existing.Regex != desired.Regex ||
		existing.DefaultAction != desired.DefaultAction ||
		existing.Direction != desired.Direction ||
		existing.CWE != desired.CWE ||
		existing.Severity != desired.Severity ||
		existing.Validator != desired.Validator ||
		!slices.Equal(existing.ContextKeywords, desired.ContextKeywords)
}

// SyncBuiltinRules idempotently seeds and reconciles system-owned built-in DLP rules and
// Policy Pack memberships without touching operator overrides, custom patterns, or tool exemptions.
// It returns the deduplicated slice of built-in pack IDs affected by rule or membership updates.
func SyncBuiltinRules(ctx context.Context, store Store) ([]string, error) {
	if store == nil {
		return nil, errors.New("policy store is nil")
	}

	changedRuleIDs := make(map[string]struct{})

	// 1. Seed or reconcile built-in rules
	for _, rule := range BuiltinRules() {
		existing, err := store.GetRule(ctx, rule.ID)
		if err != nil && !errors.Is(err, ErrRuleNotFound) {
			return nil, fmt.Errorf("check rule %s: %w", rule.ID, err)
		}
		if existing == nil {
			r := rule
			if err := store.CreateRule(ctx, &r); err != nil {
				return nil, fmt.Errorf("seed rule %s: %w", rule.ID, err)
			}
			continue
		}
		if existing.IsBuiltin && builtinRuleDiffers(*existing, rule) {
			r := rule
			if err := store.UpdateBuiltinRule(ctx, &r); err != nil {
				return nil, fmt.Errorf("sync builtin rule %s: %w", rule.ID, err)
			}
			changedRuleIDs[rule.ID] = struct{}{}
		}
	}

	// 2. Seed or reconcile built-in pack memberships
	changedPackSet := make(map[string]struct{})
	for _, pack := range BuiltinPacks() {
		existing, err := store.GetPack(ctx, pack.ID)
		if err != nil && !errors.Is(err, ErrPackNotFound) {
			return nil, fmt.Errorf("check pack %s: %w", pack.ID, err)
		}
		if existing == nil {
			p := pack
			if err := store.CreatePack(ctx, &p); err != nil {
				return nil, fmt.Errorf("seed pack %s: %w", pack.ID, err)
			}
			continue
		}
		if existing.IsBuiltin {
			membershipChanged, err := store.SyncBuiltinPackRules(ctx, pack.ID, pack.RuleIDs)
			if err != nil {
				return nil, fmt.Errorf("sync builtin pack %s: %w", pack.ID, err)
			}
			if membershipChanged {
				changedPackSet[pack.ID] = struct{}{}
			}
			for _, rid := range pack.RuleIDs {
				if _, changed := changedRuleIDs[rid]; changed {
					changedPackSet[pack.ID] = struct{}{}
					break
				}
			}
		}
	}

	if len(changedPackSet) == 0 {
		return nil, nil
	}
	changedPacks := make([]string, 0, len(changedPackSet))
	for packID := range changedPackSet {
		changedPacks = append(changedPacks, packID)
	}
	slices.Sort(changedPacks)
	return changedPacks, nil
}

// Seed initializes and synchronizes standard policy rules and policy packs into the store.
// The operation is strictly idempotent and safe to run on every gateway startup.
func Seed(ctx context.Context, store Store) error {
	_, err := SyncBuiltinRules(ctx, store)
	return err
}
