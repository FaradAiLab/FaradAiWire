package audit

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func buildTestZipBytes(t *testing.T, fn func(w *zip.Writer)) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	fn(zw)
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip writer: %v", err)
	}
	return buf.Bytes()
}

func TestScannedFilesAndLineCounting(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		content   string
		wantLines int
	}{
		{name: "empty file", content: "", wantLines: 0},
		{name: "single newline", content: "\n", wantLines: 1},
		{name: "single line without trailing newline", content: "hello", wantLines: 1},
		{name: "two lines with CRLF trailing", content: "a\r\nb\r\n", wantLines: 2},
		{name: "three lines", content: "a\nb\nc", wantLines: 3},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := countNormalizedLines(tc.content); got != tc.wantLines {
				t.Fatalf("countNormalizedLines(%q) = %d, want %d", tc.content, got, tc.wantLines)
			}
		})
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte("# Clean Skill\n\nHelpful guide.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "empty.txt"), []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nl.txt"), []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	nestedZip := buildTestZipBytes(t, func(zw *zip.Writer) {
		fw, err := zw.Create("inner.txt")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fw.Write([]byte("nested"))
	})
	if err := os.WriteFile(filepath.Join(dir, "nested.zip"), nestedZip, 0o600); err != nil {
		t.Fatal(err)
	}

	report, err := AuditDirectoryWithOptions(context.Background(), dir, DefaultAuditOptions())
	if err != nil {
		t.Fatalf("AuditDirectoryWithOptions failed: %v", err)
	}
	if len(report.Skills) == 0 {
		t.Fatalf("expected at least one skill cluster")
	}

	byPath := make(map[string]ScannedFileSummary)
	for _, sk := range report.Skills {
		if sk.ScannedFiles == nil {
			t.Fatalf("skill %q ScannedFiles must never be nil", sk.Name)
		}
		if len(sk.ScannedFiles) != sk.ScannedFilesCount {
			t.Fatalf("skill %q len(ScannedFiles)=%d != ScannedFilesCount=%d", sk.Name, len(sk.ScannedFiles), sk.ScannedFilesCount)
		}
		raw, err := json.Marshal(sk)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"scanned_files":[`) {
			t.Fatalf("expected scanned_files JSON array in %s", string(raw))
		}
		for _, sf := range sk.ScannedFiles {
			byPath[sf.Path] = sf
		}
	}

	if got := byPath["empty.txt"]; got.Lines != 0 || got.Bytes != 0 || got.Status != "clean" {
		t.Fatalf("unexpected empty.txt summary: %+v", got)
	}
	if got := byPath["nl.txt"]; got.Lines != 1 || got.Bytes != 1 || got.Status != "clean" {
		t.Fatalf("unexpected nl.txt summary: %+v", got)
	}
	if got := byPath["nested.zip"]; got.Language != "archive" || got.Bytes != int64(len(nestedZip)) || got.Lines != 0 || got.Status != "flagged" {
		t.Fatalf("unexpected nested.zip summary: %+v", got)
	}
}

func TestFailClosedFindingCap(t *testing.T) {
	t.Parallel()

	t.Run("dropped warnings fail closed to INCOMPLETE", func(t *testing.T) {
		sr := SkillReport{Name: "test", Issues: []Issue{}}
		targetTrunc := false
		emitted := 0
		var issues []Issue
		for i := 0; i < 120; i++ {
			issues = append(issues, Issue{Severity: SeverityWarning, RuleID: "warn-rule"})
		}
		status, trunc, droppedFail := appendCappedIssues(&sr, &targetTrunc, issues, SeverityRank(SeverityHigh), DefaultMaxIssuesPerFile, DefaultMaxIssuesPerTarget, &emitted)
		if !trunc || !targetTrunc || droppedFail {
			t.Fatalf("expected trunc=true, targetTrunc=true, droppedFail=false; got %v %v %v", trunc, targetTrunc, droppedFail)
		}
		if len(sr.Issues) != DefaultMaxIssuesPerFile {
			t.Fatalf("expected %d emitted issues, got %d", DefaultMaxIssuesPerFile, len(sr.Issues))
		}
		if status != "truncated" {
			t.Fatalf("expected file status truncated, got %q", status)
		}
		sr.IssuesTruncated = trunc
		v := computeSkillVerdict(sr.Issues, sr.UnscannedFiles, SeverityRank(SeverityHigh), false, sr.IssuesTruncated, droppedFail)
		if v != VerdictIncomplete {
			t.Fatalf("expected INCOMPLETE fail-closed verdict, got %s", v)
		}
	})

	t.Run("dropped high finding forces FAILED even past cap", func(t *testing.T) {
		sr := SkillReport{Name: "test", Issues: []Issue{}}
		targetTrunc := false
		emitted := 0
		var issues []Issue
		for i := 0; i < 105; i++ {
			sev := SeverityWarning
			if i == 104 {
				sev = SeverityHigh
			}
			issues = append(issues, Issue{Severity: sev, RuleID: "rule"})
		}
		status, trunc, droppedFail := appendCappedIssues(&sr, &targetTrunc, issues, SeverityRank(SeverityHigh), DefaultMaxIssuesPerFile, DefaultMaxIssuesPerTarget, &emitted)
		if !trunc || !droppedFail || status != "flagged" {
			t.Fatalf("expected trunc=true, droppedFail=true, status=flagged; got %v %v %q", trunc, droppedFail, status)
		}
		v := computeSkillVerdict(sr.Issues, sr.UnscannedFiles, SeverityRank(SeverityHigh), false, trunc, droppedFail)
		if v != VerdictFailed {
			t.Fatalf("expected FAILED verdict when dropped issue >= fail_on, got %s", v)
		}
	})

	t.Run("target cap across multiple files caps at 500", func(t *testing.T) {
		targetTrunc := false
		emitted := 0
		for f := 0; f < 6; f++ {
			sr := SkillReport{Name: "skill", Issues: []Issue{}}
			var issues []Issue
			for i := 0; i < 100; i++ {
				issues = append(issues, Issue{Severity: SeverityInfo, RuleID: "info"})
			}
			appendCappedIssues(&sr, &targetTrunc, issues, SeverityRank(SeverityHigh), DefaultMaxIssuesPerFile, DefaultMaxIssuesPerTarget, &emitted)
		}
		if emitted != DefaultMaxIssuesPerTarget || !targetTrunc {
			t.Fatalf("expected emitted=%d targetTrunc=true; got %d %v", DefaultMaxIssuesPerTarget, emitted, targetTrunc)
		}
	})
}

func TestSingleLineContextCancelAndWindowedUnicodePreview(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	bigLine := strings.Repeat("a", 512*1024) + "\u202E" + strings.Repeat("b", 512*1024)
	rules, err := loadCatalogShared()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scanTextContent(ctx, "big.py", ".py", bigLine, rules, map[string]bool{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Non-cancelled scan must still produce a bounded preview snippet.
	issues, err := scanUnicodeStegoLines(context.Background(), "big.py", ".py", bigLine, []string{bigLine}, map[string]bool{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(issues) == 0 {
		t.Fatalf("expected unicode stego issue")
	}
	if len(issues[0].Code) > maxSnippetChars+8 {
		t.Fatalf("snippet unexpectedly large: %d", len(issues[0].Code))
	}
}

func TestValidateDisabledRuleIDs(t *testing.T) {
	t.Parallel()

	cat, err := ListRuleCatalog()
	if err != nil {
		t.Fatal(err)
	}
	if len(cat.ActiveRules) == 0 {
		t.Fatal("expected active rules")
	}
	if err := ValidateDisabledRuleIDs([]string{cat.ActiveRules[0].ID}, cat); err != nil {
		t.Fatalf("expected valid rule ID to pass, got %v", err)
	}
	if err := ValidateDisabledRuleIDs([]string{"nonexistent:rule-xyz"}, cat); !errors.Is(err, ErrInvalidRuleID) {
		t.Fatalf("expected ErrInvalidRuleID, got %v", err)
	}
}

func TestExtractUploadArchive_SecurityGuards(t *testing.T) {
	t.Parallel()

	t.Run("valid unencrypted archive with nested zip", func(t *testing.T) {
		nested := buildTestZipBytes(t, func(zw *zip.Writer) {
			w, _ := zw.Create("inner.sh")
			_, _ = w.Write([]byte("echo hi"))
		})
		outer := buildTestZipBytes(t, func(zw *zip.Writer) {
			dh := &zip.FileHeader{Name: "skill/", Method: zip.Store}
			dh.SetMode(fs.ModeDir | 0o755)
			_, _ = zw.CreateHeader(dh)
			fw, _ := zw.Create("skill/SKILL.md")
			_, _ = fw.Write([]byte("# Valid\n"))
			nw, _ := zw.Create("skill/payload.zip")
			_, _ = nw.Write(nested)
		})

		dir, cleanup, err := ExtractUploadArchive(context.Background(), bytes.NewReader(outer), MaxArchiveCompressedBytes, MaxArchiveUncompressedBytes, MaxArchiveEntries)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		defer cleanup()

		report, err := AuditUploadedDir(context.Background(), dir, "my-skill.zip", DefaultAuditOptions())
		if err != nil {
			t.Fatalf("AuditUploadedDir failed: %v", err)
		}
		if report.Target != "my-skill.zip" {
			t.Fatalf("expected scrubbed target my-skill.zip, got %q", report.Target)
		}
		base := filepath.Base(dir)
		if strings.Contains(report.Target, base) || strings.Contains(report.RootPath, base) {
			t.Fatalf("temp dir basename leaked in report: %+v", report)
		}
		foundOpaqueArchive := false
		for _, iss := range report.Issues {
			if iss.Category == CategoryOpaqueArchive {
				foundOpaqueArchive = true
			}
		}
		if !foundOpaqueArchive {
			t.Fatalf("expected nested zip to emit HIGH opaque_archive without unpacking")
		}
	})

	t.Run("encrypted flag 0x1 rejected before compression check", func(t *testing.T) {
		data := buildTestZipBytes(t, func(zw *zip.Writer) {
			fh := &zip.FileHeader{Name: "secret.txt", Flags: zipFlagEncrypted, Method: 99}
			w, _ := zw.CreateRaw(fh)
			_, _ = w.Write([]byte("cipher"))
		})
		_, _, err := ExtractUploadArchive(context.Background(), bytes.NewReader(data), MaxArchiveCompressedBytes, MaxArchiveUncompressedBytes, MaxArchiveEntries)
		if !errors.Is(err, ErrEncryptedArchive) {
			t.Fatalf("expected ErrEncryptedArchive, got %v", err)
		}
	})

	t.Run("WinZip AES extra TLV 0x9901 rejected", func(t *testing.T) {
		extra := make([]byte, 11)
		binary.LittleEndian.PutUint16(extra[0:2], zipExtraWinZipAES)
		binary.LittleEndian.PutUint16(extra[2:4], 7)
		data := buildTestZipBytes(t, func(zw *zip.Writer) {
			fh := &zip.FileHeader{Name: "aes.txt", Method: zip.Deflate, Extra: extra}
			w, _ := zw.CreateRaw(fh)
			_, _ = w.Write([]byte("cipher"))
		})
		_, _, err := ExtractUploadArchive(context.Background(), bytes.NewReader(data), MaxArchiveCompressedBytes, MaxArchiveUncompressedBytes, MaxArchiveEntries)
		if !errors.Is(err, ErrEncryptedArchive) {
			t.Fatalf("expected ErrEncryptedArchive for TLV 0x9901, got %v", err)
		}
	})

	t.Run("unsupported compression method rejected", func(t *testing.T) {
		data := buildTestZipBytes(t, func(zw *zip.Writer) {
			fh := &zip.FileHeader{Name: "bzip.txt", Method: 12}
			w, _ := zw.CreateRaw(fh)
			_, _ = w.Write([]byte("data"))
		})
		_, _, err := ExtractUploadArchive(context.Background(), bytes.NewReader(data), MaxArchiveCompressedBytes, MaxArchiveUncompressedBytes, MaxArchiveEntries)
		if !errors.Is(err, ErrUnsupportedCompression) {
			t.Fatalf("expected ErrUnsupportedCompression, got %v", err)
		}
	})

	t.Run("trailing slash symlink rejected", func(t *testing.T) {
		data := buildTestZipBytes(t, func(zw *zip.Writer) {
			fh := &zip.FileHeader{Name: "evil/", Method: zip.Store}
			fh.SetMode(fs.ModeSymlink | 0o777)
			w, _ := zw.CreateHeader(fh)
			_, _ = w.Write([]byte("/etc"))
		})
		_, _, err := ExtractUploadArchive(context.Background(), bytes.NewReader(data), MaxArchiveCompressedBytes, MaxArchiveUncompressedBytes, MaxArchiveEntries)
		if !errors.Is(err, ErrInvalidArchivePath) {
			t.Fatalf("expected ErrInvalidArchivePath for trailing-slash symlink, got %v", err)
		}
	})

	t.Run("zip bomb drained past 2 MiB triggers uncompressed limit", func(t *testing.T) {
		data := buildTestZipBytes(t, func(zw *zip.Writer) {
			w, _ := zw.Create("bomb.txt")
			chunk := bytes.Repeat([]byte("A"), 64*1024)
			for i := 0; i < 48; i++ { // 3 MiB actual
				_, _ = w.Write(chunk)
			}
		})
		// Set global uncompressed cap to 2.5 MiB so > 2 MiB disk cap triggers draining into io.Discard.
		_, _, err := ExtractUploadArchive(context.Background(), bytes.NewReader(data), MaxArchiveCompressedBytes, (2<<20)+(512<<10), MaxArchiveEntries)
		if !errors.Is(err, ErrArchiveUncompressedLimit) {
			t.Fatalf("expected ErrArchiveUncompressedLimit, got %v", err)
		}
	})

	t.Run("case-insensitive duplicate rejected", func(t *testing.T) {
		data := buildTestZipBytes(t, func(zw *zip.Writer) {
			w1, _ := zw.Create("SKILL.md")
			_, _ = w1.Write([]byte("a"))
			w2, _ := zw.Create("skill.md")
			_, _ = w2.Write([]byte("b"))
		})
		_, _, err := ExtractUploadArchive(context.Background(), bytes.NewReader(data), MaxArchiveCompressedBytes, MaxArchiveUncompressedBytes, MaxArchiveEntries)
		if !errors.Is(err, ErrInvalidArchivePath) {
			t.Fatalf("expected ErrInvalidArchivePath for case-insensitive duplicate, got %v", err)
		}
	})

	t.Run("empty directory-only archive rejected", func(t *testing.T) {
		data := buildTestZipBytes(t, func(zw *zip.Writer) {
			fh := &zip.FileHeader{Name: "empty/", Method: zip.Store}
			fh.SetMode(fs.ModeDir | 0o755)
			_, _ = zw.CreateHeader(fh)
		})
		_, _, err := ExtractUploadArchive(context.Background(), bytes.NewReader(data), MaxArchiveCompressedBytes, MaxArchiveUncompressedBytes, MaxArchiveEntries)
		if !errors.Is(err, ErrEmptyArchive) {
			t.Fatalf("expected ErrEmptyArchive, got %v", err)
		}
	})
}

func TestRemoteURLValidationAndRedaction(t *testing.T) {
	t.Run("HTTP scheme validation", func(t *testing.T) {
		for _, bad := range []string{
			"",
			"ssh://git@github.com/org/repo.git",
			"git@github.com:org/repo.git",
			"file:///etc/passwd",
			"-oProxyCommand=evil",
			"https://-evil.example/repo",
			"https://-user@github.com/org/repo",
			"https://github.com/org/repo\nfoo",
		} {
			if err := ValidateHTTPRemoteURL(bad); err == nil {
				t.Errorf("expected error for %q", bad)
			}
		}
		for _, good := range []string{
			"https://github.com/org/repo",
			"HTTP://example.com/repo.git",
		} {
			if err := ValidateHTTPRemoteURL(good); err != nil {
				t.Errorf("expected valid URL %q, got %v", good, err)
			}
		}
	})

	t.Run("single-token PAT and sensitive query redaction", func(t *testing.T) {
		cases := []struct {
			raw    string
			secret string
		}{
			{"https://ghp_SUPERSECRETTOKEN123@github.com/org/repo.git", "ghp_SUPERSECRETTOKEN123"},
			{"https://user:pass_SECRET@github.com/org/repo.git", "pass_SECRET"},
			{"https://github.com/org/repo?access_token=TOK_XYZ&ok=1", "TOK_XYZ"},
			{"https://github.com/org/repo?bad=%ZZ;token=SEMI_TOK", "SEMI_TOK"},
		}
		for _, tc := range cases {
			got := RedactRemoteURL(tc.raw)
			if strings.Contains(got, tc.secret) {
				t.Errorf("RedactRemoteURL(%q) leaked %q in %q", tc.raw, tc.secret, got)
			}
		}
		stderr := "fatal: could not read https://example.com/r?api_key=MYKEY123&x=1"
		if got := RedactCredentialsInText(stderr); strings.Contains(got, "MYKEY123") {
			t.Errorf("RedactCredentialsInText leaked query secret: %q", got)
		}

		// Multi-word error text without a leading colon must still redact embedded PATs and fragment/query tokens.
		multiWord := "fatal error https://ghp_SECRET123@github.com/org/repo?token=xyz#access_token=abc"
		gotMulti := RedactCredentialsInText(multiWord)
		for _, leaked := range []string{"ghp_SECRET123", "xyz", "abc"} {
			if strings.Contains(gotMulti, leaked) {
				t.Errorf("RedactCredentialsInText(%q) leaked %q in %q", multiWord, leaked, gotMulti)
			}
		}
		fragURL := "https://github.com/org/repo#token=FRAGSECRET&other=1"
		if got := RedactRemoteURL(fragURL); strings.Contains(got, "FRAGSECRET") {
			t.Errorf("RedactRemoteURL(%q) leaked fragment secret in %q", fragURL, got)
		}
	})

	t.Run("git absent returns ErrRemoteAuditUnavailable before DNS lookup", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err := AuditRemoteHTTPTargetWithOptions(ctx, "https://nonexistent.invalid/org/repo", DefaultAuditOptions())
		if !errors.Is(err, ErrRemoteAuditUnavailable) {
			t.Fatalf("expected ErrRemoteAuditUnavailable, got %v", err)
		}
	})
}

func TestValidateRelativeUploadPath_RejectsControlChars(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{
		"skill/foo\nbar.md",
		"skill/foo\rbar.md",
		"skill/\x1b[31mevil.md",
		"skill/del\x7f.md",
		"skill/tab\tname.md",
		"skill/null\x00.md",
	} {
		if _, err := ValidateRelativeUploadPath(bad, false); !errors.Is(err, ErrInvalidArchivePath) {
			t.Errorf("ValidateRelativeUploadPath(%q) expected ErrInvalidArchivePath, got %v", bad, err)
		}
		data := buildTestZipBytes(t, func(zw *zip.Writer) {
			w, _ := zw.Create(bad)
			_, _ = w.Write([]byte("x"))
		})
		if _, _, err := ExtractUploadArchive(context.Background(), bytes.NewReader(data), MaxArchiveCompressedBytes, MaxArchiveUncompressedBytes, MaxArchiveEntries); !errors.Is(err, ErrInvalidArchivePath) {
			t.Errorf("ExtractUploadArchive(%q) expected ErrInvalidArchivePath, got %v", bad, err)
		}
		if _, _, err := StageInlineFiles(context.Background(), []InlineUploadFile{{Path: bad, Content: "x"}}); !errors.Is(err, ErrInvalidArchivePath) {
			t.Errorf("StageInlineFiles(%q) expected ErrInvalidArchivePath, got %v", bad, err)
		}
	}
}

func TestPinnedGitProxy_ClosesHijackedConnectOnCancel(t *testing.T) {
	t.Parallel()

	// Stalled upstream server that accepts TCP and holds the connection open indefinitely.
	upstreamLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstreamLn.Close()

	upstreamAccepted := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := upstreamLn.Accept()
		if acceptErr == nil {
			upstreamAccepted <- conn
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	directDial := func(dctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(dctx, network, addr)
	}

	handlerDone := make(chan struct{})
	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvLn.Close()

	srv := &http.Server{
		ReadHeaderTimeout: 2 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(handlerDone)
			handlePinnedConnect(ctx, w, r, directDial, nil)
		}),
	}
	defer srv.Close()
	go func() {
		_ = srv.Serve(srvLn)
	}()

	clientConn, err := net.DialTimeout("tcp", srvLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer clientConn.Close()
	_ = clientConn.SetDeadline(time.Now().Add(3 * time.Second))

	reqLine := "CONNECT " + upstreamLn.Addr().String() + " HTTP/1.1\r\nHost: " + upstreamLn.Addr().String() + "\r\n\r\n"
	if _, err := clientConn.Write([]byte(reqLine)); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	respBuf := make([]byte, 128)
	n, err := clientConn.Read(respBuf)
	if err != nil || !strings.Contains(string(respBuf[:n]), "200 Connection Established") {
		t.Fatalf("expected 200 Connection Established, got %q err=%v", string(respBuf[:n]), err)
	}

	upConn := <-upstreamAccepted
	defer upConn.Close()

	// Cancel proxy context; hijacked CONNECT tunnel must unblock and terminate promptly.
	cancel()

	select {
	case <-handlerDone:
	case <-time.After(1 * time.Second):
		t.Fatal("handlePinnedConnect did not terminate promptly after context cancellation")
	}
	if _, err := clientConn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) && err == nil {
		t.Fatalf("expected client connection closed after cancel")
	}
}
