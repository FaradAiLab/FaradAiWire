package session

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

type lockedLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestBoundedStderrWriter_FloodRateCapAndRingTail(t *testing.T) {
	var logBuf lockedLogBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	w := newBoundedStderrWriter("flood-mcp", []string{"CUSTOM_API_TOKEN=opaque998877"})

	const totalLines = 12000
	start := time.Now()
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < totalLines/4; i++ {
				line := fmt.Sprintf("g=%d i=%d secret=opaque998877 %s\n", gid, i, strings.Repeat("Z", 5000))
				n, err := w.Write([]byte(line))
				if err != nil || n != len(line) {
					t.Errorf("Write returned (%d, %v), want (%d, nil)", n, err, len(line))
					return
				}
			}
		}(g)
	}
	wg.Wait()
	w.Flush()
	elapsed := time.Since(start)

	tail := w.Tail()
	if len(tail) > maxStderrRingLines {
		t.Fatalf("expected ring buffer tail <= %d lines, got %d", maxStderrRingLines, len(tail))
	}
	if len(tail) == 0 {
		t.Fatal("expected non-empty crash ring buffer tail")
	}
	for _, l := range tail {
		if len(l) > maxStderrLineBytes+64 {
			t.Fatalf("expected line truncated near %d bytes, got %d", maxStderrLineBytes, len(l))
		}
		if strings.Contains(l, "opaque998877") {
			t.Fatalf("tail leaked literal proto.Env secret: %s", l)
		}
	}

	logged := logBuf.String()
	if strings.Contains(logged, "opaque998877") {
		t.Fatal("slog output leaked literal proto.Env secret")
	}
	maxAllowed := stderrRateBurst + int(elapsed.Seconds()*stderrRatePerSec) + 20
	if emitted := strings.Count(logged, `msg="Stdio subprocess stderr" `); emitted > maxAllowed {
		t.Fatalf("expected rate-limited stderr emission <= %d (elapsed=%v), got %d debug records", maxAllowed, elapsed, emitted)
	}
	if !strings.Contains(logged, `msg="Stdio subprocess stderr (suppressed burst)"`) {
		t.Fatal("expected flood test to emit suppressed burst summary record")
	}
}

func TestBoundedStderrWriter_RedactsPEMAndDBURLs(t *testing.T) {
	var logBuf lockedLogBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	w := newBoundedStderrWriter("db-mcp", []string{"POSTGRES_URL=postgres://admin:pgpass88@db.local:5432/prod"})
	chunk := strings.Join([]string{
		"connecting to postgres://admin:pgpass88@db.local:5432/prod",
		"-----BEGIN OPENSSH PRIVATE KEY-----",
		"b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ",
		"-----END OPENSSH PRIVATE KEY-----",
		"fatal startup error",
	}, "\n") + "\n"

	if _, err := w.Write([]byte(chunk)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	w.Flush()

	combined := strings.Join(w.Tail(), "\n") + "\n" + logBuf.String()
	for _, leak := range []string{"pgpass88", "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ"} {
		if strings.Contains(combined, leak) {
			t.Fatalf("stderr writer leaked %q:\n%s", leak, combined)
		}
	}
	if !strings.Contains(strings.Join(w.Tail(), "\n"), "fatal startup error") {
		t.Fatalf("expected benign line preserved in tail: %v", w.Tail())
	}
}

func TestBoundedStderrWriter_DebugDisabledStillPopulatesRedactedTail(t *testing.T) {
	var logBuf lockedLogBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	w := newBoundedStderrWriter("info-mcp", []string{"CUSTOM_API_TOKEN=hiddeninfosecret99"})
	if _, err := w.Write([]byte("line1 Bearer bearersecret123456\nline2 hiddeninfosecret99 ok\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	w.Flush()

	if logBuf.String() != "" {
		t.Fatalf("expected zero slog records when LevelDebug is disabled, got:\n%s", logBuf.String())
	}

	tail := strings.Join(w.Tail(), "\n")
	for _, leak := range []string{"bearersecret123456", "hiddeninfosecret99"} {
		if strings.Contains(tail, leak) {
			t.Fatalf("Tail() leaked secret %q when Debug disabled:\n%s", leak, tail)
		}
	}
	if !strings.Contains(tail, "line2") {
		t.Fatalf("expected benign content preserved in Tail(), got:\n%s", tail)
	}
}
