package session

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/protocol"
)

const (
	maxStderrLineBytes = 4 * 1024
	maxStderrRingLines = 50
	stderrRatePerSec   = 50.0
	stderrRateBurst    = 50
	maxStdoutLogBytes  = 512
)

type ringEntry struct {
	raw        string
	truncated  bool
	redactedIn bool // true if already known to be inside a multi-line PEM block at write time
}

type stderrLogRecord struct {
	suppressed uint64
	line       string
}

// boundedStderrWriter is a thread-safe, non-blocking io.Writer for stdio MCP subprocess stderr.
// It caps line length (4 KiB), rate-limits slog.Debug emissions (50 lines/sec), applies 3-layer
// secret redaction via protocol.LineRedactor, and retains a 50-line circular ring buffer of
// lines redacted on Tail() so flood bursts remain O(1) without blocking child write(2) (ADR-0065).
type boundedStderrWriter struct {
	mu           sync.Mutex
	protocolName string
	protoEnv     []string
	redactor     *protocol.LineRedactor

	lineAcc   bytes.Buffer
	lineTrunc bool

	inPEMTrack bool
	pemTrackRem int

	ring       [maxStderrRingLines]ringEntry
	ringNext   int
	ringCount  int
	tokens     float64
	lastRefill time.Time
	suppressed uint64
}

func newBoundedStderrWriter(protocolName string, protoEnv []string) *boundedStderrWriter {
	return &boundedStderrWriter{
		protocolName: protocolName,
		protoEnv:     append([]string(nil), protoEnv...),
		redactor:     protocol.NewLineRedactor(protoEnv),
		tokens:       stderrRateBurst,
		lastRefill:   time.Now(),
	}
}

// Write consumes p without blocking so verbose child processes never deadlock in write(2).
func (w *boundedStderrWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	debugEnabled := slog.Default().Enabled(context.Background(), slog.LevelDebug)
	var records []*stderrLogRecord

	w.mu.Lock()
	rest := p
	for len(rest) > 0 {
		idx := bytes.IndexAny(rest, "\r\n")
		var chunk []byte
		hitNewline := false
		if idx >= 0 {
			chunk = rest[:idx]
			rest = rest[idx+1:]
			hitNewline = true
		} else {
			chunk = rest
			rest = nil
		}

		if len(chunk) > 0 {
			if rem := maxStderrLineBytes - w.lineAcc.Len(); rem > 0 {
				if len(chunk) <= rem {
					w.lineAcc.Write(chunk)
				} else {
					w.lineAcc.Write(chunk[:rem])
					w.lineTrunc = true
				}
			} else {
				w.lineTrunc = true
			}
		}

		if hitNewline && (w.lineAcc.Len() > 0 || w.lineTrunc) {
			if rec := w.processLineLocked(w.lineAcc.String(), w.lineTrunc, debugEnabled); rec != nil {
				records = append(records, rec)
			}
			w.lineAcc.Reset()
			w.lineTrunc = false
		}
	}
	w.mu.Unlock()

	w.emitRecords(records)
	return len(p), nil
}

// Flush processes any partial trailing line remaining without a newline.
func (w *boundedStderrWriter) Flush() {
	debugEnabled := slog.Default().Enabled(context.Background(), slog.LevelDebug)
	var rec *stderrLogRecord

	w.mu.Lock()
	if w.lineAcc.Len() > 0 || w.lineTrunc {
		rec = w.processLineLocked(w.lineAcc.String(), w.lineTrunc, debugEnabled)
		w.lineAcc.Reset()
		w.lineTrunc = false
	}
	w.mu.Unlock()

	if rec != nil {
		w.emitRecords([]*stderrLogRecord{rec})
	}
}

func (w *boundedStderrWriter) emitRecords(records []*stderrLogRecord) {
	if len(records) == 0 {
		return
	}
	logger := slog.Default()
	ctx := context.Background()
	for _, rec := range records {
		if rec.suppressed > 0 {
			logger.LogAttrs(ctx, slog.LevelDebug, "Stdio subprocess stderr (suppressed burst)",
				slog.String("protocol", w.protocolName),
				slog.Uint64("suppressed_lines", rec.suppressed),
			)
		}
		logger.LogAttrs(ctx, slog.LevelDebug, "Stdio subprocess stderr",
			slog.String("protocol", w.protocolName),
			slog.String("line", rec.line),
		)
	}
}

// Tail returns a copy of the most recent redacted stderr lines (up to maxStderrRingLines).
func (w *boundedStderrWriter) Tail() []string {
	w.mu.Lock()
	if w.ringCount == 0 {
		w.mu.Unlock()
		return nil
	}
	entries := make([]ringEntry, w.ringCount)
	start := 0
	if w.ringCount == maxStderrRingLines {
		start = w.ringNext
	}
	for i := 0; i < w.ringCount; i++ {
		entries[i] = w.ring[(start+i)%maxStderrRingLines]
	}
	envCopy := w.protoEnv
	w.mu.Unlock()

	tailRedactor := protocol.NewLineRedactor(envCopy)
	out := make([]string, len(entries))
	for i, e := range entries {
		var redacted string
		if e.redactedIn {
			redacted = "[REDACTED_PEM_BODY]"
		} else {
			redacted = tailRedactor.RedactLine(e.raw)
		}
		if e.truncated {
			redacted += " [TRUNCATED]"
		}
		out[i] = redacted
	}
	return out
}

func (w *boundedStderrWriter) processLineLocked(raw string, truncated bool, debugEnabled bool) *stderrLogRecord {
	// Lightweight O(1) PEM block tracking so dropped flood lines never break Tail() redaction.
	insidePEM := false
	if w.inPEMTrack {
		insidePEM = true
		if strings.Contains(raw, "-----END ") && strings.Contains(raw, "PRIVATE KEY-----") {
			w.inPEMTrack = false
			w.pemTrackRem = 0
		} else {
			w.pemTrackRem--
			if w.pemTrackRem <= 0 {
				w.inPEMTrack = false
			}
		}
	} else if strings.Contains(raw, "-----BEGIN ") && strings.Contains(raw, "PRIVATE KEY-----") {
		insidePEM = true
		if !strings.Contains(raw, "-----END ") {
			w.inPEMTrack = true
			w.pemTrackRem = 200
		}
	}

	w.ring[w.ringNext] = ringEntry{raw: raw, truncated: truncated, redactedIn: insidePEM}
	w.ringNext = (w.ringNext + 1) % maxStderrRingLines
	if w.ringCount < maxStderrRingLines {
		w.ringCount++
	}

	// Skip token-bucket accounting, regex redaction, and slog emission when Debug is disabled.
	if !debugEnabled {
		return nil
	}

	now := time.Now()
	elapsed := now.Sub(w.lastRefill).Seconds()
	if elapsed > 0 {
		w.tokens += elapsed * stderrRatePerSec
		if w.tokens > stderrRateBurst {
			w.tokens = stderrRateBurst
		}
		w.lastRefill = now
	}

	if w.tokens < 1.0 {
		w.suppressed++
		return nil
	}
	w.tokens -= 1.0
	suppressed := w.suppressed
	w.suppressed = 0

	var redacted string
	if insidePEM {
		redacted = "[REDACTED_PEM_BODY]"
	} else {
		redacted = w.redactor.RedactLine(raw)
	}
	if truncated {
		redacted += " [TRUNCATED]"
	}

	return &stderrLogRecord{
		suppressed: suppressed,
		line:       redacted,
	}
}

func redactAndTruncateLogLine(r *protocol.LineRedactor, raw []byte) string {
	trimmed := string(bytes.TrimSpace(raw))
	redacted := r.RedactLine(trimmed)
	if len(redacted) > maxStdoutLogBytes {
		return strings.TrimSpace(redacted[:maxStdoutLogBytes]) + "...[TRUNCATED]"
	}
	return redacted
}
