package logger

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/filter"
)

func TestContextHandler_AttachesContextFields(t *testing.T) {
	var buf bytes.Buffer
	base := slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})
	log := slog.New(NewContextHandler(base)).With(slog.String("component", "proxy"))

	ctx := context.Background()
	ctx = context.WithValue(ctx, filter.TraceIDContextKey, "trace-xyz")
	ctx = context.WithValue(ctx, filter.InvocationIDContextKey, "inv-123")
	ctx = context.WithValue(ctx, filter.SessionIDContextKey, "sess_0123456789abcdef01234567")
	ctx = context.WithValue(ctx, filter.AgentNameContextKey, "agent-alpha")
	ctx = context.WithValue(ctx, filter.ClientNameContextKey, "antigravity")

	log.InfoContext(ctx, "hello trace")

	var decoded map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("failed to unmarshal JSON log: %v (raw=%s)", err, buf.String())
	}

	if decoded["trace_id"] != "trace-xyz" {
		t.Errorf("expected top-level trace_id=trace-xyz, got %v (raw=%s)", decoded["trace_id"], buf.String())
	}
	if decoded["invocation_id"] != "inv-123" {
		t.Errorf("expected top-level invocation_id=inv-123, got %v", decoded["invocation_id"])
	}
	if decoded["session_id"] != "sess_0123456789abcdef01234567" {
		t.Errorf("expected top-level session_id, got %v", decoded["session_id"])
	}
	if decoded["agent_name"] != "agent-alpha" {
		t.Errorf("expected top-level agent_name=agent-alpha, got %v", decoded["agent_name"])
	}
	if decoded["client_name"] != "antigravity" {
		t.Errorf("expected top-level client_name=antigravity, got %v", decoded["client_name"])
	}
	if decoded["component"] != "proxy" {
		t.Errorf("expected component=proxy preserved, got %v", decoded["component"])
	}

	// Verify WithGroup continues preserving groups cleanly
	buf.Reset()
	log.WithGroup("http").InfoContext(ctx, "grouped msg", slog.String("method", "POST"))
	var grouped map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &grouped); err != nil {
		t.Fatalf("unmarshal grouped: %v", err)
	}
	httpGroup, ok := grouped["http"].(map[string]interface{})
	if !ok || httpGroup["method"] != "POST" || httpGroup["trace_id"] != "trace-xyz" {
		t.Errorf("expected grouped http fields and trace_id, got %#v", grouped)
	}
}

func TestContextHandler_OmitsEmptyFields(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(NewContextHandler(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	log.InfoContext(context.Background(), "plain message")

	var decoded map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, key := range []string{"trace_id", "invocation_id", "session_id", "agent_name", "client_name"} {
		if _, exists := decoded[key]; exists {
			t.Errorf("did not expect %s when absent from ctx", key)
		}
	}
}

func TestContextHandler_DoesNotDuplicateExplicitSessionID(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(NewContextHandler(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	ctx := context.WithValue(context.Background(), filter.SessionIDContextKey, "sess_ctx")
	log.InfoContext(ctx, "explicit session", slog.String("session_id", "sess_explicit"))

	raw := buf.String()
	if strings.Count(raw, `"session_id"`) != 1 {
		t.Fatalf("expected exactly 1 session_id key, got: %s", raw)
	}
	if !strings.Contains(raw, `"sess_explicit"`) {
		t.Fatalf("expected explicit session_id preserved, got: %s", raw)
	}
}

func TestContextHandler_DoesNotDuplicateExplicitClientName(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(NewContextHandler(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	ctx := context.WithValue(context.Background(), filter.ClientNameContextKey, "ctx-client")
	log.InfoContext(ctx, "explicit client", slog.String("client_name", "explicit-client"))

	raw := buf.String()
	if strings.Count(raw, `"client_name"`) != 1 {
		t.Fatalf("expected exactly 1 client_name key, got: %s", raw)
	}
	if !strings.Contains(raw, `"explicit-client"`) {
		t.Fatalf("expected explicit client_name preserved, got: %s", raw)
	}
}

func BenchmarkContextHandler_NoContextAttrs(b *testing.B) {
	h := NewContextHandler(slog.DiscardHandler)
	ctx := context.Background()
	rec := slog.NewRecord(time.Now(), slog.LevelInfo, "hot path message", 0)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := h.Handle(ctx, rec); err != nil {
			b.Fatalf("Handle: %v", err)
		}
	}
}
