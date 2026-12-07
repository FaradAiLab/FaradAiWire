package logger

import (
	"context"
	"log/slog"
	"os"

	"github.com/FaradAiLab/FaradAiWire/internal/filter"
)

// ContextHandler wraps a slog.Handler and enriches every record with request-scoped
// trace/invocation/agent correlation identifiers present on ctx.
type ContextHandler struct {
	next slog.Handler
}

// NewContextHandler wraps next so slog.*Context records automatically attach
// trace_id, invocation_id, session_id, and agent_name when present in context.Context.
func NewContextHandler(next slog.Handler) *ContextHandler {
	if next == nil {
		next = slog.NewJSONHandler(os.Stderr, nil)
	}
	return &ContextHandler{next: next}
}

// Enabled delegates level filtering to the wrapped handler.
func (h *ContextHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

// Handle clones the record lazily and appends trace_id, invocation_id, session_id, and
// agent_name from ctx only when at least one non-empty value is missing from r.
func (h *ContextHandler) Handle(ctx context.Context, r slog.Record) error {
	if ctx != nil {
		traceID, _ := ctx.Value(filter.TraceIDContextKey).(string)
		invID, _ := ctx.Value(filter.InvocationIDContextKey).(string)
		sessionID, _ := ctx.Value(filter.SessionIDContextKey).(string)
		agentName, _ := ctx.Value(filter.AgentNameContextKey).(string)

		if traceID != "" || invID != "" || sessionID != "" || agentName != "" {
			needTrace := traceID != ""
			needInvocation := invID != ""
			needSession := sessionID != ""
			needAgent := agentName != ""

			r.Attrs(func(a slog.Attr) bool {
				switch a.Key {
				case "trace_id":
					needTrace = false
				case "invocation_id":
					needInvocation = false
				case "session_id":
					needSession = false
				case "agent_name":
					needAgent = false
				}
				return needTrace || needInvocation || needSession || needAgent
			})

			if needTrace || needInvocation || needSession || needAgent {
				cloned := r.Clone()
				if needTrace {
					cloned.AddAttrs(slog.String("trace_id", traceID))
				}
				if needInvocation {
					cloned.AddAttrs(slog.String("invocation_id", invID))
				}
				if needSession {
					cloned.AddAttrs(slog.String("session_id", sessionID))
				}
				if needAgent {
					cloned.AddAttrs(slog.String("agent_name", agentName))
				}
				r = cloned
			}
		}
	}
	return h.next.Handle(ctx, r)
}

// WithAttrs returns a new ContextHandler wrapping next.WithAttrs(attrs).
func (h *ContextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &ContextHandler{next: h.next.WithAttrs(attrs)}
}

// WithGroup returns a new ContextHandler wrapping next.WithGroup(name).
func (h *ContextHandler) WithGroup(name string) slog.Handler {
	return &ContextHandler{next: h.next.WithGroup(name)}
}
