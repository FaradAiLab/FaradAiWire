package types

import "context"

// ContextKey defines custom types for context variables.
type ContextKey string

const (
	// UserContextKey stores user metadata in the request context.
	UserContextKey ContextKey = "user"
	// TraceIDContextKey stores the trace ID in the request context.
	TraceIDContextKey ContextKey = "trace_id"
	// SessionIDContextKey stores the canonical MCP session ID in the request context.
	SessionIDContextKey ContextKey = "session_id"
	// ClientNameContextKey stores the self-asserted MCP client application name in context.
	ClientNameContextKey ContextKey = "client_name"
	// ClientVersionContextKey stores the self-asserted MCP client application version in context.
	ClientVersionContextKey ContextKey = "client_version"
	// ToolNameContextKey stores the tool name in request/response context.
	ToolNameContextKey ContextKey = "tool_name"
	// PathTypeContextKey stores the execution path type (FAST_PATH / DEEP_PATH) in context.
	PathTypeContextKey ContextKey = "path_type"
	// AgentNameContextKey stores the resolved agent name for per-agent policy evaluation.
	AgentNameContextKey ContextKey = "agent_name"
	// HumanApprovedContextKey flags that a tool call was explicitly approved by a human operator,
	// establishing Human Supremacy over downstream AI Guard filters.
	HumanApprovedContextKey ContextKey = "human_approved"
)

// UserContext represents the end-user metadata triggering the AI agent.
type UserContext struct {
	UserID    string `json:"user_id"`
	Role      string `json:"role"`
	AgentName string `json:"agent_name,omitempty"`
	APIKeyID  string `json:"api_key_id,omitempty"`
	ClientIP  string `json:"client_ip,omitempty"`
}

// IsHumanApproved checks if human approval is present in context.
func IsHumanApproved(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	if val := ctx.Value(HumanApprovedContextKey); val != nil {
		if b, ok := val.(bool); ok && b {
			return true
		}
	}
	return false
}

// WithToolName binds the active MCP tool name to the context.
func WithToolName(ctx context.Context, toolName string) context.Context {
	return context.WithValue(ctx, ToolNameContextKey, toolName)
}

// GetToolName extracts the active MCP tool name from context, returning "" if not set.
func GetToolName(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if val := ctx.Value(ToolNameContextKey); val != nil {
		if s, ok := val.(string); ok {
			return s
		}
	}
	return ""
}

// WithSessionID binds the canonical MCP session ID to the context.
func WithSessionID(ctx context.Context, sessionID string) context.Context {
	return context.WithValue(ctx, SessionIDContextKey, sessionID)
}

// GetSessionID extracts the canonical MCP session ID from context, returning "" if not set.
func GetSessionID(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if val := ctx.Value(SessionIDContextKey); val != nil {
		if s, ok := val.(string); ok {
			return s
		}
	}
	return ""
}

// WithClientName binds the MCP client application name to the context.
func WithClientName(ctx context.Context, clientName string) context.Context {
	return context.WithValue(ctx, ClientNameContextKey, clientName)
}

// GetClientName extracts the MCP client application name from context, returning "" if not set.
func GetClientName(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if val := ctx.Value(ClientNameContextKey); val != nil {
		if s, ok := val.(string); ok {
			return s
		}
	}
	return ""
}

// WithClientVersion binds the MCP client application version to the context.
func WithClientVersion(ctx context.Context, clientVersion string) context.Context {
	return context.WithValue(ctx, ClientVersionContextKey, clientVersion)
}

// GetClientVersion extracts the MCP client application version from context, returning "" if not set.
func GetClientVersion(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if val := ctx.Value(ClientVersionContextKey); val != nil {
		if s, ok := val.(string); ok {
			return s
		}
	}
	return ""
}
