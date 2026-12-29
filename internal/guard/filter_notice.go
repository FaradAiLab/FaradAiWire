package guard

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"time"
)

const defaultOfflineAlertCooldownSec int64 = 60

// AlertBroadcaster delivers metadata-only real-time alerts to connected console clients.
type AlertBroadcaster interface {
	Broadcast(event interface{})
}

// NotificationSink defines the contract for sending MCP protocol notifications to the connected client.
type NotificationSink interface {
	SendNotification(ctx context.Context, method string, params interface{}) error
}

// NotificationFunc is a functional adapter for NotificationSink.
type NotificationFunc func(ctx context.Context, method string, params interface{}) error

func (f NotificationFunc) SendNotification(ctx context.Context, method string, params interface{}) error {
	return f(ctx, method, params)
}

func (f *GuardFilter) notifyDisconnection(ctx context.Context, toolName string) {
	f.mu.RLock()
	sink := f.notificationSink
	broadcaster := f.alertBroadcaster
	nowFn := f.nowFunc
	f.mu.RUnlock()

	if sink != nil {
		_ = sink.SendNotification(ctx, "notifications/message", map[string]interface{}{
			"level":  "warning",
			"logger": "faradai-guard",
			"data":   fmt.Sprintf("Semantic Security Guard is in standby; semantic inspection paused (DLP & Always-HITL remain active) (tool: %s).", toolName),
		})
	}

	if broadcaster == nil {
		return
	}

	now := time.Now().UTC()
	if nowFn != nil {
		now = nowFn().UTC()
	}
	nowUnix := now.Unix()
	cooldown := f.offlineAlertCooldownSec.Load()
	if cooldown <= 0 {
		cooldown = defaultOfflineAlertCooldownSec
	}

	for {
		last := f.lastOfflineAlertUnix.Load()
		if last != 0 && nowUnix-last < cooldown {
			return
		}
		if f.lastOfflineAlertUnix.CompareAndSwap(last, nowUnix) {
			break
		}
	}

	safeTool := strings.TrimSpace(toolName)
	if len(safeTool) > 64 {
		safeTool = safeTool[:64]
	}
	safeTool = cmp.Or(safeTool, "unknown")

	broadcaster.Broadcast(map[string]interface{}{
		"type":            "SECURITY_ALERT",
		"category":        "guard_offline",
		"title":           "Semantic Guard Offline",
		"message":         fmt.Sprintf("Semantic Security Guard is in standby; semantic inspection paused (DLP & Always-HITL remain active) (tool: %s).", safeTool),
		"target_fragment": "guards",
		"event_id":        fmt.Sprintf("guard-offline-%d", nowUnix),
		"timestamp":       now.Format(time.RFC3339),
		"tool_name":       safeTool,
		"filter_name":     "guard",
	})
}
