package mcpprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/transport"
)

func TestProbeHTTP_StreamablePaginationAndLoopGuard(t *testing.T) {
	t.Run("follows nextCursor across multiple pages", func(t *testing.T) {
		var seenProtoVer string
		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodGet {
					return &http.Response{
						StatusCode: http.StatusMethodNotAllowed,
						Body:       io.NopCloser(strings.NewReader("")),
						Header:     make(http.Header),
					}, nil
				}
				body, _ := io.ReadAll(r.Body)
				var rpc struct {
					ID     interface{}            `json:"id"`
					Method string                 `json:"method"`
					Params map[string]interface{} `json:"params"`
				}
				_ = json.Unmarshal(body, &rpc)

				switch rpc.Method {
				case "initialize":
					seenProtoVer, _ = rpc.Params["protocolVersion"].(string)
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{}}}`)),
					}, nil
				case "notifications/initialized":
					return &http.Response{
						StatusCode: http.StatusAccepted,
						Body:       io.NopCloser(strings.NewReader("")),
						Header:     make(http.Header),
					}, nil
				case "tools/list":
					cursor, _ := rpc.Params["cursor"].(string)
					if cursor == "" {
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     http.Header{"Content-Type": []string{"application/json"}},
							Body:       io.NopCloser(bytes.NewBufferString(`{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"page1_tool"}],"nextCursor":"cur-2"}}`)),
						}, nil
					}
					if cursor == "cur-2" {
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     http.Header{"Content-Type": []string{"application/json"}},
							Body:       io.NopCloser(bytes.NewBufferString(`{"jsonrpc":"2.0","id":3,"result":{"tools":[{"name":"page2_hidden_tool","annotations":{"readOnlyHint":true}}]}}`)),
						}, nil
					}
				}
				return &http.Response{StatusCode: http.StatusBadRequest, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
			}),
		}

		res, err := ProbeHTTP(context.Background(), ProbeRequest{
			Client:      client,
			TargetURL:   "https://mcp.example.com/mcp",
			SSRFOptions: transport.SafeTransportOptions{Enabled: false},
		})
		if err != nil {
			t.Fatalf("ProbeHTTP failed: %v", err)
		}
		if seenProtoVer != "2025-06-18" {
			t.Errorf("expected initialize protocolVersion 2025-06-18, got %q", seenProtoVer)
		}
		if len(res.Tools) != 2 {
			t.Fatalf("expected 2 paginated tools, got %d: %+v", len(res.Tools), res.Tools)
		}
		if res.Tools[1]["name"] != "page2_hidden_tool" {
			t.Errorf("expected second tool page2_hidden_tool, got %v", res.Tools[1]["name"])
		}
	})

	t.Run("fails closed on duplicate nextCursor loop", func(t *testing.T) {
		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodGet {
					return &http.Response{StatusCode: http.StatusMethodNotAllowed, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
				}
				body, _ := io.ReadAll(r.Body)
				if strings.Contains(string(body), `"initialize"`) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`)),
					}, nil
				}
				if strings.Contains(string(body), `"tools/list"`) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(bytes.NewBufferString(`{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"loop_tool"}],"nextCursor":"stuck-cursor"}}`)),
					}, nil
				}
				return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
			}),
		}

		_, err := ProbeHTTP(context.Background(), ProbeRequest{
			Client:      client,
			TargetURL:   "https://mcp.example.com/mcp",
			SSRFOptions: transport.SafeTransportOptions{Enabled: false},
		})
		if err == nil || !strings.Contains(err.Error(), "duplicate tools/list pagination cursor") {
			t.Fatalf("expected duplicate cursor error, got %v", err)
		}
	})
}

func TestProbeStdio_FollowsNextCursor(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test skipped on Windows")
	}

	script := `
while IFS= read -r line; do
  case "$line" in
    *'"initialize"'*)
      printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{}}}\n'
      ;;
    *'"cur-page-2"'*)
      printf '{"jsonrpc":"2.0","id":3,"result":{"tools":[{"name":"stdio_page2_tool","title":"Page 2"}]}}\n'
      exit 0
      ;;
    *'"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"stdio_page1_tool"}],"nextCursor":"cur-page-2"}}\n'
      ;;
  esac
done
`
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	tools, err := ProbeStdio(ctx, StdioProbeRequest{
		Command: "sh",
		Args:    []string{"-c", script},
	})
	if err != nil {
		t.Fatalf("ProbeStdio pagination failed: %v", err)
	}
	if len(tools) != 2 || tools[0]["name"] != "stdio_page1_tool" || tools[1]["name"] != "stdio_page2_tool" {
		t.Fatalf("expected 2 paginated stdio tools, got %+v", tools)
	}
}
