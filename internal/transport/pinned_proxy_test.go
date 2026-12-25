package transport

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestNewPinnedDialer_BlocksPrivateAndMultiABypass(t *testing.T) {
	// 1. Multi-A DNS response mixing public IP + metadata IP (169.254.169.254) MUST fail closed
	dialer := NewPinnedDialer(PinnedProxyOptions{
		SSRF: SafeTransportOptions{BlockPrivateIPs: true},
		LookupIP: func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{
				net.ParseIP("93.184.216.34"),
				net.ParseIP("169.254.169.254"),
			}, nil
		},
	})
	if _, err := dialer(context.Background(), "tcp", "rebind.example.com:443"); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked on multi-A response containing metadata IP, got %v", err)
	}

	// 2. Literal loopback / localhost blocked when BlockPrivateIPs=true
	if _, err := dialer(context.Background(), "tcp", "127.0.0.1:8080"); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked on loopback IP, got %v", err)
	}
	if _, err := dialer(context.Background(), "tcp", "localhost:8080"); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked on localhost, got %v", err)
	}

	// 3. Host allowlist enforced fail-closed
	allowDialer := NewPinnedDialer(PinnedProxyOptions{
		SSRF: SafeTransportOptions{
			BlockPrivateIPs: true,
			AllowedDomains:  []string{"registry.npmjs.org"},
		},
		LookupIP: func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("104.16.16.34")}, nil
		},
	})
	if _, err := allowDialer(context.Background(), "tcp", "evil.example.org:443"); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked for non-allowlisted host, got %v", err)
	}
}

func TestStartPinnedEgressProxy_HTTPForwardingRedirectAndMaxBytes(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.Header().Set("X-Upstream", "pinned")
			_, _ = w.Write([]byte("0123456789ABCDEF"))
		case "/redirect":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Allow loopback explicitly for unit test while enforcing MaxResponseBytes=10
	proxyURLStr, closeProxy, err := StartPinnedEgressProxy(ctx, PinnedProxyOptions{
		SSRF: SafeTransportOptions{
			BlockPrivateIPs: false,
			AllowedDomains:  []string{"127.0.0.1"},
		},
		MaxResponseBytes: 10,
	})
	if err != nil {
		t.Fatalf("StartPinnedEgressProxy: %v", err)
	}
	defer closeProxy()

	proxyURL, _ := url.Parse(proxyURLStr)
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
		},
	}

	// 1. Allowed host returns 200 and enforces MaxResponseBytes ceiling
	resp, err := client.Get(upstream.URL + "/ok")
	if err != nil {
		t.Fatalf("GET /ok via proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on /ok, got %d", resp.StatusCode)
	}
	if resp.Header.Get("X-Upstream") != "pinned" {
		t.Fatalf("expected X-Upstream header preserved, got %q", resp.Header.Get("X-Upstream"))
	}
	if string(body) != "0123456789" {
		t.Fatalf("expected body truncated to MaxResponseBytes=10 (%q), got %q", "0123456789", string(body))
	}

	// 2. Upstream 302 Found redirect MUST be blocked with 403 Forbidden (open-redirect SSRF guard)
	redirResp, err := client.Get(upstream.URL + "/redirect")
	if err != nil {
		t.Fatalf("GET /redirect via proxy: %v", err)
	}
	_ = redirResp.Body.Close()
	if redirResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on upstream 302 redirect, got %d", redirResp.StatusCode)
	}
}

func TestStartPinnedEgressProxy_BlocksPrivateHTTPAndConnect(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	proxyURLStr, closeProxy, err := StartPinnedEgressProxy(ctx, PinnedProxyOptions{
		SSRF: SafeTransportOptions{BlockPrivateIPs: true},
	})
	if err != nil {
		t.Fatalf("StartPinnedEgressProxy: %v", err)
	}
	defer closeProxy()

	proxyURL, _ := url.Parse(proxyURLStr)

	// 1. HTTP request to loopback IP blocked with 403 Forbidden
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}
	resp, err := client.Get("http://127.0.0.1:80/secret")
	if err != nil {
		t.Fatalf("GET loopback via proxy: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for private HTTP request, got %d", resp.StatusCode)
	}

	// 2. CONNECT tunnel to loopback IP blocked with 403 Forbidden
	conn, err := net.Dial("tcp", proxyURL.Host)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n"))
	statusLine, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	if !strings.Contains(statusLine, "403") {
		t.Fatalf("expected 403 Forbidden on CONNECT to private IP, got %q", statusLine)
	}
}

func TestStartPinnedEgressProxy_AllowedConnectTunnelEcho(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo server: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	proxyURLStr, closeProxy, err := StartPinnedEgressProxy(ctx, PinnedProxyOptions{
		SSRF: SafeTransportOptions{
			BlockPrivateIPs: false,
			AllowedDomains:  []string{"127.0.0.1"},
		},
	})
	if err != nil {
		t.Fatalf("StartPinnedEgressProxy: %v", err)
	}
	defer closeProxy()

	proxyURL, _ := url.Parse(proxyURLStr)
	conn, err := net.Dial("tcp", proxyURL.Host)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	_, _ = conn.Write([]byte("CONNECT " + ln.Addr().String() + " HTTP/1.1\r\nHost: " + ln.Addr().String() + "\r\n\r\n"))
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("expected 200 Connection Established, got %q err=%v", statusLine, err)
	}
	// Drain trailing blank line from CONNECT headers
	if _, err := br.ReadString('\n'); err != nil {
		t.Fatalf("drain CONNECT header terminator: %v", err)
	}

	payload := "ping-tunnel-bytes"
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("write tunnel payload: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatalf("read echoed payload: %v", err)
	}
	if string(buf) != payload {
		t.Fatalf("expected echoed %q, got %q", payload, string(buf))
	}
}

func TestStartPinnedEgressProxy_NoGoroutineLeakOnEarlyClose(t *testing.T) {
	// Warm up runtime state, then verify closing proxies with an uncancellable context leaks 0 goroutines.
	before := runtime.NumGoroutine()
	for i := 0; i < 10; i++ {
		_, closeProxy, err := StartPinnedEgressProxy(context.Background(), PinnedProxyOptions{
			SSRF: SafeTransportOptions{BlockPrivateIPs: true},
		})
		if err != nil {
			t.Fatalf("StartPinnedEgressProxy[%d]: %v", i, err)
		}
		closeProxy()
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= before+1 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("goroutine leak detected: before=%d after=%d", before, runtime.NumGoroutine())
}
