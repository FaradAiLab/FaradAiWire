package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultPinnedProxyMaxBytes caps single HTTP response body forwarded through the pinned egress proxy.
	DefaultPinnedProxyMaxBytes int64 = 128 << 20 // 128 MiB
)

// PinnedProxyOptions configures the shared loopback DNS-pinned SSRF egress proxy used by
// Phase A package staging (npm, uv, pip) and remote repository auditing.
type PinnedProxyOptions struct {
	SSRF                  SafeTransportOptions
	LookupIP              func(ctx context.Context, host string) ([]net.IP, error)
	DialTimeout           time.Duration
	ResponseHeaderTimeout time.Duration
	MaxResponseBytes      int64
}

// NewPinnedDialer builds a net.Dialer function that resolves DNS and validates EVERY returned IP
// against opts.SSRF (multi-A fail-closed) immediately before dialing the validated literal IP,
// preventing DNS-rebinding TOCTOU and private/metadata SSRF.
func NewPinnedDialer(opts PinnedProxyOptions) func(ctx context.Context, network, addr string) (net.Conn, error) {
	lookupFn := opts.LookupIP
	if lookupFn == nil {
		lookupFn = func(ctx context.Context, host string) ([]net.IP, error) {
			return net.DefaultResolver.LookupIP(ctx, "ip", host)
		}
	}
	dialTimeout := opts.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}
	baseDialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	ssrfOpts := opts.SSRF
	// Pinned egress proxy is fail-closed: always enforce IsSafeIP when BlockPrivateIPs or AllowedDomains is set.
	if ssrfOpts.BlockPrivateIPs || len(ssrfOpts.AllowedDomains) > 0 {
		ssrfOpts.Enabled = true
	}

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid target address %q: %w", addr, err)
		}
		host = strings.TrimSpace(strings.Trim(host, "[]"))
		if host == "" {
			return nil, fmt.Errorf("%w: empty hostname", ErrSSRFBlocked)
		}

		if err := validateHostPolicy(host, ssrfOpts); err != nil {
			return nil, err
		}

		var candidates []net.IP
		if literalIP := net.ParseIP(host); literalIP != nil {
			if err := IsSafeIP(literalIP, ssrfOpts); err != nil {
				return nil, err
			}
			candidates = []net.IP{literalIP}
		} else {
			ips, lookupErr := lookupFn(ctx, host)
			if lookupErr != nil {
				return nil, fmt.Errorf("resolve host %q: %w", host, lookupErr)
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("%w: no IPs resolved for %q", ErrSSRFBlocked, host)
			}
			// Fail closed if ANY resolved address falls inside a blocked range (multi-A protection).
			for _, ip := range ips {
				if err := IsSafeIP(ip, ssrfOpts); err != nil {
					return nil, fmt.Errorf("%w: host %q resolved to blocked IP %s", ErrSSRFBlocked, host, ip.String())
				}
			}
			candidates = ips
		}

		var lastErr error
		for _, ip := range candidates {
			conn, dialErr := baseDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, fmt.Errorf("no reachable validated IP for %s", host)
	}
}

func validateHostPolicy(host string, opts SafeTransportOptions) error {
	lower := strings.ToLower(strings.TrimSuffix(host, "."))
	if opts.BlockPrivateIPs {
		if lower == "localhost" || strings.HasSuffix(lower, ".localhost") ||
			strings.HasSuffix(lower, ".local") || strings.HasSuffix(lower, ".internal") ||
			lower == "metadata.google.internal" {
			return fmt.Errorf("%w: restricted host %q", ErrSSRFBlocked, host)
		}
	}
	if len(opts.AllowedDomains) > 0 {
		allowed := false
		for _, a := range opts.AllowedDomains {
			pat := strings.ToLower(strings.TrimSpace(a))
			if pat == "" {
				continue
			}
			if lower == pat || strings.HasSuffix(lower, "."+pat) {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("%w: host %q is not in allowlist", ErrSSRFBlocked, host)
		}
	}
	return nil
}

// StartPinnedEgressProxy starts a local 127.0.0.1 HTTP/CONNECT proxy enforcing DNS-pinned SSRF
// validation, disabled redirects, and response byte ceilings for package managers (npm/uv/pip).
func StartPinnedEgressProxy(ctx context.Context, opts PinnedProxyOptions) (string, func(), error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, fmt.Errorf("listen pinned egress proxy: %w", err)
	}

	pinnedDial := NewPinnedDialer(opts)
	hdrTimeout := opts.ResponseHeaderTimeout
	if hdrTimeout <= 0 {
		hdrTimeout = 15 * time.Second
	}
	maxBytes := opts.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = DefaultPinnedProxyMaxBytes
	}

	rt := &http.Transport{
		DialContext:           pinnedDial,
		ForceAttemptHTTP2:     false,
		ResponseHeaderTimeout: hdrTimeout,
	}
	httpClient := &http.Client{
		Transport: rt,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	srv := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodConnect {
				handlePinnedConnectTunnel(r.Context(), w, r, pinnedDial)
				return
			}
			handlePinnedHTTPRequest(w, r, httpClient, maxBytes)
		}),
	}

	var closeOnce sync.Once
	var stopCtxWatch func() bool
	closeFn := func() {
		closeOnce.Do(func() {
			if stopCtxWatch != nil {
				stopCtxWatch()
			}
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutCtx)
			_ = ln.Close()
			rt.CloseIdleConnections()
		})
	}

	stopCtxWatch = context.AfterFunc(ctx, closeFn)
	go func() {
		_ = srv.Serve(ln)
	}()

	return "http://" + ln.Addr().String(), closeFn, nil
}

func handlePinnedConnectTunnel(
	ctx context.Context,
	w http.ResponseWriter,
	r *http.Request,
	pinnedDial func(context.Context, string, string) (net.Conn, error),
) {
	targetConn, err := pinnedDial(ctx, "tcp", r.Host)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, ErrSSRFBlocked) {
			status = http.StatusForbidden
		}
		http.Error(w, err.Error(), status)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = targetConn.Close()
		http.Error(w, "proxy hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, bufRW, err := hj.Hijack()
	if err != nil {
		_ = targetConn.Close()
		return
	}
	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = clientConn.Close()
		_ = targetConn.Close()
		return
	}

	if bufRW != nil && bufRW.Reader.Buffered() > 0 {
		buffered := make([]byte, bufRW.Reader.Buffered())
		if n, rErr := io.ReadFull(bufRW, buffered); rErr == nil && n > 0 {
			if _, wErr := targetConn.Write(buffered[:n]); wErr != nil {
				_ = clientConn.Close()
				_ = targetConn.Close()
				return
			}
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(targetConn, clientConn)
		_ = targetConn.Close()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, targetConn)
		_ = clientConn.Close()
	}()
	wg.Wait()
}

func handlePinnedHTTPRequest(w http.ResponseWriter, r *http.Request, client *http.Client, maxBytes int64) {
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	if outReq.URL.Scheme == "" {
		outReq.URL.Scheme = "http"
	}
	if outReq.URL.Host == "" {
		outReq.URL.Host = r.Host
	}
	outReq.Header.Del("Proxy-Connection")
	outReq.Header.Del("Proxy-Authenticate")
	outReq.Header.Del("Proxy-Authorization")

	resp, err := client.Do(outReq)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, ErrSSRFBlocked) {
			status = http.StatusForbidden
		}
		http.Error(w, err.Error(), status)
		return
	}
	defer resp.Body.Close()

	// Block 3xx redirects at the proxy layer to eliminate open-redirect SSRF
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		http.Error(w, "upstream redirects are disabled by pinned egress proxy", http.StatusForbidden)
		return
	}

	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, maxBytes))
}
