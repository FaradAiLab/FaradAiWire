package audit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

func newPinnedDialer(lookupFn ipLookupFunc) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if lookupFn == nil {
		lookupFn = defaultIPLookup
	}
	baseDialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid remote address %q: %w", addr, err)
		}
		if host == "" || isRestrictedHostname(host) {
			return nil, fmt.Errorf("%w: restricted host %q", ErrSSRFBlocked, host)
		}

		var candidates []net.IP
		if literalIP := net.ParseIP(host); literalIP != nil {
			if isBlockedRemoteIP(literalIP) {
				return nil, fmt.Errorf("%w: %s", ErrSSRFBlocked, literalIP.String())
			}
			candidates = []net.IP{literalIP}
		} else {
			ips, lookupErr := lookupFn(ctx, host)
			if lookupErr != nil {
				return nil, fmt.Errorf("resolve remote host %q: %w", host, lookupErr)
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("%w: no IPs resolved for %q", ErrSSRFBlocked, host)
			}
			// Fail closed if ANY resolved address falls within a blocked prefix (prevents DNS rebinding/multi-A bypass).
			for _, ip := range ips {
				if isBlockedRemoteIP(ip) {
					return nil, fmt.Errorf("%w: %s resolved to restricted IP %s", ErrSSRFBlocked, host, ip.String())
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
		return nil, fmt.Errorf("no reachable validated address for %s", host)
	}
}

// startPinnedGitProxy starts a loopback HTTP/CONNECT proxy that validates DNS/IP addresses immediately
// before dialing and disables HTTP redirects, eliminating DNS-rebinding TOCTOU and redirect SSRF.
func startPinnedGitProxy(ctx context.Context, lookupFn ipLookupFunc) (string, func(), error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, fmt.Errorf("listen pinned git proxy: %w", err)
	}

	pinnedDial := newPinnedDialer(lookupFn)
	transport := &http.Transport{
		DialContext:           pinnedDial,
		ForceAttemptHTTP2:     false,
		ResponseHeaderTimeout: 15 * time.Second,
	}
	httpClient := &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var srv *http.Server
	srv = &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodConnect {
				handlePinnedConnect(r.Context(), w, r, pinnedDial)
				return
			}
			handlePinnedHTTPForward(w, r, httpClient)
		}),
	}

	var closeOnce sync.Once
	closeFn := func() {
		closeOnce.Do(func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutCtx)
			_ = ln.Close()
			transport.CloseIdleConnections()
		})
	}

	go func() {
		<-ctx.Done()
		closeFn()
	}()
	go func() {
		_ = srv.Serve(ln)
	}()

	return "http://" + ln.Addr().String(), closeFn, nil
}

func handlePinnedConnect(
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
		if n, readErr := io.ReadFull(bufRW, buffered); readErr == nil && n > 0 {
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
		if tc, ok := targetConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, targetConn)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
	_ = clientConn.Close()
	_ = targetConn.Close()
}

func handlePinnedHTTPForward(w http.ResponseWriter, r *http.Request, client *http.Client) {
	req := r.Clone(r.Context())
	req.RequestURI = ""
	if req.URL.Scheme == "" {
		req.URL.Scheme = "http"
	}
	if req.URL.Host == "" {
		req.URL.Host = r.Host
	}
	req.Header.Del("Proxy-Connection")

	resp, err := client.Do(req)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, ErrSSRFBlocked) {
			status = http.StatusForbidden
		}
		http.Error(w, err.Error(), status)
		return
	}
	defer resp.Body.Close()

	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}
