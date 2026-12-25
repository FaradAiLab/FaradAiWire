package admin

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/FaradAiLab/FaradAiWire/internal/auth"
	"github.com/FaradAiLab/FaradAiWire/internal/config"
)

func boolPtr(v bool) *bool { return &v }

func TestAdminLoopbackAuth_OptInToggleAndFailFast(t *testing.T) {
	t.Setenv("FARADAI_WIRE_REQUIRE_ADMIN_AUTH_LOOPBACK", "")

	ks := auth.NewMemoryKeyStore()
	adminToken, adminRec, err := ks.GenerateKey("bootstrap-admin", auth.DefaultAdminRole, "*")
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	t.Run("default loopback allows unauthenticated localhost requests (ADR-0028)", func(t *testing.T) {
		cfg := &config.Config{AdminHost: "127.0.0.1", AdminPort: 19415}
		srv := NewAdminServer(AdminDependencies{Config: cfg, KeyStore: ks})

		req := httptest.NewRequest(http.MethodGet, "/admin/status", nil)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200 on default loopback, got %d", rr.Code)
		}
	})

	t.Run("opt-in loopback auth rejects unauthenticated and accepts Admin Bearer or cookie", func(t *testing.T) {
		cfg := &config.Config{
			AdminHost: "127.0.0.1",
			AdminPort: 19415,
			Security:  config.SecurityConfig{RequireAdminAuthOnLoopback: boolPtr(true)},
		}
		srv := NewAdminServer(AdminDependencies{Config: cfg, KeyStore: ks})

		// Unauthenticated -> 401
		unauthReq := httptest.NewRequest(http.MethodGet, "/admin/status", nil)
		unauthRR := httptest.NewRecorder()
		srv.Handler().ServeHTTP(unauthRR, unauthReq)
		if unauthRR.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 when loopback auth enabled without credentials, got %d", unauthRR.Code)
		}

		// Valid Admin Bearer -> 200
		bearerReq := httptest.NewRequest(http.MethodGet, "/admin/status", nil)
		bearerReq.Header.Set("Authorization", "Bearer "+adminToken)
		bearerRR := httptest.NewRecorder()
		srv.Handler().ServeHTTP(bearerRR, bearerReq)
		if bearerRR.Code != http.StatusOK {
			t.Fatalf("expected 200 with valid Admin Bearer on loopback, got %d", bearerRR.Code)
		}

		// Valid cookie -> 200
		cookieVal, ok := srv.signAdminSessionCookieValue(adminRec.ID)
		if !ok {
			t.Fatal("expected cookie signing to succeed")
		}
		cookieReq := httptest.NewRequest(http.MethodGet, "/admin/status", nil)
		cookieReq.AddCookie(&http.Cookie{Name: adminSessionCookieName, Value: cookieVal})
		cookieRR := httptest.NewRecorder()
		srv.Handler().ServeHTTP(cookieRR, cookieReq)
		if cookieRR.Code != http.StatusOK {
			t.Fatalf("expected 200 with valid session cookie on loopback, got %d", cookieRR.Code)
		}
	})

	t.Run("validateAdminStartCredentials fails fast on loopback when enabled without Admin key", func(t *testing.T) {
		emptyKS := auth.NewMemoryKeyStore()
		cfg := &config.Config{
			AdminHost: "127.0.0.1",
			AdminPort: 19415,
			Security:  config.SecurityConfig{RequireAdminAuthOnLoopback: boolPtr(true)},
		}
		srv := NewAdminServer(AdminDependencies{Config: cfg, KeyStore: emptyKS})
		if err := srv.validateAdminStartCredentials("127.0.0.1"); err == nil {
			t.Fatal("expected validateAdminStartCredentials to fail fast when loopback auth enabled without active Admin key")
		}

		srvWithKey := NewAdminServer(AdminDependencies{Config: cfg, KeyStore: ks})
		if err := srvWithKey.validateAdminStartCredentials("127.0.0.1"); err != nil {
			t.Fatalf("expected validateAdminStartCredentials to pass with active Admin key, got %v", err)
		}
	})

	t.Run("magic link redirect preserves fragment contract", func(t *testing.T) {
		cfg := &config.Config{
			AdminHost: "127.0.0.1",
			AdminPort: 19415,
			Security:  config.SecurityConfig{RequireAdminAuthOnLoopback: boolPtr(true)},
		}
		srv := NewAdminServer(AdminDependencies{Config: cfg, KeyStore: ks})
		req := httptest.NewRequest(http.MethodGet, "/admin/dashboard?token="+adminToken, nil)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusSeeOther {
			t.Fatalf("expected 303 See Other, got %d", rr.Code)
		}
		if loc := rr.Header().Get("Location"); loc != "/admin/dashboard" {
			t.Fatalf("Location = %q, want /admin/dashboard (no trailing #)", loc)
		}
		if ref := rr.Header().Get("Referrer-Policy"); ref != "no-referrer" {
			t.Fatalf("Referrer-Policy = %q, want no-referrer", ref)
		}
		if cc := rr.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("Cache-Control = %q, want no-store", cc)
		}
		foundCookie := false
		for _, c := range rr.Result().Cookies() {
			if c.Name == adminSessionCookieName && c.Value != "" {
				foundCookie = true
			}
		}
		if !foundCookie {
			t.Fatal("expected faw_admin_session cookie to be set on magic link redirect")
		}
	})

	t.Run("env override enables loopback auth even when YAML is nil", func(t *testing.T) {
		t.Setenv("FARADAI_WIRE_REQUIRE_ADMIN_AUTH_LOOPBACK", "true")
		cfg := &config.Config{
			AdminHost: "127.0.0.1",
			AdminPort: 19415,
		}
		srv := NewAdminServer(AdminDependencies{Config: cfg, KeyStore: ks})

		unauthReq := httptest.NewRequest(http.MethodGet, "/admin/status", nil)
		unauthRR := httptest.NewRecorder()
		srv.Handler().ServeHTTP(unauthRR, unauthReq)
		if unauthRR.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 when env enables loopback auth without creds, got %d", unauthRR.Code)
		}

		bearerReq := httptest.NewRequest(http.MethodGet, "/admin/status", nil)
		bearerReq.Header.Set("Authorization", "Bearer "+adminToken)
		bearerRR := httptest.NewRecorder()
		srv.Handler().ServeHTTP(bearerRR, bearerReq)
		if bearerRR.Code != http.StatusOK {
			t.Fatalf("expected 200 with Admin Bearer when env enables loopback auth, got %d", bearerRR.Code)
		}
	})

	t.Run("non-admin agent key is rejected on loopback when auth enabled", func(t *testing.T) {
		t.Setenv("FARADAI_WIRE_REQUIRE_ADMIN_AUTH_LOOPBACK", "")
		agentToken, _, err := ks.GenerateKey("agent-client", "agent", "default")
		if err != nil {
			t.Fatalf("GenerateKey(agent): %v", err)
		}
		cfg := &config.Config{
			AdminHost: "127.0.0.1",
			AdminPort: 19415,
			Security:  config.SecurityConfig{RequireAdminAuthOnLoopback: boolPtr(true)},
		}
		srv := NewAdminServer(AdminDependencies{Config: cfg, KeyStore: ks})

		req := httptest.NewRequest(http.MethodGet, "/admin/status", nil)
		req.Header.Set("Authorization", "Bearer "+agentToken)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized && rr.Code != http.StatusForbidden {
			t.Fatalf("expected 401 or 403 for non-admin agent key on loopback Admin API, got %d", rr.Code)
		}
	})
}
