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
}
