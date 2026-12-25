package admin

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/auth"
	"github.com/FaradAiLab/FaradAiWire/internal/config"
)

// noRawKeyStore wraps a KeyStore without exposing ActiveAdminCredentials()
// and strips RawKey from metadata to exercise the non-FileKeyStore fallback path.
type noRawKeyStore struct {
	inner auth.KeyStore
}

func (n *noRawKeyStore) ValidateKey(rawToken string) (*auth.StoredAPIKey, bool) {
	return n.inner.ValidateKey(rawToken)
}

func (n *noRawKeyStore) GenerateKey(name, role string, agentName ...string) (string, *auth.StoredAPIKey, error) {
	return n.inner.GenerateKey(name, role, agentName...)
}

func (n *noRawKeyStore) RevokeKey(id string) error {
	return n.inner.RevokeKey(id)
}

func (n *noRawKeyStore) ListKeys() []*auth.KeyMetadata {
	orig := n.inner.ListKeys()
	out := make([]*auth.KeyMetadata, len(orig))
	for i, m := range orig {
		if m == nil {
			continue
		}
		cp := *m
		cp.RawKey = ""
		out[i] = &cp
	}
	return out
}

func (n *noRawKeyStore) GetKey(id string) (*auth.KeyMetadata, error) {
	m, err := n.inner.GetKey(id)
	if err != nil || m == nil {
		return m, err
	}
	cp := *m
	cp.RawKey = ""
	return &cp, nil
}

func (n *noRawKeyStore) Load() error       { return n.inner.Load() }
func (n *noRawKeyStore) Save() error       { return n.inner.Save() }
func (n *noRawKeyStore) FlushDirty() error { return n.inner.FlushDirty() }

func newNonLoopbackAdminServer(t *testing.T, ks auth.KeyStore) *AdminServer {
	t.Helper()
	cfg := &config.Config{AdminHost: "0.0.0.0", AdminPort: 19415}
	return NewAdminServer(AdminDependencies{
		Config:   cfg,
		KeyStore: ks,
	})
}

func TestAdminSessionSigning_RejectsOfflineForgedCookie(t *testing.T) {
	home := t.TempDir()
	keysPath := filepath.Join(home, "keys", "api_keys.json")
	ks, err := auth.NewFileKeyStore(keysPath)
	if err != nil {
		t.Fatalf("NewFileKeyStore: %v", err)
	}
	if _, _, err := ks.GenerateKey("bootstrap-admin", auth.DefaultAdminRole, "*"); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	rawJSON, err := os.ReadFile(keysPath)
	if err != nil {
		t.Fatalf("read api_keys.json: %v", err)
	}
	var payload struct {
		APIKeys []struct {
			ID   string `json:"id"`
			Salt string `json:"salt"`
			Hash string `json:"hash"`
			Role string `json:"role"`
		} `json:"api_keys"`
	}
	if err := json.Unmarshal(rawJSON, &payload); err != nil {
		t.Fatalf("unmarshal api_keys.json: %v", err)
	}
	if len(payload.APIKeys) != 1 {
		t.Fatalf("expected 1 key record, got %d", len(payload.APIKeys))
	}
	rec := payload.APIKeys[0]

	// Forge cookie using the legacy disk-only derivation formula.
	forgedSecret := sha256.Sum256([]byte("faw-admin-session-key:" + rec.ID + ":" + rec.Salt + ":" + rec.Hash))
	expHex := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 16)
	cookiePayload := expHex + "." + rec.ID
	mac := hmac.New(sha256.New, forgedSecret[:])
	_, _ = mac.Write([]byte(cookiePayload))
	forgedCookie := cookiePayload + "." + hex.EncodeToString(mac.Sum(nil))

	srv := newNonLoopbackAdminServer(t, ks)
	req := httptest.NewRequest(http.MethodGet, "/admin/status", nil)
	req.AddCookie(&http.Cookie{Name: adminSessionCookieName, Value: forgedCookie})
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected forged offline cookie to be rejected with 401, got %d", rr.Code)
	}
}

func TestAdminSessionSigning_RestartAndRotationInvalidateCookie(t *testing.T) {
	home := t.TempDir()
	keysPath := filepath.Join(home, "keys", "api_keys.json")
	ks, err := auth.NewFileKeyStore(keysPath)
	if err != nil {
		t.Fatalf("NewFileKeyStore: %v", err)
	}
	_, adminRec, err := ks.GenerateKey("bootstrap-admin", auth.DefaultAdminRole, "*")
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	srv1 := newNonLoopbackAdminServer(t, ks)
	cookieVal, ok := srv1.signAdminSessionCookieValue(adminRec.ID)
	if !ok || cookieVal == "" {
		t.Fatal("expected signAdminSessionCookieValue to succeed")
	}

	t.Run("valid cookie accepted by issuing server", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/admin/status", nil)
		req.AddCookie(&http.Cookie{Name: adminSessionCookieName, Value: cookieVal})
		rr := httptest.NewRecorder()
		srv1.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200 on issuing server, got %d", rr.Code)
		}
	})

	t.Run("recreated server invalidates cookie", func(t *testing.T) {
		srv2 := newNonLoopbackAdminServer(t, ks)
		req := httptest.NewRequest(http.MethodGet, "/admin/status", nil)
		req.AddCookie(&http.Cookie{Name: adminSessionCookieName, Value: cookieVal})
		rr := httptest.NewRecorder()
		srv2.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 after server restart, got %d", rr.Code)
		}
	})

	t.Run("CLI key rotation invalidates live cookie without restart", func(t *testing.T) {
		cliKS, err := auth.NewFileKeyStore(keysPath)
		if err != nil {
			t.Fatalf("NewFileKeyStore (cli): %v", err)
		}
		if _, _, err := cliKS.RotateAdminKey("bootstrap-admin"); err != nil {
			t.Fatalf("RotateAdminKey: %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "/admin/status", nil)
		req.AddCookie(&http.Cookie{Name: adminSessionCookieName, Value: cookieVal})
		rr := httptest.NewRecorder()
		srv1.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 after Admin key rotation, got %d", rr.Code)
		}
	})
}

func TestAdminSessionSigning_NonFileKeyStoreFallbackWithoutRawKey(t *testing.T) {
	memKS := auth.NewMemoryKeyStore()
	_, adminRec, err := memKS.GenerateKey("bootstrap-admin", auth.DefaultAdminRole, "*")
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	wrapped := &noRawKeyStore{inner: memKS}
	srv := newNonLoopbackAdminServer(t, wrapped)

	cookieVal, ok := srv.signAdminSessionCookieValue(adminRec.ID)
	if !ok || cookieVal == "" {
		t.Fatal("expected fallback signing to succeed when RawKey is empty")
	}

	req := httptest.NewRequest(http.MethodGet, "/admin/status", nil)
	req.AddCookie(&http.Cookie{Name: adminSessionCookieName, Value: cookieVal})
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid fallback cookie without RawKey, got %d", rr.Code)
	}
}

func TestAdminSessionSigning_RejectsCrossActorIDSubstitution(t *testing.T) {
	home := t.TempDir()
	keysPath := filepath.Join(home, "keys", "api_keys.json")
	ks, err := auth.NewFileKeyStore(keysPath)
	if err != nil {
		t.Fatalf("NewFileKeyStore: %v", err)
	}
	_, recA, err := ks.GenerateKey("admin-a", auth.DefaultAdminRole, "*")
	if err != nil {
		t.Fatalf("GenerateKey(admin-a): %v", err)
	}
	_, recB, err := ks.GenerateKey("admin-b", auth.DefaultAdminRole, "*")
	if err != nil {
		t.Fatalf("GenerateKey(admin-b): %v", err)
	}

	srv := newNonLoopbackAdminServer(t, ks)
	secretA, ok := srv.deriveAdminSessionSecretForActor(recA.ID)
	if !ok {
		t.Fatal("expected secret for admin-a")
	}

	// Sign a 3-part cookie claiming actorID=recB.ID using admin-a's derived secret.
	expHex := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 16)
	payload := expHex + "." + recB.ID
	mac := hmac.New(sha256.New, secretA)
	_, _ = mac.Write([]byte(payload))
	spoofedCookie := payload + "." + hex.EncodeToString(mac.Sum(nil))

	req := httptest.NewRequest(http.MethodGet, "/admin/status", nil)
	req.AddCookie(&http.Cookie{Name: adminSessionCookieName, Value: spoofedCookie})
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for cross-actor cookie substitution, got %d", rr.Code)
	}
}
