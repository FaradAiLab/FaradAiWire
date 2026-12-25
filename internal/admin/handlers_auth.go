package admin

import (
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/auth"
	"github.com/FaradAiLab/FaradAiWire/internal/metrics"
)

const (
	adminSessionCookieName = "faw_admin_session"
	adminSessionTTL        = 24 * time.Hour
	maxTrackedLoginIPs     = 2048
)

// AdminSessionRequest is the JSON payload for POST /admin/auth/session.
// Accepts both "api_key" (canonical API contract) and "token" (Web UI login form).
type AdminSessionRequest struct {
	APIKey string `json:"api_key"`
	Token  string `json:"token"`
}

type loginAttemptState struct {
	failures      int
	lockedUntil   time.Time
	lastSeen      time.Time
	lockoutLogged bool
}

type adminLoginLimiter struct {
	mu       sync.Mutex
	attempts map[string]*loginAttemptState
}

func newAdminLoginLimiter() *adminLoginLimiter {
	return &adminLoginLimiter{
		attempts: make(map[string]*loginAttemptState),
	}
}

func (l *adminLoginLimiter) isLocked(ip string, now time.Time) bool {
	locked, _, _ := l.checkLock(ip, now)
	return locked
}

// checkLock reports whether ip is currently locked out, the remaining wait time in seconds
// (rounded up and clamped to >= 1), and whether this lockout window still needs its single
// security audit log emission.
func (l *adminLoginLimiter) checkLock(ip string, now time.Time) (locked bool, retryAfterSec int, emitAudit bool) {
	if l == nil || ip == "" {
		return false, 0, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	st, ok := l.attempts[ip]
	if !ok || st == nil {
		return false, 0, false
	}
	if !st.lockedUntil.IsZero() {
		if now.Before(st.lockedUntil) {
			rem := int(math.Ceil(st.lockedUntil.Sub(now).Seconds()))
			if rem < 1 {
				rem = 1
			}
			if !st.lockoutLogged {
				st.lockoutLogged = true
				emitAudit = true
			}
			return true, rem, emitAudit
		}
		delete(l.attempts, ip)
	}
	return false, 0, false
}

func (l *adminLoginLimiter) evictLocked(now time.Time) {
	for k, v := range l.attempts {
		if v == nil || (!v.lockedUntil.IsZero() && !now.Before(v.lockedUntil)) || (v.lockedUntil.IsZero() && now.Sub(v.lastSeen) > time.Hour) {
			delete(l.attempts, k)
		}
	}
	if len(l.attempts) < maxTrackedLoginIPs {
		return
	}
	// Evict the oldest unlocked entry first so active brute-force lockouts cannot be cleared by IP flooding.
	var oldestUnlockedKey string
	var oldestUnlockedTime time.Time
	for k, v := range l.attempts {
		if v != nil && (v.lockedUntil.IsZero() || !now.Before(v.lockedUntil)) {
			if oldestUnlockedKey == "" || v.lastSeen.Before(oldestUnlockedTime) {
				oldestUnlockedKey = k
				oldestUnlockedTime = v.lastSeen
			}
		}
	}
	if oldestUnlockedKey != "" {
		delete(l.attempts, oldestUnlockedKey)
		return
	}
	// Every tracked slot holds an active lockout; evict only the earliest-expiring lockout.
	var soonestKey string
	var soonestExpiry time.Time
	for k, v := range l.attempts {
		if v != nil && (soonestKey == "" || v.lockedUntil.Before(soonestExpiry)) {
			soonestKey = k
			soonestExpiry = v.lockedUntil
		}
	}
	if soonestKey != "" {
		delete(l.attempts, soonestKey)
	}
}

func (l *adminLoginLimiter) recordFailure(ip string, now time.Time, maxAttempts int, lockoutSec int) {
	if l == nil || ip == "" {
		return
	}
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	if lockoutSec <= 0 {
		lockoutSec = 900
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	st, ok := l.attempts[ip]
	if !ok && len(l.attempts) >= maxTrackedLoginIPs {
		l.evictLocked(now)
	}
	if !ok || st == nil {
		st = &loginAttemptState{}
		l.attempts[ip] = st
	} else if !st.lockedUntil.IsZero() && !now.Before(st.lockedUntil) {
		st.failures = 0
		st.lockedUntil = time.Time{}
		st.lockoutLogged = false
	}
	st.failures++
	st.lastSeen = now
	if st.failures >= maxAttempts {
		st.lockedUntil = now.Add(time.Duration(lockoutSec) * time.Second)
	}
}

func (l *adminLoginLimiter) reset(ip string) {
	if l == nil || ip == "" {
		return
	}
	l.mu.Lock()
	delete(l.attempts, ip)
	l.mu.Unlock()
}

func (a *AdminServer) isAdminAuthRequired() bool {
	cfg := a.Config()
	if cfg == nil {
		return false
	}
	return !isLoopbackHost(cfg.GetAdminHost()) || cfg.ShouldRequireAdminAuthOnLoopback()
}

func (a *AdminServer) hasActiveAdminCredential() bool {
	if a.keyStore == nil {
		return false
	}
	for _, k := range a.keyStore.ListKeys() {
		if k != nil && !k.Revoked && auth.IsAdminRole(k.Role) {
			return true
		}
	}
	return false
}

func (a *AdminServer) validateAdminStartCredentials(adminHost string) error {
	authRequired := !isLoopbackHost(adminHost) || (a.Config() != nil && a.Config().ShouldRequireAdminAuthOnLoopback())
	if authRequired && !a.hasActiveAdminCredential() {
		return &adminStartCredentialError{adminHost: adminHost, loopbackOptIn: isLoopbackHost(adminHost)}
	}
	return nil
}

type adminStartCredentialError struct {
	adminHost     string
	loopbackOptIn bool
}

func (e *adminStartCredentialError) Error() string {
	if e.loopbackOptIn {
		return "refusing to start Admin Server on loopback host \"" + e.adminHost + "\" with require_admin_auth_on_loopback=true without an active Admin key in KeyStore configured (run 'faradaiwire token' to inspect or provision)"
	}
	return "refusing to bind Admin Server to non-loopback host \"" + e.adminHost + "\" without an active Admin key in KeyStore configured (run 'faradaiwire token' to inspect or provision)"
}

// validateAdminCredential verifies an incoming bearer or login credential against KeyStore
// using a fresh disk check so external CLI rotations take effect immediately.
func (a *AdminServer) validateAdminCredential(rawToken string) (valid bool, isAdmin bool, actorID string) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" || a.keyStore == nil {
		return false, false, ""
	}
	var (
		rec *auth.StoredAPIKey
		ok  bool
	)
	if freshValidator, hasFresh := a.keyStore.(interface {
		ValidateKeyFresh(rawToken string, recordUsage bool) (*auth.StoredAPIKey, bool)
	}); hasFresh {
		rec, ok = freshValidator.ValidateKeyFresh(rawToken, false)
	} else {
		rec, ok = a.keyStore.ValidateKey(rawToken)
	}
	if ok && rec != nil && !rec.Revoked {
		return true, auth.IsAdminRole(rec.Role), rec.ID
	}
	return false, false, ""
}

func (a *AdminServer) initSessionSigningKey() {
	a.sessionKeyOnce.Do(func() {
		if _, err := rand.Read(a.sessionSigningKey[:]); err != nil {
			panic("admin: failed to generate ephemeral session signing key: " + err.Error())
		}
	})
}

func (a *AdminServer) getSessionSigningKey() []byte {
	a.initSessionSigningKey()
	return a.sessionSigningKey[:]
}

func (a *AdminServer) deriveAdminSessionSecretForRecord(rec *auth.StoredAPIKey) []byte {
	h := sha256.New()
	_, _ = h.Write(a.getSessionSigningKey())
	_, _ = h.Write([]byte(":faw-admin-session-key:" + rec.ID + ":" + rec.Salt + ":" + rec.Hash))
	return h.Sum(nil)
}

func (a *AdminServer) deriveAdminSessionSecretForMeta(meta *auth.KeyMetadata) []byte {
	h := sha256.New()
	_, _ = h.Write(a.getSessionSigningKey())
	_, _ = h.Write([]byte(":faw-admin-session-mem:" + meta.ID + ":" + meta.Role))
	return h.Sum(nil)
}

type adminSessionSecret struct {
	actorID string
	secret  []byte
}

func (a *AdminServer) deriveAdminSessionSecretEntries() []adminSessionSecret {
	var entries []adminSessionSecret
	if a.keyStore != nil {
		if provider, ok := a.keyStore.(interface{ ActiveAdminCredentials() []*auth.StoredAPIKey }); ok {
			for _, rec := range provider.ActiveAdminCredentials() {
				if rec != nil && !rec.Revoked && auth.IsAdminRole(rec.Role) {
					entries = append(entries, adminSessionSecret{
						actorID: rec.ID,
						secret:  a.deriveAdminSessionSecretForRecord(rec),
					})
				}
			}
		} else {
			for _, meta := range a.keyStore.ListKeys() {
				if meta != nil && !meta.Revoked && auth.IsAdminRole(meta.Role) {
					entries = append(entries, adminSessionSecret{
						actorID: meta.ID,
						secret:  a.deriveAdminSessionSecretForMeta(meta),
					})
				}
			}
		}
	}
	return entries
}

func (a *AdminServer) deriveAdminSessionSecrets() [][]byte {
	entries := a.deriveAdminSessionSecretEntries()
	secrets := make([][]byte, len(entries))
	for i, e := range entries {
		secrets[i] = e.secret
	}
	return secrets
}

func (a *AdminServer) deriveAdminSessionSecretForActor(actorID string) ([]byte, bool) {
	if a.keyStore == nil {
		return nil, false
	}
	if provider, ok := a.keyStore.(interface{ ActiveAdminCredentials() []*auth.StoredAPIKey }); ok {
		var fallback []byte
		for _, rec := range provider.ActiveAdminCredentials() {
			if rec == nil || rec.Revoked || !auth.IsAdminRole(rec.Role) {
				continue
			}
			sec := a.deriveAdminSessionSecretForRecord(rec)
			if rec.ID == actorID {
				return sec, true
			}
			if fallback == nil {
				fallback = sec
			}
		}
		if fallback != nil {
			return fallback, true
		}
		return nil, false
	}
	var fallback []byte
	for _, meta := range a.keyStore.ListKeys() {
		if meta == nil || meta.Revoked || !auth.IsAdminRole(meta.Role) {
			continue
		}
		sec := a.deriveAdminSessionSecretForMeta(meta)
		if meta.ID == actorID {
			return sec, true
		}
		if fallback == nil {
			fallback = sec
		}
	}
	if fallback != nil {
		return fallback, true
	}
	return nil, false
}

func (a *AdminServer) signAdminSessionCookieValue(actorID string) (string, bool) {
	actorID = strings.TrimSpace(actorID)
	secret, ok := a.deriveAdminSessionSecretForActor(actorID)
	if !ok {
		return "", false
	}
	if actorID == "" {
		actorID = "admin"
	}
	expHex := strconv.FormatInt(time.Now().Add(adminSessionTTL).Unix(), 16)
	payload := expHex + "." + actorID
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(payload))
	sigHex := hex.EncodeToString(mac.Sum(nil))
	return payload + "." + sigHex, true
}

func (a *AdminServer) extractValidAdminSessionCookie(r *http.Request) (string, bool) {
	if r == nil {
		return "", false
	}
	cookie, err := r.Cookie(adminSessionCookieName)
	if err != nil {
		return "", false
	}
	raw := strings.TrimSpace(cookie.Value)
	if raw == "" {
		return "", false
	}
	firstDot := strings.IndexByte(raw, '.')
	lastDot := strings.LastIndexByte(raw, '.')
	if firstDot <= 0 || lastDot <= 0 || lastDot >= len(raw)-1 {
		return "", false
	}
	expHex := raw[:firstDot]
	sigHex := raw[lastDot+1:]
	if sigHex == "" {
		return "", false
	}
	expUnix, parseErr := strconv.ParseInt(expHex, 16, 64)
	if parseErr != nil || expUnix <= time.Now().Unix() {
		return "", false
	}
	sigBytes, hexErr := hex.DecodeString(sigHex)
	if hexErr != nil || len(sigBytes) != sha256.Size {
		return "", false
	}

	var payload, actorID string
	if firstDot == lastDot {
		// Backward-compatible legacy 2-part cookie: expHex.sigHex
		payload = expHex
		actorID = "legacy:session"
	} else {
		actorID = raw[firstDot+1 : lastDot]
		if actorID == "" {
			return "", false
		}
		payload = raw[:lastDot]
	}

	for _, entry := range a.deriveAdminSessionSecretEntries() {
		if firstDot != lastDot && entry.actorID != actorID && !(entry.actorID == "" && actorID == "admin") {
			continue
		}
		mac := hmac.New(sha256.New, entry.secret)
		_, _ = mac.Write([]byte(payload))
		if hmac.Equal(sigBytes, mac.Sum(nil)) {
			return actorID, true
		}
	}
	return "", false
}

func (a *AdminServer) isValidAdminSessionCookie(r *http.Request) bool {
	_, ok := a.extractValidAdminSessionCookie(r)
	return ok
}

func isHTTPSRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

func setAdminSessionCookie(w http.ResponseWriter, r *http.Request, val string) {
	http.SetCookie(w, &http.Cookie{
		Name:     adminSessionCookieName,
		Value:    val,
		Path:     "/",
		MaxAge:   int(adminSessionTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isHTTPSRequest(r),
	})
}

func clearAdminSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     adminSessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isHTTPSRequest(r),
	})
}

func clientIPFromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	if host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr)); err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func writeAdminLockoutError(w http.ResponseWriter, retryAfterSec int) {
	if retryAfterSec < 1 {
		retryAfterSec = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(retryAfterSec))
	writeError(w, http.StatusTooManyRequests, "TOO_MANY_ATTEMPTS", fmt.Sprintf("Too many failed authentication attempts; try again in %d seconds.", retryAfterSec))
}

func (a *AdminServer) authenticateAndSetSessionCookie(w http.ResponseWriter, r *http.Request, rawCredential, flow string, jsonUnauthorized bool) bool {
	clientIP := clientIPFromRequest(r)
	now := time.Now()
	if locked, retryAfterSec, emitAudit := a.loginLimiter.checkLock(clientIP, now); locked {
		// Warn once per lockout window; repeat blocked attempts log at Debug to avoid log floods.
		lockLevel := slog.LevelDebug
		if emitAudit {
			lockLevel = slog.LevelWarn
		}
		slog.Log(r.Context(), lockLevel, "Admin login blocked by rate limiter lockout",
			slog.String("flow", flow),
			slog.String("client_ip", clientIP),
			slog.String("reason", "TOO_MANY_ATTEMPTS"),
			slog.Int("retry_after_sec", retryAfterSec),
		)
		if emitAudit {
			a.logSecurityAuditAs(r, "anonymous", "unknown", "admin_auth_lockout", flow, "admin_auth", r.URL.Path, "locked", "too_many_failed_attempts", nil)
		}
		metrics.Default().IncAuthFailure("admin", "too_many_attempts")
		writeAdminLockoutError(w, retryAfterSec)
		return false
	}

	valid, isAdmin, actorID := a.validateAdminCredential(rawCredential)
	if !valid {
		rlCfg := a.Config().GetHTTPRateLimitConfig()
		if a.loginLimiter != nil {
			a.loginLimiter.recordFailure(clientIP, now, rlCfg.LoginMaxAttempts, rlCfg.LoginLockoutSec)
		}
		slog.WarnContext(r.Context(), "Rejected invalid Admin Console credential",
			slog.String("flow", flow),
			slog.String("client_ip", clientIP),
			slog.String("reason", "INVALID_CREDENTIALS"),
		)
		a.logSecurityAuditAs(r, "anonymous", "unknown", "admin_auth_failed", flow, "admin_auth", r.URL.Path, "denied", "invalid_credentials", nil)
		metrics.Default().IncAuthFailure("admin", "invalid_credentials")
		if jsonUnauthorized {
			writeError(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid API key")
		} else {
			http.Error(w, "Unauthorized: invalid bootstrap token", http.StatusUnauthorized)
		}
		return false
	}
	if !isAdmin {
		slog.WarnContext(r.Context(), "Rejected non-Admin API key on Admin login",
			slog.String("flow", flow),
			slog.String("client_ip", clientIP),
			slog.String("reason", "ADMIN_ROLE_REQUIRED"),
		)
		a.logSecurityAuditAs(r, actorID, "non_admin", "admin_auth_forbidden", flow, "admin_auth", r.URL.Path, "denied", "admin_role_required", nil)
		metrics.Default().IncAuthFailure("admin", "admin_role_required")
		writeError(w, http.StatusForbidden, "ADMIN_ROLE_REQUIRED", "Forbidden: admin role required; scoped agent keys are restricted to ingress")
		return false
	}

	if a.loginLimiter != nil {
		a.loginLimiter.reset(clientIP)
	}
	cookieVal, ok := a.signAdminSessionCookieValue(actorID)
	if !ok {
		writeError(w, http.StatusInternalServerError, "SESSION_SIGN_FAILED", "Failed to initialize admin session")
		return false
	}
	setAdminSessionCookie(w, r, cookieVal)
	a.logSecurityAuditAs(r, actorID, "admin", "admin_auth_success", flow, "admin_auth", r.URL.Path, "allowed", "session_established", nil)
	return true
}

// handleAdminSessionCreate exchanges a valid Admin API key for an HttpOnly session cookie (POST /admin/auth/session).
func (a *AdminServer) handleAdminSessionCreate(w http.ResponseWriter, r *http.Request) {
	var req AdminSessionRequest
	if err := decodeJSON(w, r, maxSmallAdminBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid request body: "+err.Error())
		return
	}

	rawCredential := cmp.Or(strings.TrimSpace(req.APIKey), strings.TrimSpace(req.Token))
	if !a.authenticateAndSetSessionCookie(w, r, rawCredential, "session_api", true) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":        "authenticated",
		"authenticated": true,
	})
}

// handleAdminSessionLogout clears the active Admin session cookie (POST /admin/auth/logout).
func (a *AdminServer) handleAdminSessionLogout(w http.ResponseWriter, r *http.Request) {
	actorID := "anonymous"
	if id, ok := a.extractValidAdminSessionCookie(r); ok && id != "" {
		actorID = id
	} else if !a.isAdminAuthRequired() {
		actorID = "local-operator"
	}
	a.logSecurityAuditAs(r, actorID, "admin", "admin_auth_logout", "logout", "admin_auth", r.URL.Path, "allowed", "session_cleared", nil)
	clearAdminSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":        "logged_out",
		"authenticated": false,
	})
}

func isExactSameHostOrigin(origin string, reqHost string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	reqHostname, reqPort, err := net.SplitHostPort(reqHost)
	if err != nil {
		reqHostname = reqHost
	}
	return strings.EqualFold(strings.TrimSpace(reqHostname), strings.TrimSpace(u.Hostname())) && reqPort == u.Port()
}
