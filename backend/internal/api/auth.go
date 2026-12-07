// SPDX-License-Identifier: MPL-2.0

package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"os/exec"
	"runtime"
	"strings"
	"time"

	authservice "github.com/CRACKRAMMER/PrismRay/backend/internal/auth"
	"github.com/gorilla/websocket"
)

const sessionCookie = "prismray_session"

func clientIPFromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func (s *Server) desktopTrusted(r *http.Request) bool {
	return s.token != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+s.token)) == 1
}

// desktopTrustedRequest validates the local IPC bearer token from Authorization header,
// or from the ?token= query parameter strictly on browser WebSocket telemetry endpoints.
func (s *Server) desktopTrustedRequest(r *http.Request) bool {
	if s.token == "" {
		return false
	}
	token := r.Header.Get("Authorization")
	if token == "" && (r.URL.Path == "/api/logs" || r.URL.Path == "/api/traffic" || r.URL.Path == "/api/connections") {
		token = "Bearer " + r.URL.Query().Get("token")
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte("Bearer "+s.token)) == 1
}

func (s *Server) requestAuthenticatedWithActivity(r *http.Request, countActivity bool) bool {
	if s.desktopTrustedRequest(r) {
		if s.auth != nil && s.auth.UILocked() {
			return false
		}
		if s.auth != nil && countActivity {
			_ = s.auth.TouchActivity("", true)
		}
		return true
	}
	if s.auth == nil {
		return true
	}
	cookie, err := r.Cookie(sessionCookie)
	return err == nil && s.auth.ValidWithActivity(cookie.Value, countActivity)
}

func (s *Server) requestAuthenticated(r *http.Request) bool {
	return s.requestAuthenticatedWithActivity(r, false)
}

func (s *Server) wsAuthActive(r *http.Request) bool {
	if s.auth == nil {
		return s.token == "" || s.desktopTrustedRequest(r)
	}
	initialized, unlocked := s.auth.Status()
	if !initialized || !unlocked || s.auth.UILocked() {
		return false
	}
	return s.requestAuthenticatedWithActivity(r, false)
}

func (s *Server) wsRevocationSignal() <-chan struct{} {
	if s.auth == nil {
		return nil
	}
	return s.auth.RevocationSignal()
}

func closeWebSocketUnauthorized(c *websocket.Conn) {
	_ = c.WriteControl(
		websocket.CloseMessage,
		websocket.FormatCloseMessage(4401, "session locked"),
		time.Now().Add(2*time.Second),
	)
}

func (s *Server) effectiveProxyRunning() bool {
	if !s.ensureOrchestrator().Status().Running {
		return false
	}
	if s.isAndroidPowerMode() {
		// On Android, traffic is only proxied when the OS VpnService tunnel is actually active.
		return s.ensureAndroidVPN().Status().Active
	}
	return true
}

func (s *Server) effectiveTailscaleRunning() bool {
	if !s.effectiveProxyRunning() {
		return false
	}
	cfg, err := s.tailscaleConfig(false)
	if err != nil || !cfg.Enabled {
		return false
	}
	st := s.tailscaleRuntimeStatus(cfg, s.tailscaleStateExists())
	return st.State == "connected" || st.State == "connecting"
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	mode := s.mode
	if mode == "" {
		if s.auth != nil {
			mode = s.auth.Mode()
		} else if s.desktop {
			mode = "desktop"
		} else {
			mode = "web"
		}
	}
	if s.auth == nil {
		pol := authservice.DefaultSessionPolicy()
		json.NewEncoder(w).Encode(map[string]any{
			"mode":                         mode,
			"app_version":                  AppVersion,
			"initialized":                  true,
			"unlocked":                     true,
			"ui_locked":                    false,
			"authentication":               false,
			"authenticated":                true,
			"password_lock_enabled":        false,
			"biometric_enabled":            false,
			"proxy_running":                s.effectiveProxyRunning(),
			"tailscale_running":            s.effectiveTailscaleRunning(),
			"idle_lock_minutes":            pol.IdleLockMinutes,
			"auto_start_proxy_when_locked": pol.AutoStartProxyWhenLocked,
			"biometric_auto_prompt":        pol.BiometricAutoPrompt,
			"appliance_supported":          false,
			"appliance_autounlock_enabled": false,
		})
		return
	}
	initialized, unlocked := s.auth.Status()
	uiLocked := s.auth.UILocked()
	authenticated := initialized && s.requestAuthenticatedWithActivity(r, false)
	passwordLocked := s.auth.PasswordLocked()
	biometricEnabled := s.auth.BiometricEnabled()
	pol := s.auth.SessionPolicy()
	isLocalIPC := s.token != ""
	payload := map[string]any{
		"mode":                         mode,
		"initialized":                  initialized,
		"unlocked":                     unlocked && authenticated && !uiLocked,
		"ui_locked":                    uiLocked,
		"authentication":               true,
		"authenticated":                authenticated,
		"password_lock_enabled":        passwordLocked,
		"bootstrap_token_required":     !s.desktop && !initialized,
		"auto_start_proxy_when_locked": pol.AutoStartProxyWhenLocked,
		"proxy_running":                s.effectiveProxyRunning(),
		"tailscale_running":            s.effectiveTailscaleRunning(),
	}
	if isLocalIPC || authenticated {
		payload["biometric_enabled"] = biometricEnabled
		payload["biometric_auto_prompt"] = pol.BiometricAutoPrompt
	}
	if authenticated {
		payload["app_version"] = AppVersion
		payload["vault_unlocked"] = unlocked
		payload["idle_lock_minutes"] = pol.IdleLockMinutes
		payload["appliance_supported"] = s.auth.ApplianceSupported()
		payload["appliance_autounlock_enabled"] = s.auth.ApplianceAutoUnlockEnabled()
	}
	json.NewEncoder(w).Encode(payload)
}

func (s *Server) handleAuthInitialize(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil {
		http.Error(w, "authentication unavailable", http.StatusNotImplemented)
		return
	}
	var req struct {
		Password       string `json:"password"`
		BootstrapToken string `json:"bootstrap_token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.auth.Initialize(req.Password, strings.TrimSpace(req.BootstrapToken), s.desktopTrusted(r)); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	token, err := s.auth.LoginFrom(req.Password, clientIPFromRequest(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	setSessionCookie(w, r, token)
	s.maybeSeedCommonRules()
	json.NewEncoder(w).Encode(map[string]bool{"initialized": true, "unlocked": true})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil {
		http.Error(w, "authentication unavailable", http.StatusNotImplemented)
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	token, err := s.auth.LoginFrom(req.Password, clientIPFromRequest(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	setSessionCookie(w, r, token)
	s.maybeSeedCommonRules()
	go s.RestoreLastSession(s.lifecycleCtx())
	json.NewEncoder(w).Encode(map[string]bool{"unlocked": true})
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/api",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int((12 * time.Hour).Seconds()),
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if s.auth != nil {
		if cookie, err := r.Cookie(sessionCookie); err == nil {
			// Web mode: revoke browser session without locking the vault or interrupting active proxies.
			s.auth.Logout(cookie.Value)
		} else if s.desktopTrusted(r) && s.auth.PasswordLocked() {
			// Desktop/Android mode: lock UI session immediately (hiding nodes/subscriptions) while keeping proxy running.
			_ = s.auth.LockSession()
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Path:     "/api",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAuthLock(w http.ResponseWriter, _ *http.Request) {
	if s.auth != nil {
		if err := s.auth.TryLock(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleAuthLockSession locks the UI/Web session without stopping active proxy processes or locking background health/TPROXY.
func (s *Server) handleAuthLockSession(w http.ResponseWriter, r *http.Request) {
	if s.auth != nil {
		if err := s.auth.LockSession(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Path:     "/api",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAuthActivity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.auth == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	tok := ""
	if cookie, err := r.Cookie(sessionCookie); err == nil {
		tok = cookie.Value
	}
	if !s.auth.TouchActivity(tok, s.desktopTrusted(r)) {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSessionPolicy(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil {
		pol := authservice.DefaultSessionPolicy()
		writeJSON(w, http.StatusOK, pol)
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{
			"idle_lock_minutes":            s.auth.SessionPolicy().IdleLockMinutes,
			"auto_start_proxy_when_locked": s.auth.SessionPolicy().AutoStartProxyWhenLocked,
			"biometric_auto_prompt":        s.auth.SessionPolicy().BiometricAutoPrompt,
			"appliance_supported":          s.auth.ApplianceSupported(),
			"appliance_autounlock_enabled": s.auth.ApplianceAutoUnlockEnabled(),
		})
		return
	}
	if r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		IdleLockMinutes          *int   `json:"idle_lock_minutes"`
		AutoStartProxyWhenLocked *bool  `json:"auto_start_proxy_when_locked"`
		BiometricAutoPrompt      *bool  `json:"biometric_auto_prompt"`
		CurrentPassword          string `json:"current_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	pol := s.auth.SessionPolicy()
	if req.IdleLockMinutes != nil {
		v := *req.IdleLockMinutes
		if v != 0 && v != 5 && v != 15 && v != 30 && v != 60 {
			http.Error(w, "空闲自动上锁时长仅支持：关闭(0)、5、15、30 或 60 分钟", http.StatusBadRequest)
			return
		}
		if v > 0 && !s.auth.PasswordLocked() {
			http.Error(w, "请先启用启动密码锁，再配置空闲自动上锁", http.StatusBadRequest)
			return
		}
		pol.IdleLockMinutes = v
	}
	if req.BiometricAutoPrompt != nil {
		pol.BiometricAutoPrompt = *req.BiometricAutoPrompt
	}
	if req.AutoStartProxyWhenLocked != nil {
		wantAuto := *req.AutoStartProxyWhenLocked
		if s.auth.ApplianceSupported() {
			if wantAuto != s.auth.ApplianceAutoUnlockEnabled() {
				if err := s.auth.SetApplianceAutoUnlockFrom(wantAuto, req.CurrentPassword, clientIPFromRequest(r)); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
			}
		}
		pol.AutoStartProxyWhenLocked = wantAuto
	}
	if err := s.auth.SetSessionPolicy(pol); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	updated := s.auth.SessionPolicy()
	writeJSON(w, http.StatusOK, map[string]any{
		"idle_lock_minutes":            updated.IdleLockMinutes,
		"auto_start_proxy_when_locked": updated.AutoStartProxyWhenLocked,
		"biometric_auto_prompt":        updated.BiometricAutoPrompt,
		"appliance_supported":          s.auth.ApplianceSupported(),
		"appliance_autounlock_enabled": s.auth.ApplianceAutoUnlockEnabled(),
	})
}

func (s *Server) handleApplianceAutoUnlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.auth == nil || !s.auth.ApplianceSupported() {
		http.Error(w, "当前模式不支持路由器无人值守开机自启", http.StatusBadRequest)
		return
	}
	var req struct {
		Enabled         bool   `json:"enabled"`
		CurrentPassword string `json:"current_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.auth.SetApplianceAutoUnlockFrom(req.Enabled, req.CurrentPassword, clientIPFromRequest(r)); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"appliance_autounlock_enabled": s.auth.ApplianceAutoUnlockEnabled(),
		"auto_start_proxy_when_locked": s.auth.SessionPolicy().AutoStartProxyWhenLocked,
	})
}

func (s *Server) handlePasswordLock(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil {
		http.Error(w, "authentication unavailable", http.StatusNotImplemented)
		return
	}
	var req struct {
		Enabled         bool   `json:"enabled"`
		Password        string `json:"password"`
		CurrentPassword string `json:"current_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.Enabled {
		if s.auth.PasswordLocked() {
			if err := s.auth.ChangePasswordFrom(req.CurrentPassword, req.Password, clientIPFromRequest(r)); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		} else if err := s.auth.EnablePasswordLock(req.Password); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if newToken, err := s.auth.IssueSession(); err == nil && newToken != "" {
			setSessionCookie(w, r, newToken)
		}
	} else {
		pw := req.Password
		if pw == "" {
			pw = req.CurrentPassword
		}
		if err := s.auth.DisablePasswordLockFrom(pw, clientIPFromRequest(r)); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	json.NewEncoder(w).Encode(map[string]any{
		"password_lock_enabled": s.auth.PasswordLocked(),
		"biometric_enabled":     s.auth.BiometricEnabled(),
	})
}

func (s *Server) handleBiometricConfig(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil {
		http.Error(w, "authentication unavailable", http.StatusNotImplemented)
		return
	}
	if s.token == "" || !s.desktopTrusted(r) {
		http.Error(w, "desktop trust required", http.StatusForbidden)
		return
	}
	var req struct {
		Enabled         bool   `json:"enabled"`
		CurrentPassword string `json:"current_password"`
		HardwareWrap    bool   `json:"hardware_wrap"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	useHardware := req.HardwareWrap || s.auth.Mode() == authservice.ModeAndroid || s.mode == authservice.ModeAndroid
	if useHardware {
		kekB64, err := s.auth.SetBiometricUnlockHardwareFrom(req.Enabled, req.CurrentPassword, clientIPFromRequest(r))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp := map[string]any{
			"password_lock_enabled": s.auth.PasswordLocked(),
			"biometric_enabled":     s.auth.BiometricEnabled(),
			"hardware_wrap":         true,
		}
		if kekB64 != "" {
			resp["biometric_kek"] = kekB64
		}
		json.NewEncoder(w).Encode(resp)
		return
	}
	if err := s.auth.SetBiometricUnlockFrom(req.Enabled, req.CurrentPassword, clientIPFromRequest(r)); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	json.NewEncoder(w).Encode(map[string]any{
		"password_lock_enabled": s.auth.PasswordLocked(),
		"biometric_enabled":     s.auth.BiometricEnabled(),
	})
}

func (s *Server) handleBiometricChallenge(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil {
		http.Error(w, "authentication unavailable", http.StatusNotImplemented)
		return
	}
	if s.token == "" || !s.desktopTrusted(r) {
		http.Error(w, "desktop trust required", http.StatusForbidden)
		return
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		http.Error(w, "failed to generate challenge", http.StatusInternalServerError)
		return
	}
	nonce := base64.RawURLEncoding.EncodeToString(raw)
	now := time.Now()
	s.bioMu.Lock()
	if s.bioChallenges == nil {
		s.bioChallenges = map[string]time.Time{}
	}
	for k, exp := range s.bioChallenges {
		if now.After(exp) {
			delete(s.bioChallenges, k)
		}
	}
	if len(s.bioChallenges) >= 32 {
		// Evict oldest/all when flooded.
		clear(s.bioChallenges)
	}
	s.bioChallenges[nonce] = now.Add(60 * time.Second)
	s.bioMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"challenge": nonce})
}

func (s *Server) verifyDesktopBiometricProof(challenge, signatureHex string) bool {
	challenge = strings.TrimSpace(challenge)
	signatureHex = strings.TrimSpace(signatureHex)
	if challenge == "" || signatureHex == "" {
		return false
	}
	s.bioMu.Lock()
	key := append([]byte(nil), s.bioHMACKey...)
	exp, exists := s.bioChallenges[challenge]
	delete(s.bioChallenges, challenge)
	s.bioMu.Unlock()
	if len(key) < 32 || !exists || time.Now().After(exp) {
		return false
	}
	sigBytes, err := hex.DecodeString(signatureHex)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(challenge))
	expected := mac.Sum(nil)
	return hmac.Equal(sigBytes, expected)
}

func (s *Server) handleBiometricUnlock(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil {
		http.Error(w, "authentication unavailable", http.StatusNotImplemented)
		return
	}
	// Strictly require the local Tauri desktop/android IPC token so remote/browser callers cannot invoke biometric unlock.
	if s.token == "" || !s.desktopTrusted(r) {
		http.Error(w, "desktop trust required", http.StatusForbidden)
		return
	}
	var req struct {
		BiometricKEK string `json:"biometric_kek"`
		Challenge    string `json:"challenge"`
		Signature    string `json:"signature"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req)
	}

	var token string
	var err error
	if s.auth.Mode() == authservice.ModeAndroid || s.mode == authservice.ModeAndroid || strings.TrimSpace(req.BiometricKEK) != "" {
		if strings.TrimSpace(req.BiometricKEK) == "" {
			http.Error(w, "hardware biometric key required", http.StatusUnauthorized)
			return
		}
		token, err = s.auth.UnlockWithBiometricKEK(strings.TrimSpace(req.BiometricKEK))
	} else {
		if !s.verifyDesktopBiometricProof(req.Challenge, req.Signature) {
			http.Error(w, "biometric challenge verification failed", http.StatusUnauthorized)
			return
		}
		token, err = s.auth.UnlockWithBiometric()
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	setSessionCookie(w, r, token)
	s.maybeSeedCommonRules()
	go s.RestoreLastSession(s.lifecycleCtx())
	json.NewEncoder(w).Encode(map[string]bool{"unlocked": true})
}

func (s *Server) handleSudoCache(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		if err := s.store.DeleteSetting("security.sudo_password"); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Password == "" {
		http.Error(w, "sudo password is required", http.StatusBadRequest)
		return
	}
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		pwBuf := make([]byte, len(req.Password)+1)
		copy(pwBuf, req.Password)
		pwBuf[len(req.Password)] = '\n'
		cmd := exec.CommandContext(ctx, "sudo", "-S", "-k", "-p", "", "-v")
		cmd.Stdin = bytes.NewReader(pwBuf)
		err := cmd.Run()
		for i := range pwBuf {
			pwBuf[i] = 0
		}
		if err != nil {
			http.Error(w, "sudo 密码验证失败", http.StatusUnauthorized)
			return
		}
	}
	if err := s.store.PutSecret("security.sudo_password", []byte(req.Password)); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	json.NewEncoder(w).Encode(map[string]bool{"cached": true})
}
