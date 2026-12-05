// SPDX-License-Identifier: MPL-2.0

package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/CRACKRAMMER/PrismRay/backend/internal/fileutil"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/keyring"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/storage"
)

const (
	recordKey        = "security.account"
	sessionPolicyKey = "security.session_policy"
)

const (
	ModeWeb     = "web"
	ModeDesktop = "desktop"
	ModeAndroid = "android"
)

const (
	defaultKDFMemory  = uint32(64 * 1024)
	defaultKDFTime    = uint32(3)
	defaultKDFThreads = uint8(2)

	lowMemKDFMemory  = uint32(16 * 1024)
	lowMemKDFTime    = uint32(4)
	lowMemKDFThreads = uint8(1)
)

// SessionPolicy controls idle session auto-locking, proxy-decoupled locking, and biometric auto-prompt.
type SessionPolicy struct {
	IdleLockMinutes          int  `json:"idle_lock_minutes"`
	AutoStartProxyWhenLocked bool `json:"auto_start_proxy_when_locked"`
	BiometricAutoPrompt      bool `json:"biometric_auto_prompt"`
}

// DefaultSessionPolicy returns the recommended session/lock policy for a given runtime mode.
func DefaultSessionPolicy() SessionPolicy {
	return SessionPolicy{
		IdleLockMinutes:          15,
		AutoStartProxyWhenLocked: true,
		BiometricAutoPrompt:      true,
	}
}

func defaultSessionPolicyForMode(mode string) SessionPolicy {
	pol := DefaultSessionPolicy()
	if mode == ModeDesktop || mode == ModeAndroid {
		// Preserve strict at-rest encryption by default when Startup Password Lock is enabled on Desktop/Android;
		// users can opt into AutoStartProxyWhenLocked in Security Settings, while active proxies NEVER stop on LockSession.
		pol.AutoStartProxyWhenLocked = false
	}
	return pol
}

// Normalize clamps SessionPolicy values to supported safe options.
func (p *SessionPolicy) Normalize() {
	switch p.IdleLockMinutes {
	case 0, 5, 15, 30, 60:
	default:
		if p.IdleLockMinutes < 0 {
			p.IdleLockMinutes = 0
		} else if p.IdleLockMinutes <= 10 {
			p.IdleLockMinutes = 5
		} else if p.IdleLockMinutes <= 22 {
			p.IdleLockMinutes = 15
		} else if p.IdleLockMinutes <= 45 {
			p.IdleLockMinutes = 30
		} else {
			p.IdleLockMinutes = 60
		}
	}
}

// IsLowMemoryHost reports whether the Linux host has < 768 MiB total RAM (e.g. 512 MiB OpenWrt routers).
func IsLowMemoryHost() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			if kb, err := strconv.ParseInt(fields[1], 10, 64); err == nil && kb > 0 {
				return kb < 768*1024
			}
		}
		break
	}
	return false
}

type record struct {
	Salt                string `json:"salt"`
	Verifier            string `json:"verifier"`
	KeyNonce            string `json:"key_nonce"`
	WrappedKey          string `json:"wrapped_key"`
	KDFMemory           uint32 `json:"kdf_memory,omitempty"`
	KDFTime             uint32 `json:"kdf_time,omitempty"`
	KDFThreads          uint8  `json:"kdf_threads,omitempty"`
	BiometricEnabled    bool   `json:"biometric_enabled,omitempty"`
	BiometricNonce      string `json:"biometric_nonce,omitempty"`
	BiometricWrappedKey string `json:"biometric_wrapped_key,omitempty"`
}

func (r record) kdfParams() (mem, iter uint32, threads uint8) {
	mem, iter, threads = r.KDFMemory, r.KDFTime, r.KDFThreads
	if mem == 0 {
		mem = defaultKDFMemory
	}
	if iter == 0 {
		iter = defaultKDFTime
	}
	if threads == 0 {
		threads = defaultKDFThreads
	}
	return mem, iter, threads
}

type session struct {
	expires    time.Time
	lastActive time.Time
}

type ipRateLimit struct {
	failures int
	retryAt  time.Time
	lastSeen time.Time
}

// Options configures adaptive authentication behavior per platform mode.
type Options struct {
	Mode                     string
	Keyring                  *keyring.Store
	BootstrapOverride        string
	RuntimeSingBoxConfigPath string
	ApplianceKeyPath         string
	LowMemory                *bool
}

// Manager handles Argon2id initialization/login for Web mode as well as
// hardware/OS keyring auto-unlock, idle session auto-lock, and optional startup password locking.
type Manager struct {
	mu                  sync.Mutex
	argonSem            chan struct{}
	lowMemory           bool
	mode                string
	store               *storage.Store
	keyring             *keyring.Store
	applianceKeyPath    string
	applianceAutoUnlock bool
	policy              SessionPolicy
	record              record
	recordGen           uint64
	dataKey             []byte
	ready               bool
	unlocked            bool
	uiLocked            bool
	desktopLastActive   time.Time
	passwordLocked      bool
	bootstrap           string
	sessions            map[string]session
	ipLimits            map[string]*ipRateLimit
	revokeCh            chan struct{}
}

// New constructs an authentication manager in strict Web mode.
func New(store *storage.Store, bootstrapOverride ...string) (*Manager, error) {
	override := ""
	if len(bootstrapOverride) > 0 {
		override = bootstrapOverride[0]
	}
	return NewWithOptions(store, Options{
		Mode:              ModeWeb,
		BootstrapOverride: override,
	})
}

// NewWithOptions constructs an adaptive authentication manager for Web, Desktop, or Android.
func NewWithOptions(store *storage.Store, opts Options) (*Manager, error) {
	mode := normalizeMode(opts.Mode)
	lowMem := IsLowMemoryHost()
	if opts.LowMemory != nil {
		lowMem = *opts.LowMemory
	}
	semCap := 2
	if lowMem {
		semCap = 1
	}
	policy := defaultSessionPolicyForMode(mode)
	if foundPol, polErr := store.GetSetting(sessionPolicyKey, &policy); polErr == nil && foundPol {
		policy.Normalize()
	}
	m := &Manager{
		argonSem:          make(chan struct{}, semCap),
		lowMemory:         lowMem,
		mode:              mode,
		store:             store,
		keyring:           opts.Keyring,
		applianceKeyPath:  strings.TrimSpace(opts.ApplianceKeyPath),
		policy:            policy,
		sessions:          map[string]session{},
		ipLimits:          map[string]*ipRateLimit{},
		revokeCh:          make(chan struct{}),
		desktopLastActive: time.Now(),
	}
	if mode == ModeAndroid && m.keyring != nil {
		// Remove any legacy plaintext Android biometric key file (.device.key.biometric);
		// Android biometric unlock now uses AndroidKeyStore hardware-wrapped KEKs only.
		_ = m.keyring.Derive("biometric").Delete()
	}
	found, err := store.GetSetting(recordKey, &m.record)
	if err != nil {
		return nil, err
	}
	if found {
		if mode == ModeAndroid && m.record.BiometricEnabled && m.record.BiometricWrappedKey == "" {
			// Legacy plaintext biometric slot was removed; require one-time re-enrollment with hardware Keystore.
			m.record.BiometricEnabled = false
			_ = store.PutSetting(recordKey, m.record)
		}
		m.ready = true
		m.passwordLocked = true
		// Optional unattended boot unlock: keep vault unlocked for background proxy auto-start
		// while requiring Web session login / Desktop UI unlock before exposing configuration APIs.
		if mode == ModeWeb && m.applianceKeyPath != "" {
			if rawKey, rErr := readApplianceKeyFile(m.applianceKeyPath); rErr == nil && len(rawKey) == 32 {
				if uErr := m.store.Unlock(rawKey); uErr == nil {
					m.dataKey = rawKey
					m.unlocked = true
					m.applianceAutoUnlock = true
					slog.Info("unlocked web vault via local appliance key; Web UI login still required")
				} else {
					zeroBytes(rawKey)
					slog.Warn("local appliance key failed to unlock vault", "err", uErr)
				}
			}
		} else if (mode == ModeDesktop || mode == ModeAndroid) && m.keyring != nil && m.policy.AutoStartProxyWhenLocked {
			if autoKey, ok, lErr := m.keyring.Derive("autostart").Load(); lErr == nil && ok && len(autoKey) == 32 {
				if uErr := m.store.Unlock(autoKey); uErr == nil {
					m.dataKey = autoKey
					m.unlocked = true
					m.uiLocked = true
				} else {
					zeroBytes(autoKey)
				}
			}
		}
		return m, nil
	}

	if mode == ModeDesktop || mode == ModeAndroid {
		if m.keyring == nil {
			return nil, fmt.Errorf("%s mode requires a keyring store", mode)
		}
		dataKey, err := m.keyring.LoadOrCreate()
		if err != nil {
			return nil, fmt.Errorf("load device key: %w", err)
		}
		if err := m.store.Unlock(dataKey); err != nil {
			recovered := false
			if fbKey, fbFound, fbErr := m.keyring.LoadFallbackFile(); fbErr == nil && fbFound {
				if m.store.Unlock(fbKey) == nil {
					zeroBytes(dataKey)
					dataKey = fbKey
					_ = m.keyring.Save(fbKey)
					recovered = true
					slog.Warn("recovered desktop device key from fallback slot")
				} else {
					zeroBytes(fbKey)
				}
			}
			if !recovered {
				salvaged, salvageErr := m.store.SalvageWithSingBoxConfig(dataKey, opts.RuntimeSingBoxConfigPath)
				if salvageErr != nil {
					zeroBytes(dataKey)
					return nil, fmt.Errorf("unlock store with device key: %w (salvage failed: %v)", err, salvageErr)
				}
				if unlockErr := m.store.Unlock(dataKey); unlockErr != nil {
					zeroBytes(dataKey)
					return nil, fmt.Errorf("unlock store with device key after salvage: %w", unlockErr)
				}
				slog.Warn(
					"recovered from device key mismatch by salvaging database",
					"recovered_nodes", salvaged.RecoveredNodes,
					"deleted_nodes", salvaged.DeletedNodes,
					"deleted_inbounds", salvaged.DeletedInbounds,
					"reset_sub_urls", salvaged.ResetSubURLs,
					"backup", salvaged.BackupPath,
				)
			}
		}
		m.dataKey = append([]byte(nil), dataKey...)
		m.ready = true
		m.unlocked = true
		m.passwordLocked = false
		return m, nil
	}

	if opts.BootstrapOverride != "" {
		m.bootstrap = opts.BootstrapOverride
	} else {
		token, err := randomString(24)
		if err != nil {
			return nil, err
		}
		m.bootstrap = token
	}
	return m, nil
}

func normalizeMode(mode string) string {
	switch mode {
	case ModeDesktop, ModeAndroid:
		return mode
	default:
		return ModeWeb
	}
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func (m *Manager) Mode() string { return m.mode }

func (m *Manager) BootstrapToken() string { return m.bootstrap }

func (m *Manager) PasswordLocked() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.passwordLocked
}

func (m *Manager) BiometricEnabled() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.passwordLocked && m.record.BiometricEnabled
}

func (m *Manager) biometricKeyring() *keyring.Store {
	if m.keyring == nil {
		return nil
	}
	return m.keyring.Derive("biometric")
}

func readApplianceKeyFile(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(raw))
	if decoded, err := base64.RawStdEncoding.DecodeString(trimmed); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	if len(raw) == 32 {
		return append([]byte(nil), raw...), nil
	}
	return nil, fmt.Errorf("invalid appliance key length")
}

func writeApplianceKeyFile(path string, key []byte) error {
	encoded := base64.RawStdEncoding.EncodeToString(key) + "\n"
	return fileutil.WritePrivate(path, []byte(encoded))
}

func (m *Manager) SessionPolicy() SessionPolicy {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.policy
}

func (m *Manager) SetSessionPolicy(next SessionPolicy) error {
	next.Normalize()
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.store.PutSetting(sessionPolicyKey, next); err != nil {
		return err
	}
	m.policy = next
	// Keep autostart slot synced for Desktop/Android password-locked mode when unlocked.
	if (m.mode == ModeDesktop || m.mode == ModeAndroid) && m.keyring != nil && m.passwordLocked {
		autoKR := m.keyring.Derive("autostart")
		if next.AutoStartProxyWhenLocked && len(m.dataKey) == 32 {
			_ = autoKR.Save(m.dataKey)
		} else if !next.AutoStartProxyWhenLocked {
			_ = autoKR.Delete()
		}
	}
	return nil
}

func (m *Manager) ApplianceAutoUnlockEnabled() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.mode != ModeWeb || m.applianceKeyPath == "" {
		return false
	}
	if m.applianceAutoUnlock {
		return true
	}
	_, err := os.Stat(m.applianceKeyPath)
	return err == nil
}

func (m *Manager) ApplianceSupported() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.mode == ModeWeb && m.applianceKeyPath != ""
}

// SetApplianceAutoUnlock enables or disables root-0600 local vault auto-unlock on Web router boot.
// Web UI login remains strictly password-protected in both states.
func (m *Manager) SetApplianceAutoUnlock(enabled bool, currentPassword string) error {
	return m.SetApplianceAutoUnlockFrom(enabled, currentPassword, "")
}

func (m *Manager) SetApplianceAutoUnlockFrom(enabled bool, currentPassword, clientIP string) error {
	m.mu.Lock()
	if m.mode != ModeWeb || m.applianceKeyPath == "" {
		m.mu.Unlock()
		return fmt.Errorf("appliance auto-unlock is only available in web mode")
	}
	keyPath := m.applianceKeyPath
	m.mu.Unlock()

	if !enabled {
		if err := os.Remove(keyPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		m.mu.Lock()
		m.applianceAutoUnlock = false
		m.policy.AutoStartProxyWhenLocked = false
		_ = m.store.PutSetting(sessionPolicyKey, m.policy)
		m.mu.Unlock()
		return nil
	}

	dataKey, err := m.verifyAndUnwrapFrom(currentPassword, clientIP)
	if err != nil {
		return err
	}
	defer zeroBytes(dataKey)
	if err := writeApplianceKeyFile(keyPath, dataKey); err != nil {
		return err
	}
	m.mu.Lock()
	m.applianceAutoUnlock = true
	m.policy.AutoStartProxyWhenLocked = true
	_ = m.store.PutSetting(sessionPolicyKey, m.policy)
	m.mu.Unlock()
	return nil
}

func (m *Manager) UILocked() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.passwordLocked {
		return false
	}
	if !m.unlocked {
		return true
	}
	if m.uiLocked {
		return true
	}
	if (m.mode == ModeDesktop || m.mode == ModeAndroid) && m.policy.IdleLockMinutes > 0 {
		idleLimit := time.Duration(m.policy.IdleLockMinutes) * time.Minute
		if !m.desktopLastActive.IsZero() && time.Since(m.desktopLastActive) > idleLimit {
			m.uiLocked = true
			return true
		}
	}
	return false
}

func (m *Manager) Status() (initialized, unlocked bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ready, m.unlocked
}

func deriveWithParams(password string, salt []byte, mem, iter uint32, threads uint8) []byte {
	return argon2.IDKey([]byte(password), salt, iter, mem, threads, 32)
}

func (m *Manager) targetKDFParams() (mem, iter uint32, threads uint8) {
	if m.lowMemory {
		return lowMemKDFMemory, lowMemKDFTime, lowMemKDFThreads
	}
	return defaultKDFMemory, defaultKDFTime, defaultKDFThreads
}

func verifier(key []byte) []byte {
	v := sha256.Sum256(append(append([]byte(nil), key...), []byte("prismray-password-verifier-v1")...))
	return v[:]
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return b, err
}

func randomString(n int) (string, error) {
	b, err := randomBytes(n)
	return base64.RawURLEncoding.EncodeToString(b), err
}

func wrap(master, data []byte) (nonce, ciphertext []byte, err error) {
	block, err := aes.NewCipher(master)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce, err = randomBytes(aead.NonceSize())
	if err != nil {
		return nil, nil, err
	}
	return nonce, aead.Seal(nil, nonce, data, []byte(recordKey)), nil
}

func unwrap(master, nonce, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(master)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ciphertext, []byte(recordKey))
}

func deriveRecordUnlocked(password string, dataKey []byte, sem chan struct{}, lowMem bool) (record, error) {
	if len(password) < 8 {
		return record{}, fmt.Errorf("管理密码至少需要 8 个字符")
	}
	salt, err := randomBytes(16)
	if err != nil {
		return record{}, err
	}
	mem, iter, threads := defaultKDFMemory, defaultKDFTime, defaultKDFThreads
	if lowMem {
		mem, iter, threads = lowMemKDFMemory, lowMemKDFTime, lowMemKDFThreads
	}
	if sem != nil {
		sem <- struct{}{}
	}
	master := deriveWithParams(password, salt, mem, iter, threads)
	if sem != nil {
		<-sem
	}
	defer zeroBytes(master)
	nonce, wrapped, err := wrap(master, dataKey)
	if err != nil {
		return record{}, err
	}
	return record{
		Salt:       base64.RawStdEncoding.EncodeToString(salt),
		Verifier:   base64.RawStdEncoding.EncodeToString(verifier(master)),
		KeyNonce:   base64.RawStdEncoding.EncodeToString(nonce),
		WrappedKey: base64.RawStdEncoding.EncodeToString(wrapped),
		KDFMemory:  mem,
		KDFTime:    iter,
		KDFThreads: threads,
	}, nil
}

func normalizeRateLimitKey(clientIP string) string {
	k := strings.TrimSpace(clientIP)
	if k == "" {
		return "_local"
	}
	return k
}

func (m *Manager) checkLockoutLocked(clientIP string, now time.Time) error {
	key := normalizeRateLimitKey(clientIP)
	if m.ipLimits == nil {
		m.ipLimits = map[string]*ipRateLimit{}
	}
	if lim, ok := m.ipLimits[key]; ok && !lim.retryAt.IsZero() && now.Before(lim.retryAt) {
		return fmt.Errorf("too many attempts; try again later")
	}
	return nil
}

func (m *Manager) recordFailureLocked(clientIP string, now time.Time) {
	key := normalizeRateLimitKey(clientIP)
	if m.ipLimits == nil {
		m.ipLimits = map[string]*ipRateLimit{}
	}
	if len(m.ipLimits) >= 256 {
		for k, v := range m.ipLimits {
			if now.Sub(v.lastSeen) > 10*time.Minute && now.After(v.retryAt) {
				delete(m.ipLimits, k)
			}
		}
		// Never wipe active lockouts globally; evict only the oldest non-locked (or overall oldest) bucket.
		for len(m.ipLimits) >= 256 {
			var oldestKey string
			var oldestTime time.Time
			for k, v := range m.ipLimits {
				if !v.retryAt.IsZero() && now.Before(v.retryAt) {
					continue
				}
				if oldestKey == "" || v.lastSeen.Before(oldestTime) {
					oldestKey, oldestTime = k, v.lastSeen
				}
			}
			if oldestKey == "" {
				for k, v := range m.ipLimits {
					if oldestKey == "" || v.lastSeen.Before(oldestTime) {
						oldestKey, oldestTime = k, v.lastSeen
					}
				}
			}
			if oldestKey == "" {
				break
			}
			delete(m.ipLimits, oldestKey)
		}
	}
	lim, ok := m.ipLimits[key]
	if !ok {
		lim = &ipRateLimit{}
		m.ipLimits[key] = lim
	}
	lim.lastSeen = now
	lim.failures++
	if lim.failures >= 5 {
		lim.retryAt = now.Add(30 * time.Second)
		lim.failures = 0
	}
}

func (m *Manager) resetFailuresLocked(clientIP string) {
	if m.ipLimits != nil {
		delete(m.ipLimits, normalizeRateLimitKey(clientIP))
	}
}

func (m *Manager) verifyAndUnwrap(password string) ([]byte, error) {
	return m.verifyAndUnwrapFrom(password, "")
}

// verifyAndUnwrapFrom releases m.mu during Argon2id derivation so concurrent Valid() checks never stall.
func (m *Manager) verifyAndUnwrapFrom(password, clientIP string) ([]byte, error) {
	m.mu.Lock()
	if err := m.checkLockoutLocked(clientIP, time.Now()); err != nil {
		m.mu.Unlock()
		return nil, err
	}
	recSnap := m.record
	genSnap := m.recordGen
	sem := m.argonSem
	m.mu.Unlock()

	salt, err := base64.RawStdEncoding.DecodeString(recSnap.Salt)
	if err != nil {
		return nil, err
	}
	if sem != nil {
		sem <- struct{}{}
	}
	m.mu.Lock()
	if m.recordGen != genSnap {
		m.mu.Unlock()
		if sem != nil {
			<-sem
		}
		return nil, fmt.Errorf("authentication state changed; please retry")
	}
	if err := m.checkLockoutLocked(clientIP, time.Now()); err != nil {
		m.mu.Unlock()
		if sem != nil {
			<-sem
		}
		return nil, err
	}
	m.mu.Unlock()

	mem, iter, threads := recSnap.kdfParams()
	master := deriveWithParams(password, salt, mem, iter, threads)
	if sem != nil {
		<-sem
	}
	defer zeroBytes(master)

	expected, err := base64.RawStdEncoding.DecodeString(recSnap.Verifier)
	validPass := err == nil && subtle.ConstantTimeCompare(verifier(master), expected) == 1

	m.mu.Lock()
	if m.recordGen != genSnap {
		m.mu.Unlock()
		return nil, fmt.Errorf("authentication state changed; please retry")
	}
	if err := m.checkLockoutLocked(clientIP, time.Now()); err != nil {
		m.mu.Unlock()
		return nil, err
	}
	if !validPass {
		m.recordFailureLocked(clientIP, time.Now())
		m.mu.Unlock()
		return nil, fmt.Errorf("invalid password")
	}
	m.resetFailuresLocked(clientIP)
	m.mu.Unlock()

	nonce, err := base64.RawStdEncoding.DecodeString(recSnap.KeyNonce)
	if err != nil {
		return nil, err
	}
	wrapped, err := base64.RawStdEncoding.DecodeString(recSnap.WrappedKey)
	if err != nil {
		return nil, err
	}
	dataKey, err := unwrap(master, nonce, wrapped)
	if err != nil {
		return nil, fmt.Errorf("unlock configuration: %w", err)
	}
	return dataKey, nil
}

// Initialize sets the initial administrator password in Web mode.
func (m *Manager) Initialize(password, bootstrap string, trusted bool) error {
	if len(password) < 8 {
		return fmt.Errorf("管理密码至少需要 8 个字符")
	}
	m.mu.Lock()
	if m.ready {
		if m.passwordLocked || !trusted {
			m.mu.Unlock()
			return fmt.Errorf("already initialized")
		}
	}
	if !m.ready && !trusted && subtle.ConstantTimeCompare([]byte(bootstrap), []byte(m.bootstrap)) != 1 {
		m.mu.Unlock()
		return fmt.Errorf("invalid initialization token")
	}
	var dataKey []byte
	if len(m.dataKey) == 32 {
		dataKey = append([]byte(nil), m.dataKey...)
	} else {
		var err error
		dataKey, err = randomBytes(32)
		if err != nil {
			m.mu.Unlock()
			return err
		}
	}
	sem := m.argonSem
	lowMem := m.lowMemory
	m.mu.Unlock()

	rec, err := deriveRecordUnlocked(password, dataKey, sem, lowMem)
	if err != nil {
		zeroBytes(dataKey)
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ready && (m.passwordLocked || !trusted) {
		zeroBytes(dataKey)
		return fmt.Errorf("already initialized")
	}
	if err = m.store.PutSetting(recordKey, rec); err != nil {
		zeroBytes(dataKey)
		return err
	}
	if err = m.store.Unlock(dataKey); err != nil {
		zeroBytes(dataKey)
		return err
	}
	if m.keyring != nil {
		_ = m.keyring.Delete()
	}
	if m.mode == ModeWeb && m.applianceKeyPath != "" && m.policy.AutoStartProxyWhenLocked {
		if wErr := writeApplianceKeyFile(m.applianceKeyPath, dataKey); wErr == nil {
			m.applianceAutoUnlock = true
		}
	}
	zeroBytes(m.dataKey)
	m.dataKey = dataKey
	m.record = rec
	m.recordGen++
	m.ready, m.unlocked, m.uiLocked, m.passwordLocked, m.bootstrap = true, true, false, true, ""
	m.desktopLastActive = time.Now()
	return nil
}

func (m *Manager) pruneExpiredSessionsLocked(now time.Time) {
	idleLimit := time.Duration(m.policy.IdleLockMinutes) * time.Minute
	for tok, sess := range m.sessions {
		if !now.Before(sess.expires) || (idleLimit > 0 && now.Sub(sess.lastActive) > idleLimit) {
			delete(m.sessions, tok)
		}
	}
}

// Login verifies the password (running Argon2id outside m.mu to prevent mutex starvation DoS),
// unlocks SQLite, and issues a session token.
func (m *Manager) Login(password string) (string, error) {
	return m.LoginFrom(password, "")
}

// LoginFrom verifies the password with per-client-IP rate limiting, unlocks SQLite, and issues a session token.
func (m *Manager) LoginFrom(password, clientIP string) (string, error) {
	m.mu.Lock()
	if !m.ready {
		m.mu.Unlock()
		return "", fmt.Errorf("not initialized")
	}
	now := time.Now()
	m.pruneExpiredSessionsLocked(now)
	if !m.passwordLocked && m.unlocked {
		token, err := randomString(32)
		if err != nil {
			m.mu.Unlock()
			return "", err
		}
		m.sessions[token] = session{expires: now.Add(12 * time.Hour), lastActive: now}
		m.uiLocked = false
		m.desktopLastActive = now
		m.mu.Unlock()
		return token, nil
	}
	if err := m.checkLockoutLocked(clientIP, now); err != nil {
		m.mu.Unlock()
		return "", err
	}
	recSnap := m.record
	genSnap := m.recordGen
	sem := m.argonSem
	lowMem := m.lowMemory
	m.mu.Unlock()

	salt, err := base64.RawStdEncoding.DecodeString(recSnap.Salt)
	if err != nil {
		return "", err
	}
	if sem != nil {
		sem <- struct{}{}
	}
	m.mu.Lock()
	if !m.ready {
		m.mu.Unlock()
		if sem != nil {
			<-sem
		}
		return "", fmt.Errorf("not initialized")
	}
	if m.recordGen != genSnap {
		m.mu.Unlock()
		if sem != nil {
			<-sem
		}
		return "", fmt.Errorf("authentication state changed; please retry")
	}
	if err := m.checkLockoutLocked(clientIP, time.Now()); err != nil {
		m.mu.Unlock()
		if sem != nil {
			<-sem
		}
		return "", err
	}
	m.mu.Unlock()

	mem, iter, threads := recSnap.kdfParams()
	master := deriveWithParams(password, salt, mem, iter, threads)
	if sem != nil {
		<-sem
	}
	defer zeroBytes(master)

	expected, err := base64.RawStdEncoding.DecodeString(recSnap.Verifier)
	validPass := err == nil && subtle.ConstantTimeCompare(verifier(master), expected) == 1

	m.mu.Lock()
	if !m.ready {
		m.mu.Unlock()
		return "", fmt.Errorf("not initialized")
	}
	if m.recordGen != genSnap {
		m.mu.Unlock()
		return "", fmt.Errorf("authentication state changed; please retry")
	}
	if err := m.checkLockoutLocked(clientIP, time.Now()); err != nil {
		m.mu.Unlock()
		return "", err
	}
	if !validPass {
		m.recordFailureLocked(clientIP, time.Now())
		m.mu.Unlock()
		return "", fmt.Errorf("invalid password")
	}
	nonce, err := base64.RawStdEncoding.DecodeString(recSnap.KeyNonce)
	if err != nil {
		m.mu.Unlock()
		return "", err
	}
	wrapped, err := base64.RawStdEncoding.DecodeString(recSnap.WrappedKey)
	if err != nil {
		m.mu.Unlock()
		return "", err
	}
	dataKey, err := unwrap(master, nonce, wrapped)
	if err != nil {
		m.mu.Unlock()
		return "", fmt.Errorf("unlock configuration: %w", err)
	}
	if err = m.store.Unlock(dataKey); err != nil {
		zeroBytes(dataKey)
		m.mu.Unlock()
		return "", err
	}
	token, err := randomString(32)
	if err != nil {
		zeroBytes(dataKey)
		m.mu.Unlock()
		return "", err
	}
	now = time.Now()
	zeroBytes(m.dataKey)
	m.dataKey = dataKey
	m.pruneExpiredSessionsLocked(now)
	m.sessions[token] = session{expires: now.Add(12 * time.Hour), lastActive: now}
	m.resetFailuresLocked(clientIP)
	m.unlocked = true
	m.uiLocked = false
	m.desktopLastActive = now
	needLowMemMigrate := lowMem && mem > lowMemKDFMemory
	migrateKey := []byte(nil)
	if needLowMemMigrate {
		migrateKey = append([]byte(nil), dataKey...)
	}
	m.mu.Unlock()

	// Transparently migrate legacy 64 MiB KDF records to 16 MiB on low-RAM routers after a verified login.
	if needLowMemMigrate && len(migrateKey) == 32 {
		defer zeroBytes(migrateKey)
		if migrated, mErr := deriveRecordUnlocked(password, migrateKey, sem, true); mErr == nil {
			m.mu.Lock()
			if m.ready && m.recordGen == genSnap {
				migrated.BiometricEnabled = m.record.BiometricEnabled
				migrated.BiometricNonce = m.record.BiometricNonce
				migrated.BiometricWrappedKey = m.record.BiometricWrappedKey
				if pErr := m.store.PutSetting(recordKey, migrated); pErr == nil {
					m.record = migrated
					m.recordGen++
				}
			}
			m.mu.Unlock()
		}
	}
	return token, nil
}

// EnablePasswordLock protects the currently unlocked database with a startup password
// and removes the plaintext/keyring auto-unlock device key.
func (m *Manager) EnablePasswordLock(password string) error {
	m.mu.Lock()
	if !m.unlocked || len(m.dataKey) != 32 {
		m.mu.Unlock()
		return fmt.Errorf("configuration is locked")
	}
	if m.passwordLocked {
		m.mu.Unlock()
		return fmt.Errorf("password lock is already enabled")
	}
	dataKey := append([]byte(nil), m.dataKey...)
	sem := m.argonSem
	lowMem := m.lowMemory
	m.mu.Unlock()
	defer zeroBytes(dataKey)

	rec, err := deriveRecordUnlocked(password, dataKey, sem, lowMem)
	if err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.unlocked || len(m.dataKey) != 32 {
		return fmt.Errorf("configuration is locked")
	}
	if m.passwordLocked {
		return fmt.Errorf("password lock is already enabled")
	}
	if err = m.store.PutSetting(recordKey, rec); err != nil {
		return err
	}
	if m.keyring != nil {
		if err = m.keyring.Delete(); err != nil {
			_ = m.store.DeleteSetting(recordKey)
			return err
		}
		if m.policy.AutoStartProxyWhenLocked {
			_ = m.keyring.Derive("autostart").Save(dataKey)
		}
	}
	m.record = rec
	m.recordGen++
	m.ready = true
	m.passwordLocked = true
	m.uiLocked = false
	m.desktopLastActive = time.Now()
	m.ipLimits = map[string]*ipRateLimit{}
	// Revoke all previously issued sessions when password lock is newly enabled.
	m.sessions = map[string]session{}
	return nil
}

// DisablePasswordLock verifies the current password and restores keyring-based
// passwordless auto-unlock on Desktop or Android.
func (m *Manager) DisablePasswordLock(password string) error {
	return m.DisablePasswordLockFrom(password, "")
}

func (m *Manager) DisablePasswordLockFrom(password, clientIP string) error {
	m.mu.Lock()
	if m.mode == ModeWeb || m.keyring == nil {
		m.mu.Unlock()
		return fmt.Errorf("passwordless mode is not available in %s mode", m.mode)
	}
	if !m.passwordLocked {
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()

	dataKey, err := m.verifyAndUnwrapFrom(password, clientIP)
	if err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.passwordLocked {
		zeroBytes(dataKey)
		return nil
	}
	if err = m.store.Unlock(dataKey); err != nil {
		zeroBytes(dataKey)
		return err
	}
	if err = m.keyring.Save(dataKey); err != nil {
		zeroBytes(dataKey)
		return err
	}
	if err = m.store.DeleteSetting(recordKey); err != nil {
		zeroBytes(dataKey)
		return err
	}
	if bioKR := m.biometricKeyring(); bioKR != nil {
		_ = bioKR.Delete()
	}
	if m.keyring != nil {
		_ = m.keyring.Derive("autostart").Delete()
	}
	zeroBytes(m.dataKey)
	m.dataKey = dataKey
	m.record = record{}
	m.recordGen++
	m.passwordLocked = false
	m.unlocked = true
	m.uiLocked = false
	m.ready = true
	m.desktopLastActive = time.Now()
	m.ipLimits = map[string]*ipRateLimit{}
	return nil
}

// SetBiometricUnlock enables or disables OS-biometric-gated keyring unlock while
// password lock is active in Desktop mode. Android uses SetBiometricUnlockHardware instead
// so plaintext master keys are never persisted to disk.
func (m *Manager) SetBiometricUnlock(enabled bool, currentPassword string) error {
	return m.SetBiometricUnlockFrom(enabled, currentPassword, "")
}

func (m *Manager) SetBiometricUnlockFrom(enabled bool, currentPassword, clientIP string) error {
	m.mu.Lock()
	if m.mode == ModeWeb || m.keyring == nil {
		m.mu.Unlock()
		return fmt.Errorf("biometric unlock is only available in desktop or android mode")
	}
	if m.mode == ModeAndroid && enabled {
		m.mu.Unlock()
		return fmt.Errorf("Android requires hardware Keystore biometric wrapping")
	}
	if !m.passwordLocked {
		m.mu.Unlock()
		return fmt.Errorf("请先开启启动密码锁再启用生物信息解锁")
	}
	bioKR := m.biometricKeyring()
	if !enabled {
		if bioKR != nil {
			_ = bioKR.Delete()
		}
		rec := m.record
		rec.BiometricEnabled = false
		rec.BiometricNonce = ""
		rec.BiometricWrappedKey = ""
		if err := m.store.PutSetting(recordKey, rec); err != nil {
			m.mu.Unlock()
			return err
		}
		m.record = rec
		m.recordGen++
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()

	dataKey, err := m.verifyAndUnwrapFrom(currentPassword, clientIP)
	if err != nil {
		return err
	}
	defer zeroBytes(dataKey)

	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.passwordLocked {
		return fmt.Errorf("请先开启启动密码锁再启用生物信息解锁")
	}
	if err := bioKR.Save(dataKey); err != nil {
		return fmt.Errorf("save biometric keyring slot: %w", err)
	}
	rec := m.record
	rec.BiometricEnabled = true
	rec.BiometricNonce = ""
	rec.BiometricWrappedKey = ""
	if err := m.store.PutSetting(recordKey, rec); err != nil {
		_ = bioKR.Delete()
		return err
	}
	m.record = rec
	m.recordGen++
	return nil
}

// SetBiometricUnlockHardware wraps the SQLite master key under a fresh 32-byte random KEK
// stored only inside hardware-backed OS biometric storage (AndroidKeyStore BiometricPrompt.CryptoObject).
// No plaintext key is ever written to the filesystem.
func (m *Manager) SetBiometricUnlockHardware(enabled bool, currentPassword string) (string, error) {
	return m.SetBiometricUnlockHardwareFrom(enabled, currentPassword, "")
}

func (m *Manager) SetBiometricUnlockHardwareFrom(enabled bool, currentPassword, clientIP string) (string, error) {
	m.mu.Lock()
	if m.mode == ModeWeb {
		m.mu.Unlock()
		return "", fmt.Errorf("biometric unlock is only available in desktop or android mode")
	}
	if !m.passwordLocked {
		m.mu.Unlock()
		return "", fmt.Errorf("请先开启启动密码锁再启用生物信息解锁")
	}
	if bioKR := m.biometricKeyring(); bioKR != nil {
		_ = bioKR.Delete()
	}
	if !enabled {
		rec := m.record
		rec.BiometricEnabled = false
		rec.BiometricNonce = ""
		rec.BiometricWrappedKey = ""
		if err := m.store.PutSetting(recordKey, rec); err != nil {
			m.mu.Unlock()
			return "", err
		}
		m.record = rec
		m.recordGen++
		m.mu.Unlock()
		return "", nil
	}
	m.mu.Unlock()

	dataKey, err := m.verifyAndUnwrapFrom(currentPassword, clientIP)
	if err != nil {
		return "", err
	}
	defer zeroBytes(dataKey)

	kek, err := randomBytes(32)
	if err != nil {
		return "", err
	}
	defer zeroBytes(kek)

	nonce, wrapped, err := wrap(kek, dataKey)
	if err != nil {
		return "", err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.passwordLocked {
		return "", fmt.Errorf("请先开启启动密码锁再启用生物信息解锁")
	}
	rec := m.record
	rec.BiometricEnabled = true
	rec.BiometricNonce = base64.RawStdEncoding.EncodeToString(nonce)
	rec.BiometricWrappedKey = base64.RawStdEncoding.EncodeToString(wrapped)
	if err := m.store.PutSetting(recordKey, rec); err != nil {
		return "", err
	}
	m.record = rec
	m.recordGen++
	return base64.RawStdEncoding.EncodeToString(kek), nil
}

// UnlockWithBiometricKEK unwraps the database key using a hardware-released 32-byte KEK.
func (m *Manager) UnlockWithBiometricKEK(kekB64 string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.mode == ModeWeb {
		return "", fmt.Errorf("biometric unlock is unavailable in %s mode", m.mode)
	}
	if !m.ready || !m.passwordLocked || !m.record.BiometricEnabled {
		return "", fmt.Errorf("biometric unlock is not enabled")
	}
	if m.record.BiometricNonce == "" || m.record.BiometricWrappedKey == "" {
		return "", fmt.Errorf("生物解锁凭据需要重新配置，请使用主密码登录并在设置中重新开启")
	}
	kek, err := base64.RawStdEncoding.DecodeString(kekB64)
	if err != nil || len(kek) != 32 {
		return "", fmt.Errorf("invalid hardware biometric key")
	}
	defer zeroBytes(kek)

	nonce, err := base64.RawStdEncoding.DecodeString(m.record.BiometricNonce)
	if err != nil {
		return "", err
	}
	wrapped, err := base64.RawStdEncoding.DecodeString(m.record.BiometricWrappedKey)
	if err != nil {
		return "", err
	}
	dataKey, err := unwrap(kek, nonce, wrapped)
	if err != nil || len(dataKey) != 32 {
		zeroBytes(dataKey)
		return "", fmt.Errorf("biometric key verification failed")
	}
	if err := m.store.Unlock(dataKey); err != nil {
		zeroBytes(dataKey)
		return "", fmt.Errorf("biometric key failed to unlock database: %w", err)
	}
	token, err := randomString(32)
	if err != nil {
		zeroBytes(dataKey)
		return "", err
	}
	now := time.Now()
	zeroBytes(m.dataKey)
	m.dataKey = dataKey
	m.pruneExpiredSessionsLocked(now)
	m.sessions[token] = session{expires: now.Add(12 * time.Hour), lastActive: now}
	m.unlocked = true
	m.uiLocked = false
	m.desktopLastActive = now
	m.ipLimits = map[string]*ipRateLimit{}
	return token, nil
}

// UnlockWithBiometric unlocks SQLite using the isolated OS biometric keyring slot
// after Desktop HMAC challenge verification succeeds.
func (m *Manager) UnlockWithBiometric() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.mode == ModeWeb || m.mode == ModeAndroid || m.keyring == nil {
		return "", fmt.Errorf("biometric keyring unlock is unavailable in %s mode", m.mode)
	}
	if !m.ready || !m.passwordLocked || !m.record.BiometricEnabled {
		return "", fmt.Errorf("biometric unlock is not enabled")
	}
	bioKR := m.biometricKeyring()
	dataKey, found, err := bioKR.Load()
	if err != nil {
		return "", fmt.Errorf("load biometric key: %w", err)
	}
	if !found || len(dataKey) != 32 {
		return "", fmt.Errorf("未找到系统生物解锁凭据，请使用主密码登录并在设置中重新开启")
	}
	if err := m.store.Unlock(dataKey); err != nil {
		zeroBytes(dataKey)
		return "", fmt.Errorf("biometric key failed to unlock database: %w", err)
	}
	token, err := randomString(32)
	if err != nil {
		zeroBytes(dataKey)
		return "", err
	}
	now := time.Now()
	zeroBytes(m.dataKey)
	m.dataKey = dataKey
	m.pruneExpiredSessionsLocked(now)
	m.sessions[token] = session{expires: now.Add(12 * time.Hour), lastActive: now}
	m.unlocked = true
	m.uiLocked = false
	m.desktopLastActive = now
	m.ipLimits = map[string]*ipRateLimit{}
	return token, nil
}

// ChangePassword updates the password-wrapped master key after verifying currentPassword.
func (m *Manager) ChangePassword(currentPassword, newPassword string) error {
	return m.ChangePasswordFrom(currentPassword, newPassword, "")
}

func (m *Manager) ChangePasswordFrom(currentPassword, newPassword, clientIP string) error {
	m.mu.Lock()
	if !m.passwordLocked {
		m.mu.Unlock()
		return fmt.Errorf("password lock is not enabled")
	}
	sem := m.argonSem
	lowMem := m.lowMemory
	m.mu.Unlock()

	dataKey, err := m.verifyAndUnwrapFrom(currentPassword, clientIP)
	if err != nil {
		return err
	}
	rec, err := deriveRecordUnlocked(newPassword, dataKey, sem, lowMem)
	if err != nil {
		zeroBytes(dataKey)
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.passwordLocked {
		zeroBytes(dataKey)
		return fmt.Errorf("password lock is not enabled")
	}
	rec.BiometricEnabled = m.record.BiometricEnabled
	rec.BiometricNonce = m.record.BiometricNonce
	rec.BiometricWrappedKey = m.record.BiometricWrappedKey
	if err = m.store.PutSetting(recordKey, rec); err != nil {
		zeroBytes(dataKey)
		return err
	}
	zeroBytes(m.dataKey)
	m.dataKey = dataKey
	m.record = rec
	m.recordGen++
	// Revoke all pre-existing sessions after a password change.
	m.sessions = map[string]session{}
	m.signalRevocationLocked()
	return nil
}

// IssueSession mints a fresh session token for an already-unlocked vault (e.g. after rotating password).
func (m *Manager) IssueSession() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.ready || !m.unlocked {
		return "", fmt.Errorf("configuration is locked")
	}
	token, err := randomString(32)
	if err != nil {
		return "", err
	}
	now := time.Now()
	m.pruneExpiredSessionsLocked(now)
	m.sessions[token] = session{expires: now.Add(12 * time.Hour), lastActive: now}
	m.uiLocked = false
	m.desktopLastActive = now
	return token, nil
}

func (m *Manager) Valid(token string) bool {
	return m.ValidWithActivity(token, false)
}

// ValidWithActivity checks session expiry and idle timeout; only real user interactions
// (countActivity=true) refresh the idle activity timestamp.
func (m *Manager) ValidWithActivity(token string, countActivity bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	s, ok := m.sessions[token]
	if !ok || !now.Before(s.expires) {
		delete(m.sessions, token)
		return false
	}
	if m.policy.IdleLockMinutes > 0 {
		idleLimit := time.Duration(m.policy.IdleLockMinutes) * time.Minute
		if !s.lastActive.IsZero() && now.Sub(s.lastActive) > idleLimit {
			delete(m.sessions, token)
			return false
		}
	}
	if countActivity {
		s.lastActive = now
		m.sessions[token] = s
	}
	return true
}

// TouchActivity refreshes the user activity timestamp for Web sessions or Desktop/Android IPC UI.
func (m *Manager) TouchActivity(token string, trustedDesktop bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if trustedDesktop {
		if m.passwordLocked && (!m.unlocked || m.uiLocked) {
			return false
		}
		if m.passwordLocked && m.policy.IdleLockMinutes > 0 {
			idleLimit := time.Duration(m.policy.IdleLockMinutes) * time.Minute
			if !m.desktopLastActive.IsZero() && now.Sub(m.desktopLastActive) > idleLimit {
				m.uiLocked = true
				return false
			}
		}
		m.desktopLastActive = now
		return true
	}
	s, ok := m.sessions[token]
	if !ok || !now.Before(s.expires) {
		delete(m.sessions, token)
		return false
	}
	if m.policy.IdleLockMinutes > 0 {
		idleLimit := time.Duration(m.policy.IdleLockMinutes) * time.Minute
		if !s.lastActive.IsZero() && now.Sub(s.lastActive) > idleLimit {
			delete(m.sessions, token)
			return false
		}
	}
	s.lastActive = now
	m.sessions[token] = s
	return true
}

func (m *Manager) signalRevocationLocked() {
	if m.revokeCh != nil {
		close(m.revokeCh)
	}
	m.revokeCh = make(chan struct{})
}

// RevocationSignal returns a channel closed whenever sessions are revoked, locked, or rotated.
func (m *Manager) RevocationSignal() <-chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.revokeCh == nil {
		m.revokeCh = make(chan struct{})
	}
	return m.revokeCh
}

// LockSession revokes UI/Web sessions without zeroing the runtime vault key or stopping active proxies.
func (m *Manager) LockSession() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.passwordLocked {
		return fmt.Errorf("password lock is not enabled")
	}
	m.sessions = map[string]session{}
	m.uiLocked = true
	m.signalRevocationLocked()
	return nil
}

func (m *Manager) Logout(token string) {
	m.mu.Lock()
	delete(m.sessions, token)
	m.signalRevocationLocked()
	m.mu.Unlock()
}

// TryLock locks the vault only when password lock is active, preventing unrecoverable lockout
// in passwordless local mode.
func (m *Manager) TryLock() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.passwordLocked {
		return fmt.Errorf("password lock is not enabled")
	}
	m.sessions = map[string]session{}
	zeroBytes(m.dataKey)
	m.dataKey = nil
	m.unlocked = false
	m.uiLocked = true
	m.recordGen++
	m.store.Lock()
	m.signalRevocationLocked()
	return nil
}

func (m *Manager) Lock() {
	_ = m.TryLock()
}
