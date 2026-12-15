// SPDX-License-Identifier: MPL-2.0

package orchestrator

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/CRACKRAMMER/PrismRay/backend/internal/config"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/fileutil"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/singbox/clashapi"
	sbcfg "github.com/CRACKRAMMER/PrismRay/backend/internal/singbox/config"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/singbox/ruleset"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/storage"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/tun"
	xraycfg "github.com/CRACKRAMMER/PrismRay/backend/internal/xray/config"
)

const (
	defaultLogCapacity = 2000
	defaultReadyWait   = 6 * time.Second
	probeConcurrency   = 16
)

// Options configures a dual-core Orchestrator instance.
type Options struct {
	WorkDir       string
	SingBoxBinary string
	XrayBinary    string
	LogCapacity   int
	ReadyTimeout  time.Duration
}

// ApplyInput captures the complete runtime snapshot compiled and reconciled by the Orchestrator.
type ApplyInput struct {
	Nodes                 []*config.Node
	Groups                []storage.Group
	Listeners             []*config.ListenConfig
	Routing               ruleset.RoutingProfile
	RuleSets              []ruleset.RuleSetSpec
	ActiveNodeID          string
	ActiveGroupID         string
	MixedListen           string
	MixedPort             int
	DefaultInterface      string
	SecondaryNICSubnets   []sbcfg.InterfaceDirectSubnet
	TProxyListen          string
	TProxyPort            int
	RouterTUNStack        string
	DNSListen             string
	DNSPort               int
	DefaultMark           uint32
	ClashAPIPort          int
	ClashAPISecret        string
	EnableTUN             bool
	TUNStack              string
	MultiNIC              bool
	AndroidMode           bool
	ProtectPath           string
	AndroidNetIfPath      string
	SudoPassword          []byte
	HighLatencyMS         int
	ProbeURL              string
	ConnectTimeoutSeconds int
	ResolvedNodeIPs       map[string][]string
	Tailscale             *ruleset.TailscaleConfig
	TailscaleStateDir     string
	TailscaleStatusPath   string
	SystemTailscale       *sbcfg.SystemTailscaleInfo
	SystemZeroTier        *sbcfg.SystemZeroTierInfo
	TUNExcludeInterfaces  []string
}

// Status summarizes the live state of sing-box and the on-demand Xray coprocessor.
type Status struct {
	Running         bool     `json:"running"`
	SingBoxRunning  bool     `json:"singbox_running"`
	XrayRunning     bool     `json:"xray_running"`
	SingBoxPID      int      `json:"singbox_pid,omitempty"`
	XrayPID         int      `json:"xray_pid,omitempty"`
	ActiveNodeID    string   `json:"active_node_id,omitempty"`
	ActiveGroupID   string   `json:"active_group_id,omitempty"`
	ActiveTag       string   `json:"active_tag,omitempty"`
	TUNEnabled      bool     `json:"tun_enabled"`
	AndroidMode     bool     `json:"android_mode"`
	MixedPort       int      `json:"mixed_port,omitempty"`
	AppSocksPort    int      `json:"-"`
	AppSocksSecret  string   `json:"-"`
	AppPackages     []string `json:"-"`
	ClashAPIPort    int      `json:"clash_api_port,omitempty"`
	UptimeSeconds   int64    `json:"uptime_seconds,omitempty"`
	LastError       string   `json:"last_error,omitempty"`
	SkippedNaive    []string `json:"skipped_naive,omitempty"`
	ResolvedSingBox string   `json:"resolved_singbox,omitempty"`
	ResolvedXray    string   `json:"resolved_xray,omitempty"`
}

// LogEntry represents a redacted structured log record from sing-box, Xray, or the orchestrator.
type LogEntry struct {
	Seq       uint64 `json:"seq"`
	Timestamp string `json:"timestamp"`
	Core      string `json:"core"`
	Level     string `json:"level"`
	Message   string `json:"message"`
}

const (
	defaultSpeedDownURL = "https://speed.cloudflare.com/__down?bytes=10000000"
	defaultSpeedUpURL   = "https://speed.cloudflare.com/__up"
	speedBatchSize      = 8
	speedConcurrency    = 2
)

// ProbeOptions configures node probing across TCP ping, real-connection URL delay, and throughput tests.
type ProbeOptions struct {
	Mode             string // "urltest" (default) | "ping" | "speed_down" | "speed" | "full"
	TestURL          string
	SpeedDownURL     string
	SpeedUpURL       string
	LocalDNS         string
	AndroidMode      bool
	ProtectPath      string
	AndroidNetIfPath string
	DefaultMark      uint32
	Timeout          time.Duration
	AllNodes         []*config.Node
	AllGroups        []storage.Group
	GroupDetourID    string // Optional policy group DetourID applied to target nodes during sandbox probes
}

func expandDetourDependencies(targets []*config.Node, allNodes []*config.Node, allGroups []storage.Group, groupDetourID string) ([]*config.Node, []storage.Group) {
	if len(allNodes) == 0 && len(allGroups) == 0 {
		return targets, nil
	}
	nodeByID := make(map[string]*config.Node, len(allNodes)+len(targets))
	for _, n := range allNodes {
		if n != nil && n.ID != "" {
			nodeByID[n.ID] = n
		}
	}
	for _, n := range targets {
		if n != nil && n.ID != "" {
			nodeByID[n.ID] = n
		}
	}
	groupByID := make(map[string]storage.Group, len(allGroups))
	for _, g := range allGroups {
		if g.ID != "" {
			groupByID[g.ID] = g
		}
	}

	includedNodes := make([]*config.Node, 0, len(targets))
	seenNode := make(map[string]bool, len(targets))
	includedGroups := []storage.Group{}
	seenGroup := map[string]bool{}

	var addNode func(n *config.Node, depth int)
	var addGroup func(g storage.Group, depth int)
	addGroup = func(g storage.Group, depth int) {
		if g.ID == "" || seenGroup[g.ID] || depth > 8 {
			return
		}
		seenGroup[g.ID] = true
		includedGroups = append(includedGroups, g)
		if gDetour := strings.TrimSpace(g.DetourID); gDetour != "" {
			if rg, ok := groupByID[gDetour]; ok {
				addGroup(rg, depth+1)
			} else if rn := nodeByID[gDetour]; rn != nil && rn.Validate() == nil {
				addNode(rn, depth+1)
			}
		}
		for _, mid := range g.NodeIDs {
			if m := nodeByID[mid]; m != nil && m.Validate() == nil {
				addNode(m, depth+1)
			}
		}
	}
	addNode = func(n *config.Node, depth int) {
		if n == nil || n.ID == "" || seenNode[n.ID] || depth > 8 {
			return
		}
		seenNode[n.ID] = true
		includedNodes = append(includedNodes, n)
		detourID := strings.TrimSpace(n.DetourID)
		if detourID == "" {
			return
		}
		if g, ok := groupByID[detourID]; ok {
			addGroup(g, depth+1)
		} else if relay := nodeByID[detourID]; relay != nil && relay.Validate() == nil {
			addNode(relay, depth+1)
		}
	}

	for _, n := range targets {
		addNode(n, 0)
	}
	if gd := strings.TrimSpace(groupDetourID); gd != "" {
		if rg, ok := groupByID[gd]; ok {
			addGroup(rg, 1)
		} else if rn := nodeByID[gd]; rn != nil && rn.Validate() == nil {
			addNode(rn, 1)
		}
	}
	return includedNodes, includedGroups
}

type stderrTail struct {
	mu    sync.Mutex
	lines []string
}

func (t *stderrTail) Add(line string) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lines = append(t.lines, trimmed)
	if len(t.lines) > 8 {
		t.lines = t.lines[len(t.lines)-8:]
	}
}

func (t *stderrTail) Summary(redact func(string) string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.lines) == 0 {
		return ""
	}
	joined := strings.Join(t.lines, " | ")
	if redact != nil {
		joined = redact(joined)
	}
	return joined
}

// ProbeResult represents the latency, TCP ping, and bandwidth result for one node.
type ProbeResult struct {
	NodeID        string  `json:"node_id"`
	LatencyMS     int64   `json:"latency_ms"`
	PingMS        int64   `json:"ping_ms,omitempty"`
	DownSpeedMbps float64 `json:"down_speed_mbps,omitempty"`
	UpSpeedMbps   float64 `json:"up_speed_mbps,omitempty"`
	Mode          string  `json:"mode,omitempty"`
	Error         string  `json:"error,omitempty"`
}

type managedProc struct {
	core     string
	cmd      *exec.Cmd
	pid      int
	cfgPath  string
	doneCh   chan error
	sudoPass []byte
}

// Orchestrator coordinates sing-box (primary network plane) and Xray v26 (on-demand coprocessor).
type Orchestrator struct {
	opMu sync.Mutex
	mu   sync.RWMutex

	workDir       string
	singBoxBinary string
	xrayBinary    string
	readyTimeout  time.Duration

	singBoxProc *managedProc
	xrayProc    *managedProc

	running              bool
	startedAt            time.Time
	stopping             bool
	topologyHash         string
	includedTags         map[string]bool
	groupSelections      map[string]string
	lbShardTargets       map[string][]string
	activeNodeID         string
	activeGroupID        string
	activeTag            string
	tunEnabled           bool
	androidMode          bool
	mixedPort            int
	appSocksPort         int
	appSocksSecret       string
	appPackages          []string
	clashAPIPort         int
	clashAPISecret       string
	clash                *clashapi.Client
	coreCtrlAddr         string
	coreCtrlToken        string
	tailscaleStatusToken string
	skippedNaive         []string
	lastError            string
	resolvedSB           string
	resolvedXray         string
	lastApplyInput       *ApplyInput
	coreMemLimit         string
	coreGoGC             int

	// Redacted structured log ring buffer + pub/sub
	logMu             sync.Mutex
	logs              []LogEntry
	logHead           int
	logCount          int
	logSeq            atomic.Uint64
	subscribers       map[uint64]chan LogEntry
	unexpectedExitFn  func(core string)
	subSeq            atomic.Uint64
	secretsMu         sync.RWMutex
	secrets           []string
	secretReplacer    atomic.Pointer[strings.Replacer]
	failHandlerMu     sync.RWMutex
	onOutboundFailure func(outboundTag, errLine string)
	failThrottleMu    sync.Mutex
	lastFailEmit      map[string]time.Time

	tsStatusMu   sync.RWMutex
	tsAuthURL    string
	tsLastError  string
	tsUpdatedAt  time.Time
	tsStatusPath string

	androidSandboxOnce sync.Once
	androidSandboxSem  chan struct{}
}

func (o *Orchestrator) acquireAndroidSandboxSlot(ctx context.Context) (func(), error) {
	o.androidSandboxOnce.Do(func() {
		o.androidSandboxSem = make(chan struct{}, 1)
	})
	select {
	case o.androidSandboxSem <- struct{}{}:
		return func() { <-o.androidSandboxSem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func androidSandboxExtraEnv(androidMode bool, protectPath, androidNetIfPath string) []string {
	if !androidMode {
		return nil
	}
	var env []string
	if p := strings.TrimSpace(protectPath); p != "" {
		env = append(env, "PRISMRAY_PROTECT_PATH="+p)
	}
	if np := strings.TrimSpace(androidNetIfPath); np != "" {
		env = append(env, "PRISMRAY_ANDROID_NETIF_PATH="+np)
	}
	return env
}

// SetCoreMemoryTuning overrides GOMEMLIMIT and GOGC for managed sing-box child processes.
func (o *Orchestrator) SetCoreMemoryTuning(memLimit string, gcPercent int) {
	memLimit = strings.TrimSpace(memLimit)
	o.mu.Lock()
	if o.coreMemLimit != memLimit || o.coreGoGC != gcPercent {
		o.coreMemLimit = memLimit
		o.coreGoGC = gcPercent
		// Force next Apply/reconcile to respawn sing-box with updated GOMEMLIMIT/GOGC.
		o.topologyHash = ""
	}
	o.mu.Unlock()
}

// CoreControlEndpoint returns the authenticated local control-plane address and token
// for PrismRay's unified sing-box wrapper (used for live Tailscale Exit Node / Ping / Logout / Taildrop).
func (o *Orchestrator) CoreControlEndpoint() (addr, token string) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	if !o.running {
		return "", ""
	}
	return o.coreCtrlAddr, o.coreCtrlToken
}

// TailscaleStatusToken returns the per-launch token embedded in tailscale-status.json so
// sudo-elevated TUN launches match live Tailscale snapshots reliably even when sbProc.pid is sudo's PID.
func (o *Orchestrator) TailscaleStatusToken() string {
	o.mu.RLock()
	defer o.mu.RUnlock()
	if !o.running {
		return ""
	}
	return o.tailscaleStatusToken
}

// TailscaleLogTelemetry returns the latest Tailscale authentication URL and error extracted from sing-box logs.
func (o *Orchestrator) TailscaleLogTelemetry() (authURL, lastError string, updatedAt time.Time) {
	o.tsStatusMu.RLock()
	defer o.tsStatusMu.RUnlock()
	return o.tsAuthURL, o.tsLastError, o.tsUpdatedAt
}

func (o *Orchestrator) resetTailscaleTelemetry(statusPath string) {
	o.tsStatusMu.Lock()
	prevPath := o.tsStatusPath
	o.tsAuthURL = ""
	o.tsLastError = ""
	o.tsUpdatedAt = time.Time{}
	o.tsStatusPath = strings.TrimSpace(statusPath)
	o.tsStatusMu.Unlock()
	if prevPath != "" {
		_ = os.Remove(prevPath)
	}
	if statusPath != "" && statusPath != prevPath {
		_ = os.Remove(statusPath)
	}
}

// SetOutboundFailureHandler registers an asynchronous callback notified when sing-box logs
// a connection/dial failure on a node outbound (used for zero-idle-cost reactive fast failover).
func (o *Orchestrator) SetOutboundFailureHandler(fn func(outboundTag, errLine string)) {
	o.failHandlerMu.Lock()
	o.onOutboundFailure = fn
	o.failHandlerMu.Unlock()
}

// New constructs a new Orchestrator.
func New(opts Options) *Orchestrator {
	workDir := strings.TrimSpace(opts.WorkDir)
	if workDir == "" {
		workDir = os.TempDir()
	}
	logCap := opts.LogCapacity
	if logCap <= 0 {
		logCap = defaultLogCapacity
	}
	readyTimeout := opts.ReadyTimeout
	if readyTimeout <= 0 {
		readyTimeout = defaultReadyWait
	}
	return &Orchestrator{
		workDir:         workDir,
		singBoxBinary:   strings.TrimSpace(opts.SingBoxBinary),
		xrayBinary:      strings.TrimSpace(opts.XrayBinary),
		readyTimeout:    readyTimeout,
		includedTags:    map[string]bool{},
		groupSelections: map[string]string{},
		logs:            make([]LogEntry, logCap),
		subscribers:     make(map[uint64]chan LogEntry),
	}
}

// SetBinaries overrides configured sing-box and Xray binary paths.
func (o *Orchestrator) SetBinaries(singBoxPath, xrayPath string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if s := strings.TrimSpace(singBoxPath); s != "" {
		o.singBoxBinary = s
	}
	if x := strings.TrimSpace(xrayPath); x != "" {
		o.xrayBinary = x
	}
}

// ResolveSingBoxBinary locates the sing-box executable across configured paths,
// Android nativeLibraryDir, executable sidecars, development cores, and PATH.
func (o *Orchestrator) ResolveSingBoxBinary() (string, error) {
	o.mu.RLock()
	configured := o.singBoxBinary
	o.mu.RUnlock()
	return ResolveBinary("sing-box", configured, "PRISMRAY_SINGBOX_BINARY", "libsingbox.so")
}

// ResolveXrayBinary locates the Xray executable across configured paths,
// Android nativeLibraryDir, executable sidecars, development cores, and PATH.
func (o *Orchestrator) ResolveXrayBinary() (string, error) {
	o.mu.RLock()
	configured := o.xrayBinary
	o.mu.RUnlock()
	return ResolveBinary("xray", configured, "PRISMRAY_XRAY_BINARY", "libxray.so")
}

// ResolveBinary finds a core executable across standard deployment layouts.
func ResolveBinary(name, configured, envVar, androidSOName string) (string, error) {
	checkFile := func(p string) (string, bool) {
		p = strings.TrimSpace(p)
		if p == "" {
			return "", false
		}
		abs, err := filepath.Abs(p)
		if err == nil {
			p = abs
		}
		info, err := os.Stat(p)
		if err != nil || info.IsDir() {
			return "", false
		}
		return p, true
	}

	// On Android (API 29+ W^X SELinux), only binaries packaged in nativeLibraryDir
	// are executable; always prioritize PRISMRAY_NATIVE_LIB_DIR over stale data-dir paths.
	if nativeDir := strings.TrimSpace(os.Getenv("PRISMRAY_NATIVE_LIB_DIR")); nativeDir != "" && androidSOName != "" {
		if p, ok := checkFile(filepath.Join(nativeDir, androidSOName)); ok {
			return p, nil
		}
	}
	if configured != "" {
		if p, ok := checkFile(configured); ok {
			return p, nil
		}
	}
	if envVar != "" {
		if p, ok := checkFile(os.Getenv(envVar)); ok {
			return p, nil
		}
	}

	var dirs []string
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		dirs = append(dirs, exeDir, filepath.Join(exeDir, "binaries"), filepath.Join(exeDir, "cores"))
	}
	if cwd, err := os.Getwd(); err == nil {
		dirs = append(dirs, cwd, filepath.Join(cwd, "cores"), filepath.Join(cwd, "backend", "cores"))
	}
	if runtime.GOOS == "linux" {
		dirs = append(dirs, "/usr/lib/prismray-server", "/usr/lib/prismray")
	}

	candidates := []string{name}
	if runtime.GOOS == "windows" {
		candidates = append([]string{name + ".exe"}, candidates...)
	}
	for _, dir := range dirs {
		for _, c := range candidates {
			if p, ok := checkFile(filepath.Join(dir, c)); ok {
				return p, nil
			}
		}
		// Match versioned dev bundles like backend/cores/<name>/v*/<name>
		pattern := filepath.Join(dir, name, "*", name)
		if runtime.GOOS == "windows" {
			pattern += ".exe"
		}
		if matches, err := filepath.Glob(pattern); err == nil && len(matches) > 0 {
			sort.Strings(matches)
			for i := len(matches) - 1; i >= 0; i-- {
				if p, ok := checkFile(matches[i]); ok {
					return p, nil
				}
			}
		}
	}

	if looked, err := exec.LookPath(name); err == nil {
		if p, ok := checkFile(looked); ok {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s binary not found", name)
}

// Apply reconciles the running sing-box + Xray stack to match the supplied configuration snapshot.
// When the underlying topology is unchanged and only ActiveNodeID / ActiveGroupID / group SelectedNodeID
// moved between loaded tags, it performs a zero-interruption Clash API hot-switch without restarting TUN.
func (o *Orchestrator) Apply(ctx context.Context, in ApplyInput) (Status, error) {
	o.opMu.Lock()
	defer o.opMu.Unlock()
	return o.applyLocked(ctx, in, true)
}

func (o *Orchestrator) applyLocked(ctx context.Context, in ApplyInput, allowRollback bool) (Status, error) {
	o.registerSecrets(in)

	if in.MixedPort <= 0 {
		in.MixedPort = 10808
	}
	sbBin, err := o.ResolveSingBoxBinary()
	if err != nil {
		o.setLastError(err.Error())
		return o.Status(), err
	}
	includeNaive := sbcfg.CronetAvailable(sbBin)

	topoHash, err := topologyFingerprint(in, includeNaive)
	if err != nil {
		return o.Status(), err
	}

	// Zero-interruption Clash API hot-switch path when already running & topology matches.
	if o.tryHotSwitch(ctx, in, topoHash) {
		o.mu.Lock()
		cp := in
		o.lastApplyInput = &cp
		o.mu.Unlock()
		return o.Status(), nil
	}

	if in.ClashAPIPort <= 0 {
		p, err := freePort()
		if err != nil {
			o.setLastError(err.Error())
			return o.Status(), err
		}
		in.ClashAPIPort = p
	}
	if strings.TrimSpace(in.ClashAPISecret) == "" {
		in.ClashAPISecret = randomHexSecret(16)
		o.registerLiteralSecret(in.ClashAPISecret)
	}

	var xrayMark uint32
	if !in.AndroidMode && runtime.GOOS == "linux" {
		if in.EnableTUN && in.TProxyPort == 0 && strings.TrimSpace(in.RouterTUNStack) == "" {
			xrayMark = sbcfg.LinuxAutoRedirectOutputMark
		} else if (in.TProxyPort > 0 || strings.TrimSpace(in.RouterTUNStack) != "") && in.DefaultMark != 0 {
			// Match sing-box default_mark on Linux TPROXY / LAN-relay TUN so Xray sidecar traffic never loops.
			xrayMark = in.DefaultMark
		}
	}

	// Allocate loopback SOCKS5 bridge ports for Xray-exclusive nodes.
	var xraySpecs []xraycfg.BridgeSpec
	bridgePorts := map[string]int{}
	for _, n := range in.Nodes {
		if n == nil || n.ID == "" || !n.RequiresXray() {
			continue
		}
		if n.Protocol == config.ProtocolNaive && !includeNaive {
			continue
		}
		port, err := freePort()
		if err != nil {
			o.setLastError(err.Error())
			return o.Status(), err
		}
		bridgePorts[n.ID] = port
		xraySpecs = append(xraySpecs, xraycfg.BridgeSpec{Node: n, ListenPort: port})
	}

	_ = os.MkdirAll(o.workDir, 0o700)

	var xrayBin string
	var xrayJSON []byte
	var xrayCfgPath string
	var xrayUseSudo bool
	if len(xraySpecs) > 0 {
		xrayBin, err = o.ResolveXrayBinary()
		if err != nil {
			o.setLastError(fmt.Sprintf("Xray coprocessor required by nodes (%d): %v", len(xraySpecs), err))
			return o.Status(), err
		}
		xrayDefaultMark := uint32(0)
		if xrayMark != 0 {
			if tun.HasMarkCapability(xrayBin) {
				xrayDefaultMark = xrayMark
			} else if len(in.SudoPassword) > 0 {
				xrayDefaultMark = xrayMark
				xrayUseSudo = true
			}
		}
		xrayIface := ""
		if !in.AndroidMode && (runtime.GOOS == "linux" || runtime.GOOS == "darwin") {
			xrayIface = strings.TrimSpace(in.DefaultInterface)
		}
		xrayDoc, err := xraycfg.GenerateSidecarConfigWithInterface(xraySpecs, mapXrayLogLevel(in.Routing.LogLevel), xrayDefaultMark, xrayIface)
		if err != nil {
			o.setLastError(err.Error())
			return o.Status(), err
		}
		xrayJSON, err = xrayDoc.ToJSON()
		if err != nil {
			o.setLastError(err.Error())
			return o.Status(), err
		}
		xrayCfgPath = filepath.Join(o.workDir, "xray-sidecar.json")
		if err := fileutil.WritePrivate(xrayCfgPath, xrayJSON); err != nil {
			o.setLastError(err.Error())
			return o.Status(), err
		}
		if err := runPreflight(ctx, xrayBin, []string{"run", "-test", "-config", xrayCfgPath}); err != nil {
			msg := o.redactString(fmt.Sprintf("xray config check failed: %v", err))
			o.AppendLog("xray", "error", msg)
			o.setLastError(msg)
			return o.Status(), errors.New(msg)
		}
	}

	var appPackages []string
	var appSocksPort int
	var appSocksSecret string
	if in.AndroidMode {
		appPackages = collectAndroidRulePackages(in.Routing)
		if len(appPackages) > 0 {
			p, portErr := freePort()
			if portErr != nil {
				o.setLastError(portErr.Error())
				return o.Status(), portErr
			}
			appSocksPort = p
			appSocksSecret = randomHexSecret(16)
			o.registerLiteralSecret(appSocksSecret)
		}
	}

	if in.Tailscale != nil && in.Tailscale.AuthKey != "" {
		o.registerLiteralSecret(in.Tailscale.AuthKey)
	}
	compiled, err := sbcfg.Compile(sbcfg.CompileInput{
		Nodes:                 in.Nodes,
		Groups:                in.Groups,
		Listeners:             in.Listeners,
		Routing:               in.Routing,
		RuleSets:              in.RuleSets,
		ActiveNodeID:          in.ActiveNodeID,
		ActiveGroupID:         in.ActiveGroupID,
		MixedListen:           in.MixedListen,
		MixedPort:             in.MixedPort,
		DefaultInterface:      in.DefaultInterface,
		SecondaryNICSubnets:   in.SecondaryNICSubnets,
		TProxyListen:          in.TProxyListen,
		TProxyPort:            in.TProxyPort,
		RouterTUNStack:        in.RouterTUNStack,
		DNSListen:             in.DNSListen,
		DNSPort:               in.DNSPort,
		DefaultMark:           in.DefaultMark,
		ClashAPIPort:          in.ClashAPIPort,
		ClashAPISecret:        in.ClashAPISecret,
		EnableTUN:             in.EnableTUN,
		TUNStack:              in.TUNStack,
		MultiNIC:              in.MultiNIC,
		AndroidMode:           in.AndroidMode,
		ProtectPath:           in.ProtectPath,
		AndroidAppSocksPort:   appSocksPort,
		AndroidAppSocksSecret: appSocksSecret,
		AndroidAppPackages:    appPackages,
		XrayBridgePorts:       bridgePorts,
		IncludeNaive:          includeNaive,
		CacheFilePath:         filepath.Join(o.workDir, "cache.db"),
		HighLatencyMS:         in.HighLatencyMS,
		ProbeURL:              in.ProbeURL,
		ConnectTimeoutSeconds: in.ConnectTimeoutSeconds,
		ResolvedNodeIPs:       in.ResolvedNodeIPs,
		Tailscale:             in.Tailscale,
		TailscaleStateDir:     in.TailscaleStateDir,
		SystemTailscale:       in.SystemTailscale,
		SystemZeroTier:        in.SystemZeroTier,
		TUNExcludeInterfaces:  in.TUNExcludeInterfaces,
	})
	if err != nil {
		msg := o.redactString(err.Error())
		o.setLastError(msg)
		return o.Status(), errors.New(msg)
	}

	sbCfgPath := filepath.Join(o.workDir, "sing-box.json")
	if err := fileutil.WritePrivate(sbCfgPath, compiled.Raw); err != nil {
		o.setLastError(err.Error())
		return o.Status(), err
	}
	if err := runPreflight(ctx, sbBin, []string{"check", "-c", sbCfgPath}); err != nil {
		msg := o.redactString(fmt.Sprintf("sing-box config check failed: %v", err))
		o.AppendLog("sing-box", "error", msg)
		o.setLastError(msg)
		return o.Status(), errors.New(msg)
	}

	o.mu.RLock()
	wasRunning := o.running
	prevTUN := o.tunEnabled
	var prevApply *ApplyInput
	if wasRunning && o.lastApplyInput != nil {
		cp := *o.lastApplyInput
		prevApply = &cp
	}
	var prevSudoPass []byte
	if o.singBoxProc != nil && len(o.singBoxProc.sudoPass) > 0 {
		prevSudoPass = append([]byte(nil), o.singBoxProc.sudoPass...)
	}
	o.mu.RUnlock()
	defer func() {
		for i := range prevSudoPass {
			prevSudoPass[i] = 0
		}
	}()
	cleanupSudoPass := in.SudoPassword
	if len(cleanupSudoPass) == 0 {
		cleanupSudoPass = prevSudoPass
	}

	rollbackOnFailure := func(origErr error) (Status, error) {
		if allowRollback && prevApply != nil {
			o.AppendLog("system", "warn", "新配置启动失败，正在自动回滚并恢复先前运行中的核心配置")
			rbCtx, rbCancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer rbCancel()
			if _, rbErr := o.applyLocked(rbCtx, *prevApply, false); rbErr != nil {
				o.AppendLog("system", "error", "自动回滚启动先前配置失败: "+rbErr.Error())
			}
		}
		return o.Status(), origErr
	}

	// Preflight succeeded; tear down any currently running processes cleanly before starting the new topology.
	o.stopLocked()
	if in.Tailscale != nil && in.Tailscale.Enabled {
		o.resetTailscaleTelemetry(in.TailscaleStatusPath)
	} else {
		o.resetTailscaleTelemetry("")
	}

	if (in.EnableTUN || prevTUN) && !in.AndroidMode {
		_ = tun.CleanupStaleRoutes(ctx, cleanupSudoPass)
	}
	if !in.AndroidMode && (runtime.GOOS == "linux" || runtime.GOOS == "darwin") {
		cleanupOrphanedCore(sbCfgPath, cleanupSudoPass)
		if xrayCfgPath != "" {
			cleanupOrphanedCore(xrayCfgPath, cleanupSudoPass)
		}
	}

	var xProc *managedProc
	if len(xraySpecs) > 0 {
		if xrayUseSudo {
			xProc, err = o.startProcessWithSudo("xray", xrayBin, []string{"run", "-config", xrayCfgPath}, in.SudoPassword)
		} else {
			xProc, err = o.startProcess("xray", xrayBin, []string{"run", "-config", xrayCfgPath})
		}
		if err != nil {
			msg := o.redactString(fmt.Sprintf("failed to start xray coprocessor: %v", err))
			o.setLastError(msg)
			return rollbackOnFailure(errors.New(msg))
		}
		xProc.cfgPath = xrayCfgPath
		if err := waitPortOrExit(ctx, xraySpecs[0].ListenPort, 3*time.Second, xProc.doneCh); err != nil {
			_ = terminateAndWait(xProc, 2*time.Second)
			msg := o.redactString(fmt.Sprintf("xray coprocessor failed to become ready: %v", err))
			o.AppendLog("xray", "error", msg)
			o.setLastError(msg)
			return rollbackOnFailure(errors.New(msg))
		}
		o.AppendLog("system", "info", fmt.Sprintf("xray v26 coprocessor started for %d node(s)", len(xraySpecs)))
	}

	var sbProc *managedProc
	var sbExtraEnv []string
	var coreCtrlAddr, coreCtrlToken, coreCtrlTokenFile, tsStatusToken string
	cacheDBPath := filepath.Join(o.workDir, "cache.db")
	if in.AndroidMode {
		if strings.TrimSpace(in.ProtectPath) != "" {
			sbExtraEnv = append(sbExtraEnv, "PRISMRAY_PROTECT_PATH="+strings.TrimSpace(in.ProtectPath))
		}
		if strings.TrimSpace(in.AndroidNetIfPath) != "" {
			sbExtraEnv = append(sbExtraEnv, "PRISMRAY_ANDROID_NETIF_PATH="+strings.TrimSpace(in.AndroidNetIfPath))
		}
	}
	useSudo := in.EnableTUN && !in.AndroidMode && (runtime.GOOS == "linux" || runtime.GOOS == "darwin") && !tun.CheckPrivilege(sbBin).ReadyWithoutPassword && len(in.SudoPassword) > 0
	if !useSudo {
		if f, oErr := os.OpenFile(cacheDBPath, os.O_RDWR, 0); oErr != nil {
			if os.IsPermission(oErr) {
				// Stale root-owned cache.db from an abruptly terminated sudo TUN session would wedge non-sudo startup.
				_ = os.Remove(cacheDBPath)
			}
		} else {
			_ = f.Close()
		}
	} else {
		sbExtraEnv = append(sbExtraEnv, "PRISMRAY_CACHE_DB_PATH="+cacheDBPath)
	}
	if in.Tailscale != nil && in.Tailscale.Enabled {
		tsStatusToken = randomHexSecret(16)
		sbExtraEnv = append(sbExtraEnv, "PRISMRAY_TAILSCALE_STATUS_TOKEN="+tsStatusToken)
		if strings.TrimSpace(in.TailscaleStatusPath) != "" {
			sbExtraEnv = append(sbExtraEnv, "PRISMRAY_TAILSCALE_STATUS_PATH="+strings.TrimSpace(in.TailscaleStatusPath))
		}
		if strings.TrimSpace(in.TailscaleStateDir) != "" {
			sbExtraEnv = append(sbExtraEnv, "PRISMRAY_TAILSCALE_STATE_DIR="+strings.TrimSpace(in.TailscaleStateDir))
		}
		if ctrlPort, portErr := freePort(); portErr == nil && ctrlPort > 0 {
			coreCtrlAddr = fmt.Sprintf("127.0.0.1:%d", ctrlPort)
			coreCtrlToken = randomHexSecret(32)
			o.registerLiteralSecret(coreCtrlToken)
			sbExtraEnv = append(sbExtraEnv, "PRISMRAY_CORE_CTRL_ADDR="+coreCtrlAddr)
			if useSudo {
				// Never pass the bearer secret in sudo argv (visible via ps / auth.log); write a 0600 temp file
				// that the unified sing-box wrapper reads and immediately unlinks on startup.
				tokPath := filepath.Join(o.workDir, ".core-ctrl-"+randomHexSecret(6))
				if wErr := fileutil.WritePrivate(tokPath, []byte(coreCtrlToken)); wErr == nil {
					coreCtrlTokenFile = tokPath
					sbExtraEnv = append(sbExtraEnv, "PRISMRAY_CORE_CTRL_TOKEN_FILE="+tokPath)
				}
			} else {
				sbExtraEnv = append(sbExtraEnv, "PRISMRAY_CORE_CTRL_TOKEN="+coreCtrlToken)
			}
		}
	}
	o.mu.RLock()
	coreMemLimit := o.coreMemLimit
	coreGoGC := o.coreGoGC
	o.mu.RUnlock()
	if coreMemLimit != "" {
		sbExtraEnv = append(sbExtraEnv, "GOMEMLIMIT="+coreMemLimit)
	}
	if coreGoGC > 0 {
		sbExtraEnv = append(sbExtraEnv, fmt.Sprintf("GOGC=%d", coreGoGC))
	}

	var bootStderr stderrTail
	onSingBoxLine := func(line string) {
		bootStderr.Add(line)
		o.AppendLog("sing-box", "", line)
	}
	if useSudo {
		// Pass non-secret paths & addr via env wrapper when elevating with sudo.
		if len(sbExtraEnv) > 0 {
			sudoArgs := append([]string{}, sbExtraEnv...)
			sudoArgs = append(sudoArgs, sbBin, "run", "-c", sbCfgPath)
			sbProc, err = o.startProcessWithSudoHook("sing-box", "/usr/bin/env", sudoArgs, in.SudoPassword, onSingBoxLine)
		} else {
			sbProc, err = o.startProcessWithSudoHook("sing-box", sbBin, []string{"run", "-c", sbCfgPath}, in.SudoPassword, onSingBoxLine)
		}
	} else {
		sbProc, err = spawnCmdWithEnv("sing-box", sbBin, []string{"run", "-c", sbCfgPath}, nil, sbExtraEnv, onSingBoxLine)
	}
	if err != nil {
		if coreCtrlTokenFile != "" {
			_ = os.Remove(coreCtrlTokenFile)
		}
		_ = terminateAndWait(xProc, 2*time.Second)
		msg := o.redactString(fmt.Sprintf("failed to start sing-box: %v", err))
		o.setLastError(msg)
		return rollbackOnFailure(errors.New(msg))
	}
	sbProc.cfgPath = sbCfgPath

	clashClient := clashapi.New(fmt.Sprintf("127.0.0.1:%d", in.ClashAPIPort), in.ClashAPISecret)
	if err := waitClashReady(ctx, clashClient, o.readyTimeout, sbProc.doneCh); err != nil {
		if coreCtrlTokenFile != "" {
			_ = os.Remove(coreCtrlTokenFile)
		}
		_ = terminateAndWait(sbProc, 2*time.Second)
		_ = terminateAndWait(xProc, 2*time.Second)
		detail := bootStderr.Summary(o.redactString)
		msg := o.redactString(fmt.Sprintf("sing-box failed to start: %v", err))
		if detail != "" {
			msg = fmt.Sprintf("%s (%s)", msg, detail)
		}
		o.AppendLog("sing-box", "error", msg)
		o.setLastError(msg)
		return rollbackOnFailure(errors.New(msg))
	}
	if coreCtrlTokenFile != "" {
		_ = os.Remove(coreCtrlTokenFile)
	}

	// Guard against sing-box cache.db resurrecting a stale selection (such as "block-out"
	// from an earlier Kill Switch trip) after switching to keep_retrying or changing targets.
	if compiled.ActiveTag != "" {
		syncCtx, syncCancel := context.WithTimeout(ctx, 3*time.Second)
		if pResp, pErr := clashClient.GetProxies(syncCtx); pErr == nil && pResp != nil {
			if proxyInfo, ok := pResp.Proxies["proxy"]; ok && proxyInfo.Now != "" && proxyInfo.Now != compiled.ActiveTag {
				_ = clashClient.SelectProxy(syncCtx, "proxy", compiled.ActiveTag)
			}
		}
		syncCancel()
	}

	selMap := make(map[string]string, len(in.Groups))
	for _, g := range in.Groups {
		if target := desiredGroupTargetTag(g, compiled.IncludedTags); target != "" {
			selMap[g.ID] = target
		}
	}

	o.mu.Lock()
	o.singBoxProc = sbProc
	o.xrayProc = xProc
	o.running = true
	o.stopping = false
	o.startedAt = time.Now()
	o.topologyHash = topoHash
	o.includedTags = compiled.IncludedTags
	o.groupSelections = selMap
	o.lbShardTargets = compiled.LBShardTargets
	o.activeNodeID = in.ActiveNodeID
	o.activeGroupID = in.ActiveGroupID
	o.activeTag = compiled.ActiveTag
	o.tunEnabled = in.EnableTUN
	o.androidMode = in.AndroidMode
	o.mixedPort = in.MixedPort
	o.appSocksPort = appSocksPort
	o.appSocksSecret = appSocksSecret
	o.appPackages = append([]string(nil), appPackages...)
	o.clashAPIPort = in.ClashAPIPort
	o.clashAPISecret = in.ClashAPISecret
	if o.clash != nil && o.clash != clashClient {
		o.clash.CloseIdleConnections()
	}
	o.clash = clashClient
	o.coreCtrlAddr = coreCtrlAddr
	o.coreCtrlToken = coreCtrlToken
	o.tailscaleStatusToken = tsStatusToken
	o.skippedNaive = compiled.SkippedNaive
	o.resolvedSB = sbBin
	o.resolvedXray = xrayBin
	cpApply := in
	o.lastApplyInput = &cpApply
	o.lastError = ""
	o.mu.Unlock()

	o.watchExit(sbProc, "sing-box")
	if xProc != nil {
		o.watchExit(xProc, "xray")
	}

	o.AppendLog("system", "info", fmt.Sprintf("sing-box active (tag=%s, tun=%v, mixed=%d)", compiled.ActiveTag, in.EnableTUN, in.MixedPort))
	return o.Status(), nil
}

func desiredGroupTargetTag(g storage.Group, included map[string]bool) string {
	strat := storage.CanonicalGroupStrategy(g.Strategy)
	switch strat {
	case "selector":
		if g.SelectedNodeID == "" {
			return ""
		}
		if strings.TrimSpace(g.DetourID) != "" {
			if scoped := sbcfg.GroupScopedNodeTag(g.SelectedNodeID, g.ID); included[scoped] {
				return scoped
			}
		}
		if ntag := sbcfg.NodeTag(g.SelectedNodeID); included[ntag] {
			return ntag
		}
		return ""
	case "urltest", "failover":
		if g.ManualPin && g.SelectedNodeID != "" {
			if strings.TrimSpace(g.DetourID) != "" {
				if scoped := sbcfg.GroupScopedNodeTag(g.SelectedNodeID, g.ID); included[scoped] {
					return scoped
				}
			}
			if ntag := sbcfg.NodeTag(g.SelectedNodeID); included[ntag] {
				return ntag
			}
		}
		if autoTag := sbcfg.GroupAutoTag(g.ID); included[autoTag] {
			return autoTag
		}
		return ""
	default:
		return ""
	}
}

func (o *Orchestrator) tryHotSwitch(ctx context.Context, in ApplyInput, newTopoHash string) bool {
	o.mu.RLock()
	running := o.running
	prevHash := o.topologyHash
	included := o.includedTags
	clash := o.clash
	sbProc := o.singBoxProc
	xProc := o.xrayProc
	prevSelections := make(map[string]string, len(o.groupSelections))
	for k, v := range o.groupSelections {
		prevSelections[k] = v
	}
	o.mu.RUnlock()

	if !running || clash == nil || sbProc == nil || prevHash != newTopoHash {
		return false
	}
	if !processAlive(sbProc) || (xProc != nil && !processAlive(xProc)) {
		return false
	}

	var targetTag string
	if in.ActiveGroupID != "" && included[sbcfg.GroupTag(in.ActiveGroupID)] {
		targetTag = sbcfg.GroupTag(in.ActiveGroupID)
	} else if in.ActiveNodeID != "" && included[sbcfg.NodeTag(in.ActiveNodeID)] {
		targetTag = sbcfg.NodeTag(in.ActiveNodeID)
	} else {
		return false
	}

	nextSelections := make(map[string]string, len(in.Groups))
	for _, g := range in.Groups {
		desired := desiredGroupTargetTag(g, included)
		if desired == "" {
			continue
		}
		nextSelections[g.ID] = desired
		if desired == prevSelections[g.ID] {
			continue
		}
		gtag := sbcfg.GroupTag(g.ID)
		if !included[gtag] || !included[desired] {
			continue
		}
		if err := clash.SelectProxy(ctx, gtag, desired); err != nil {
			return false
		}
	}

	if err := clash.SelectProxy(ctx, "proxy", targetTag); err != nil {
		return false
	}

	o.mu.Lock()
	o.activeNodeID = in.ActiveNodeID
	o.activeGroupID = in.ActiveGroupID
	o.activeTag = targetTag
	o.groupSelections = nextSelections
	o.lastError = ""
	o.mu.Unlock()

	o.AppendLog("system", "info", fmt.Sprintf("hot-switched active outbound to %s via Clash API without restarting TUN", targetTag))
	return true
}

// HotSwitch switches a selector group member on the live sing-box instance without restarting.
func (o *Orchestrator) HotSwitch(ctx context.Context, selectorTag, targetTag string) error {
	o.opMu.Lock()
	defer o.opMu.Unlock()

	o.mu.RLock()
	running := o.running
	clash := o.clash
	included := o.includedTags
	o.mu.RUnlock()

	if !running || clash == nil {
		return fmt.Errorf("proxy core is not running")
	}
	if !included[selectorTag] || !included[targetTag] {
		return fmt.Errorf("selector %q or target %q not loaded in active topology", selectorTag, targetTag)
	}
	if err := clash.SelectProxy(ctx, selectorTag, targetTag); err != nil {
		return err
	}

	o.mu.Lock()
	if selectorTag == "proxy" {
		o.activeTag = targetTag
		if strings.HasPrefix(targetTag, "node-") {
			o.activeNodeID = strings.TrimPrefix(targetTag, "node-")
			o.activeGroupID = ""
		} else if strings.HasPrefix(targetTag, "group-") {
			o.activeGroupID = strings.TrimPrefix(targetTag, "group-")
			o.activeNodeID = ""
		}
	} else if strings.HasPrefix(selectorTag, "group-") && !strings.HasSuffix(selectorTag, "-auto") {
		gid := strings.TrimPrefix(selectorTag, "group-")
		o.groupSelections[gid] = targetTag
	}
	o.mu.Unlock()
	return nil
}

// ProbeGroupDelay invokes Clash API GET /group/{groupTag}/delay against the running sing-box instance,
// concurrently testing all members and immediately updating urltest selection.
func (o *Orchestrator) ProbeGroupDelay(ctx context.Context, groupTag, testURL string, timeoutMS int) (map[string]int, error) {
	o.mu.RLock()
	running := o.running
	clash := o.clash
	included := o.includedTags
	o.mu.RUnlock()
	if !running || clash == nil {
		return nil, fmt.Errorf("proxy core is not running")
	}
	if !included[groupTag] {
		return nil, fmt.Errorf("group %q not loaded in active topology", groupTag)
	}
	return clash.ProbeGroupDelay(ctx, groupTag, testURL, timeoutMS)
}

// ProbeProxyDelay invokes Clash API GET /proxies/{tag}/delay against a single loaded outbound tag.
func (o *Orchestrator) ProbeProxyDelay(ctx context.Context, tag, testURL string, timeoutMS int) (int, error) {
	o.mu.RLock()
	running := o.running
	clash := o.clash
	included := o.includedTags
	o.mu.RUnlock()
	if !running || clash == nil {
		return 0, fmt.Errorf("proxy core is not running")
	}
	if !included[tag] {
		return 0, fmt.Errorf("proxy %q not loaded in active topology", tag)
	}
	return clash.ProbeDelay(ctx, tag, testURL, timeoutMS)
}

// HasLoadedTag reports whether outbound/group tag exists in the active compiled sing-box topology.
func (o *Orchestrator) HasLoadedTag(tag string) bool {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.running && o.includedTags != nil && o.includedTags[tag]
}

// LoadedTags returns a snapshot of all compiled outbound/group tags in the active sing-box topology.
func (o *Orchestrator) LoadedTags() []string {
	o.mu.RLock()
	defer o.mu.RUnlock()
	if !o.running || len(o.includedTags) == 0 {
		return nil
	}
	out := make([]string, 0, len(o.includedTags))
	for tag := range o.includedTags {
		out = append(out, tag)
	}
	sort.Strings(out)
	return out
}

// SetLBShardsBlocked switches every shard selector wrapper of the specified load-balance group
// to block-out (when blocked=true) or back to its primary healthy shard member (when blocked=false).
func (o *Orchestrator) SetLBShardsBlocked(ctx context.Context, groupID string, blocked bool) {
	groupID = strings.TrimSpace(groupID)
	if groupID == "" {
		return
	}
	o.mu.RLock()
	running := o.running
	clash := o.clash
	included := o.includedTags
	targets := append([]string(nil), o.lbShardTargets[groupID]...)
	o.mu.RUnlock()
	if !running || clash == nil || len(targets) == 0 {
		return
	}
	for i, memberTag := range targets {
		selTag := sbcfg.LBShardSelectorTag(groupID, i)
		if !included[selTag] {
			continue
		}
		desired := memberTag
		if blocked {
			desired = sbcfg.BlockOutboundTag
		}
		if !included[desired] {
			continue
		}
		_ = clash.SelectProxy(ctx, selTag, desired)
	}
}

// RestoreAllLBShards unblocks every load-balance shard selector back to its default healthy member.
func (o *Orchestrator) RestoreAllLBShards(ctx context.Context) {
	o.mu.RLock()
	running := o.running
	clash := o.clash
	included := o.includedTags
	snapshot := make(map[string][]string, len(o.lbShardTargets))
	for gid, targets := range o.lbShardTargets {
		snapshot[gid] = append([]string(nil), targets...)
	}
	o.mu.RUnlock()
	if !running || clash == nil || len(snapshot) == 0 {
		return
	}
	for gid, targets := range snapshot {
		for i, memberTag := range targets {
			selTag := sbcfg.LBShardSelectorTag(gid, i)
			if included[selTag] && included[memberTag] {
				_ = clash.SelectProxy(ctx, selTag, memberTag)
			}
		}
	}
}

// Stop terminates both sing-box and any active Xray coprocessor cleanly.
func (o *Orchestrator) Stop() error {
	o.opMu.Lock()
	defer o.opMu.Unlock()
	o.stopLocked()
	return nil
}

// Close implements io.Closer.
func (o *Orchestrator) Close() error {
	return o.Stop()
}

func (o *Orchestrator) stopLocked() {
	o.resetTailscaleTelemetry("")
	o.mu.Lock()
	sbProc := o.singBoxProc
	xProc := o.xrayProc
	wasRunning := o.running
	o.stopping = true
	o.running = false
	o.singBoxProc = nil
	o.xrayProc = nil
	if o.clash != nil {
		o.clash.CloseIdleConnections()
	}
	o.clash = nil
	o.topologyHash = ""
	o.includedTags = map[string]bool{}
	o.lbShardTargets = nil
	o.tunEnabled = false
	o.activeTag = ""
	o.appSocksPort = 0
	o.appSocksSecret = ""
	o.appPackages = nil
	o.mu.Unlock()

	// Allow sing-box up to 5s to cleanly tear down TUN auto_redirect nftables & iproute2 rules
	// before escalating to SIGKILL (important when running non-root via setcap without cached sudo).
	_ = terminateAndWait(sbProc, 5*time.Second)
	_ = terminateAndWait(xProc, 2*time.Second)
	if wasRunning {
		o.AppendLog("system", "info", "proxy cores stopped")
	}
}

// Status returns a point-in-time snapshot of the running cores.
func (o *Orchestrator) Status() Status {
	o.mu.RLock()
	defer o.mu.RUnlock()

	sbUp := processAlive(o.singBoxProc)
	xUp := processAlive(o.xrayProc)
	st := Status{
		Running:         o.running && sbUp,
		SingBoxRunning:  sbUp,
		XrayRunning:     xUp,
		ActiveNodeID:    o.activeNodeID,
		ActiveGroupID:   o.activeGroupID,
		ActiveTag:       o.activeTag,
		TUNEnabled:      o.tunEnabled && sbUp,
		AndroidMode:     o.androidMode,
		MixedPort:       o.mixedPort,
		AppSocksPort:    o.appSocksPort,
		AppSocksSecret:  o.appSocksSecret,
		ClashAPIPort:    o.clashAPIPort,
		LastError:       o.lastError,
		ResolvedSingBox: o.resolvedSB,
		ResolvedXray:    o.resolvedXray,
	}
	if len(o.appPackages) > 0 {
		st.AppPackages = append([]string(nil), o.appPackages...)
	}
	if len(o.skippedNaive) > 0 {
		st.SkippedNaive = append([]string(nil), o.skippedNaive...)
	}
	if o.singBoxProc != nil {
		st.SingBoxPID = o.singBoxProc.pid
	}
	if o.xrayProc != nil {
		st.XrayPID = o.xrayProc.pid
	}
	if st.Running && !o.startedAt.IsZero() {
		st.UptimeSeconds = int64(time.Since(o.startedAt).Seconds())
	}
	return st
}

// ClashClient returns the Clash API client bound to the live sing-box instance, or nil if stopped.
func (o *Orchestrator) ClashClient() *clashapi.Client {
	o.mu.RLock()
	defer o.mu.RUnlock()
	if !o.running {
		return nil
	}
	return o.clash
}

// ResolveLiveGroupSelection queries the live Clash API to resolve a selector/urltest/loadbalance
// group tag to its currently active leaf outbound tag (e.g. "node-<id>").
func (o *Orchestrator) ResolveLiveGroupSelection(ctx context.Context, groupTag string) string {
	client := o.ClashClient()
	if client == nil || strings.TrimSpace(groupTag) == "" {
		return ""
	}
	qctx, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
	defer cancel()
	res, err := client.GetProxies(qctx)
	if err != nil || res == nil || len(res.Proxies) == 0 {
		return ""
	}
	curr := strings.TrimSpace(groupTag)
	seen := map[string]bool{}
	for depth := 0; depth < 6; depth++ {
		if seen[curr] {
			break
		}
		seen[curr] = true
		info, ok := res.Proxies[curr]
		if !ok || strings.TrimSpace(info.Now) == "" {
			break
		}
		curr = strings.TrimSpace(info.Now)
	}
	if curr == strings.TrimSpace(groupTag) {
		return ""
	}
	return curr
}

// ResolveAllGroupSelections queries Clash API once and resolves every top-level policy group
// ("group-<id>") to its currently active leaf node ID (stripping "node-" prefix and "--via-..." suffix).
func (o *Orchestrator) ResolveAllGroupSelections(ctx context.Context) map[string]string {
	client := o.ClashClient()
	if client == nil {
		return nil
	}
	qctx, cancel := context.WithTimeout(ctx, 450*time.Millisecond)
	defer cancel()
	res, err := client.GetProxies(qctx)
	if err != nil || res == nil || len(res.Proxies) == 0 {
		return nil
	}
	out := map[string]string{}
	for tag := range res.Proxies {
		if !strings.HasPrefix(tag, "group-") || strings.HasSuffix(tag, "-auto") || strings.Contains(tag, "--via-") {
			continue
		}
		curr := tag
		seen := map[string]bool{}
		for depth := 0; depth < 6; depth++ {
			if seen[curr] {
				break
			}
			seen[curr] = true
			info, ok := res.Proxies[curr]
			if !ok || strings.TrimSpace(info.Now) == "" {
				break
			}
			curr = strings.TrimSpace(info.Now)
		}
		if strings.HasPrefix(curr, "node-") {
			nid := strings.TrimPrefix(curr, "node-")
			if idx := strings.Index(nid, "--via-"); idx > 0 {
				nid = nid[:idx]
			}
			if nid != "" {
				out[strings.TrimPrefix(tag, "group-")] = nid
			}
		}
	}
	return out
}

func collectAndroidRulePackages(routing ruleset.RoutingProfile) []string {
	if !routing.CustomRulesEnabledOrDefault() {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, cr := range routing.CustomRules {
		if !cr.Enabled {
			continue
		}
		for _, pkg := range cr.PackageName {
			clean := strings.TrimSpace(pkg)
			if clean == "" || seen[clean] {
				continue
			}
			seen[clean] = true
			out = append(out, clean)
		}
	}
	sort.Strings(out)
	return out
}

// LogHistory returns up to limit most recent redacted log entries (all if limit <= 0).
func (o *Orchestrator) LogHistory(limit int) []LogEntry {
	o.logMu.Lock()
	defer o.logMu.Unlock()

	n := o.logCount
	if n == 0 {
		return nil
	}
	if limit > 0 && limit < n {
		n = limit
	}
	capLen := len(o.logs)
	start := (o.logHead - n + capLen) % capLen
	out := make([]LogEntry, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, o.logs[(start+i)%capLen])
	}
	return out
}

// SubscribeLogs registers a live log stream listener and returns a channel alongside its unsubscribe callback.
func (o *Orchestrator) SubscribeLogs() (<-chan LogEntry, func()) {
	ch := make(chan LogEntry, 128)
	id := o.subSeq.Add(1)

	o.logMu.Lock()
	o.subscribers[id] = ch
	o.logMu.Unlock()

	cancel := func() {
		o.logMu.Lock()
		if existing, ok := o.subscribers[id]; ok {
			delete(o.subscribers, id)
			close(existing)
		}
		o.logMu.Unlock()
	}
	return ch, cancel
}

var (
	// Matches full ANSI CSI/OSC escape sequences (ESC[...m etc.).
	ansiEscapeRE = regexp.MustCompile(`\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))`)
	// Matches orphaned SGR color sequences when ESC byte was stripped (e.g. "[36m", "[38;5;184m", "[0m").
	bareSGRRE = regexp.MustCompile(`\[(?:\d{1,3}(?:;\d{1,3})*)m`)
	// Matches sing-box outbound/endpoint node or urltest group tags in log lines
	// (e.g. outbound/vless[node-xxx], endpoint/wireguard[node-xxx], outbound/urltest[group-xxx-auto]).
	outboundNodeLogRE = regexp.MustCompile(`(?:outbound|endpoint)/[a-zA-Z0-9_-]+\[((?:node-|group-)[^\]]+)\]`)
	// Matches Tailscale interactive login URLs logged by sing-box endpoint/tailscale.
	tailscaleAuthURLRE = regexp.MustCompile(`Waiting for authentication:\s*(https?://\S+)`)
)

func isOutboundFailureLine(level, msg string) bool {
	low := strings.ToLower(msg)
	if strings.Contains(low, "i/o timeout") ||
		strings.Contains(low, "context deadline exceeded") ||
		strings.Contains(low, "connection refused") ||
		strings.Contains(low, "network is unreachable") ||
		strings.Contains(low, "no route to host") ||
		strings.Contains(low, "handshake failure") {
		return true
	}
	if strings.Contains(low, "dial ") &&
		(strings.Contains(low, "connection reset by peer") ||
			strings.Contains(low, "unexpected eof") ||
			strings.Contains(low, "broken pipe") ||
			strings.Contains(low, "closed network connection")) {
		return true
	}
	return level == "error" && (strings.Contains(low, "dial ") || strings.Contains(low, "timeout"))
}

var singBoxTimestampPrefixRE = regexp.MustCompile(`^(?:[+-]\d{4}\s+)?\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL)\s+`)

// StripANSI removes ANSI terminal escape codes and orphaned SGR color fragments from log lines.
func StripANSI(s string) string {
	s = ansiEscapeRE.ReplaceAllString(s, "")
	s = bareSGRRE.ReplaceAllString(s, "")
	return s
}

// AppendLog records a structured log entry after stripping ANSI control codes and applying secret redaction.
func (o *Orchestrator) AppendLog(core, level, msg string) {
	msg = strings.TrimSpace(StripANSI(msg))
	if msg == "" {
		return
	}
	// Standalone sing-box CLI on non-root Android always logs a harmless package manager
	// permission warning on startup because Per-App Proxy is handled by Android VpnService.
	if core == "sing-box" &&
		strings.Contains(msg, "initialize package manager") &&
		strings.Contains(msg, "/data/system/packages.xml") {
		return
	}
	msg = o.redactString(msg)
	if level == "" {
		level = inferLogLevel(msg)
	}
	// Remove redundant leading sing-box timestamp + level prefix (e.g. "+0000 2026-11-26 18:06:01 ERROR ")
	// because PrismRay already tags every log entry with local-timezone Timestamp and structured Level.
	if core == "sing-box" {
		if trimmed := strings.TrimSpace(singBoxTimestampPrefixRE.ReplaceAllString(msg, "")); trimmed != "" {
			msg = trimmed
		}
	}
	entry := LogEntry{
		Seq:       o.logSeq.Add(1),
		Timestamp: time.Now().Format(time.RFC3339),
		Core:      core,
		Level:     strings.ToLower(level),
		Message:   msg,
	}

	o.logMu.Lock()
	capLen := len(o.logs)
	o.logs[o.logHead] = entry
	o.logHead = (o.logHead + 1) % capLen
	if o.logCount < capLen {
		o.logCount++
	}
	for _, sub := range o.subscribers {
		select {
		case sub <- entry:
		default:
		}
	}
	o.logMu.Unlock()

	if core == "sing-box" {
		o.inspectTailscaleLog(entry.Level, msg)
	}
	if core == "sing-box" && isOutboundFailureLine(entry.Level, msg) {
		if m := outboundNodeLogRE.FindStringSubmatch(msg); len(m) == 2 {
			tag := m[1]
			now := time.Now()
			o.failThrottleMu.Lock()
			if o.lastFailEmit == nil {
				o.lastFailEmit = make(map[string]time.Time)
			}
			if len(o.lastFailEmit) > 256 {
				cutoff := now.Add(-5 * time.Minute)
				for k, ts := range o.lastFailEmit {
					if ts.Before(cutoff) {
						delete(o.lastFailEmit, k)
					}
				}
			}
			allowEmit := now.Sub(o.lastFailEmit[tag]) >= 500*time.Millisecond
			if allowEmit {
				o.lastFailEmit[tag] = now
			}
			o.failThrottleMu.Unlock()
			if allowEmit {
				o.failHandlerMu.RLock()
				fn := o.onOutboundFailure
				o.failHandlerMu.RUnlock()
				if fn != nil {
					go fn(tag, msg)
				}
			}
		}
	}
}

func (o *Orchestrator) inspectTailscaleLog(level, msg string) {
	low := strings.ToLower(msg)
	if !strings.Contains(low, "tailscale") && !strings.Contains(low, "tsnet") {
		return
	}
	if m := tailscaleAuthURLRE.FindStringSubmatch(msg); len(m) == 2 {
		o.tsStatusMu.Lock()
		o.tsAuthURL = strings.TrimSpace(m[1])
		o.tsUpdatedAt = time.Now().UTC()
		o.tsStatusMu.Unlock()
		return
	}
	if level == "error" || level == "fatal" || strings.Contains(low, "fatal[") || strings.Contains(low, "post-start endpoint/tailscale") {
		o.tsStatusMu.Lock()
		o.tsLastError = msg
		o.tsUpdatedAt = time.Now().UTC()
		o.tsStatusMu.Unlock()
	}
}

// ProbeNodes concurrently measures true proxy round-trip latencies across candidate nodes.
func (o *Orchestrator) ProbeNodes(ctx context.Context, nodes []*config.Node, testURL string, timeout time.Duration) map[string]ProbeResult {
	return o.ProbeNodesWithOptions(ctx, nodes, ProbeOptions{
		Mode:    "urltest",
		TestURL: testURL,
		Timeout: timeout,
	})
}

func normalizeProbeMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "ping", "tcp":
		return "ping"
	case "speed_down", "download":
		return "speed_down"
	case "speed", "bandwidth":
		return "speed"
	case "full", "all":
		return "full"
	default:
		return "urltest"
	}
}

func dialTCPPing(ctx context.Context, n *config.Node, timeout time.Duration) (int64, error) {
	if n == nil || strings.TrimSpace(n.Address) == "" || n.Port < 1 {
		return -1, fmt.Errorf("invalid node address")
	}
	target := net.JoinHostPort(strings.TrimSpace(n.Address), strconv.Itoa(n.Port))
	dialer := &net.Dialer{Timeout: timeout}
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", target)
	elapsed := time.Since(start)
	if err != nil {
		return -1, err
	}
	_ = conn.Close()
	ms := elapsed.Milliseconds()
	if ms < 1 {
		ms = 1
	}
	return ms, nil
}

func roundMbps(bytes int64, d time.Duration) float64 {
	sec := d.Seconds()
	if sec <= 0 || bytes <= 0 {
		return 0
	}
	mbps := float64(bytes) * 8 / sec / 1e6
	return math.Round(mbps*100) / 100
}

// ProbeNodesWithOptions executes TCP ping, URL delay, and/or real up/down bandwidth probes.
func (o *Orchestrator) ProbeNodesWithOptions(ctx context.Context, nodes []*config.Node, opts ProbeOptions) map[string]ProbeResult {
	mode := normalizeProbeMode(opts.Mode)
	testURL := strings.TrimSpace(opts.TestURL)
	if testURL == "" {
		testURL = "https://www.gstatic.com/generate_204"
	}
	speedDownURL := strings.TrimSpace(opts.SpeedDownURL)
	if speedDownURL == "" {
		speedDownURL = defaultSpeedDownURL
	}
	speedUpURL := strings.TrimSpace(opts.SpeedUpURL)
	if speedUpURL == "" {
		speedUpURL = defaultSpeedUpURL
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	timeoutMS := int(timeout.Milliseconds())
	if timeoutMS <= 0 {
		timeoutMS = 5000
	}

	results := make(map[string]ProbeResult, len(nodes))
	seen := make(map[string]bool, len(nodes))
	var validNodes []*config.Node
	for _, n := range nodes {
		if n == nil || n.ID == "" || seen[n.ID] {
			continue
		}
		seen[n.ID] = true
		if err := n.Validate(); err != nil {
			results[n.ID] = ProbeResult{NodeID: n.ID, LatencyMS: -1, PingMS: -1, Mode: mode, Error: err.Error()}
			continue
		}
		validNodes = append(validNodes, n)
	}
	if len(validNodes) == 0 {
		return results
	}

	// Fast TCP handshake RTT mode (and Ping phase for full mode).
	pingMap := make(map[string]int64, len(validNodes))
	if mode == "ping" || mode == "full" {
		var pingMu sync.Mutex
		var wg sync.WaitGroup
		sem := make(chan struct{}, probeConcurrency)
		for _, n := range validNodes {
			n := n
			wg.Add(1)
			go func() {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				ms, err := dialTCPPing(ctx, n, timeout)
				pingMu.Lock()
				pingMap[n.ID] = ms
				if mode == "ping" {
					r := ProbeResult{NodeID: n.ID, PingMS: ms, Mode: mode}
					if err != nil {
						r.LatencyMS = -1
						r.Error = o.redactString(err.Error())
					} else {
						r.LatencyMS = ms
					}
					results[n.ID] = r
				}
				pingMu.Unlock()
			}()
		}
		wg.Wait()
		if mode == "ping" {
			return results
		}
	}

	urlsToCheck := []string{testURL}
	if (mode == "speed" || mode == "speed_down" || mode == "full") && speedDownURL != "" {
		urlsToCheck = append(urlsToCheck, speedDownURL)
	}
	if (mode == "speed" || mode == "full") && speedUpURL != "" {
		urlsToCheck = append(urlsToCheck, speedUpURL)
	}
	for _, uRaw := range urlsToCheck {
		parsedURL, parseErr := url.Parse(uRaw)
		if parseErr != nil || parsedURL.Scheme != "https" || parsedURL.Host == "" {
			for _, n := range validNodes {
				results[n.ID] = ProbeResult{NodeID: n.ID, LatencyMS: -1, Mode: mode, Error: "probe URL must use HTTPS"}
			}
			return results
		}
	}

	sbBin, sbErr := o.ResolveSingBoxBinary()
	if sbErr != nil {
		for _, n := range validNodes {
			results[n.ID] = ProbeResult{NodeID: n.ID, LatencyMS: -1, PingMS: pingMap[n.ID], Mode: mode, Error: sbErr.Error()}
		}
		return results
	}
	includeNaive := sbcfg.CronetAvailable(sbBin)

	var filteredNodes []*config.Node
	for _, n := range validNodes {
		if n.Protocol == config.ProtocolNaive && !includeNaive {
			results[n.ID] = ProbeResult{NodeID: n.ID, LatencyMS: -1, PingMS: pingMap[n.ID], Mode: mode, Error: "libcronet is unavailable for NaiveProxy node"}
			continue
		}
		filteredNodes = append(filteredNodes, n)
	}
	if len(filteredNodes) == 0 {
		return results
	}

	localDNS := strings.TrimSpace(opts.LocalDNS)
	if localDNS == "" {
		localDNS = "223.5.5.5"
	}

	groupDetourID := strings.TrimSpace(opts.GroupDetourID)
	if mode == "speed" || mode == "speed_down" || mode == "full" {
		for start := 0; start < len(filteredNodes); start += speedBatchSize {
			end := start + speedBatchSize
			if end > len(filteredNodes) {
				end = len(filteredNodes)
			}
			batch := o.probeSpeedBatch(ctx, sbBin, includeNaive, filteredNodes[start:end], opts.AllNodes, opts.AllGroups, groupDetourID, mode, testURL, speedDownURL, speedUpURL, localDNS, opts.AndroidMode, opts.ProtectPath, opts.AndroidNetIfPath, opts.DefaultMark, timeout)
			for _, r := range batch {
				if p, ok := pingMap[r.NodeID]; ok {
					r.PingMS = p
				}
				results[r.NodeID] = r
			}
		}
		return results
	}

	// Default urltest mode: live Clash API fast path + single sandbox batch.
	// When GroupDetourID is specified, skip unscoped live node tags so sandbox applies the group detour chain.
	var liveNodes []*config.Node
	var sandboxNodes []*config.Node
	liveClient := o.ClashClient()
	if liveClient != nil && groupDetourID == "" {
		pCtx, pCancel := context.WithTimeout(ctx, 2*time.Second)
		proxiesRes, err := liveClient.GetProxies(pCtx)
		pCancel()
		if err == nil {
			for _, n := range filteredNodes {
				if _, ok := proxiesRes.Proxies[sbcfg.NodeTag(n.ID)]; ok {
					liveNodes = append(liveNodes, n)
					continue
				}
				sandboxNodes = append(sandboxNodes, n)
			}
		} else {
			sandboxNodes = filteredNodes
		}
	} else {
		sandboxNodes = filteredNodes
	}

	var resMu sync.Mutex
	record := func(r ProbeResult) {
		r.Mode = mode
		resMu.Lock()
		results[r.NodeID] = r
		resMu.Unlock()
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, probeConcurrency)

	for _, n := range liveNodes {
		n := n
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			delay, err := liveClient.ProbeDelay(ctx, sbcfg.NodeTag(n.ID), testURL, timeoutMS)
			if err != nil {
				record(ProbeResult{NodeID: n.ID, LatencyMS: -1, Error: o.redactString(err.Error())})
				return
			}
			record(ProbeResult{NodeID: n.ID, LatencyMS: int64(delay)})
		}()
	}

	if len(sandboxNodes) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			batch := o.probeInSingleSandbox(ctx, sbBin, includeNaive, sandboxNodes, opts.AllNodes, opts.AllGroups, groupDetourID, testURL, localDNS, opts.AndroidMode, opts.ProtectPath, opts.AndroidNetIfPath, opts.DefaultMark, timeoutMS)
			for _, r := range batch {
				record(r)
			}
		}()
	}

	wg.Wait()
	return results
}

func (o *Orchestrator) makeTempDir(prefix string) (string, error) {
	if strings.TrimSpace(o.workDir) != "" {
		base := filepath.Join(o.workDir, "tmp")
		if err := os.MkdirAll(base, 0o700); err == nil {
			return os.MkdirTemp(base, prefix)
		}
	}
	return os.MkdirTemp("", prefix)
}

func (o *Orchestrator) probeSpeedBatch(
	ctx context.Context,
	sbBin string,
	includeNaive bool,
	nodes []*config.Node,
	allNodes []*config.Node,
	allGroups []storage.Group,
	groupDetourID string,
	mode string,
	testURL string,
	downURL string,
	upURL string,
	localDNS string,
	androidMode bool,
	protectPath string,
	androidNetIfPath string,
	defaultMark uint32,
	timeout time.Duration,
) []ProbeResult {
	failAll := func(errMsg string) []ProbeResult {
		out := make([]ProbeResult, 0, len(nodes))
		for _, n := range nodes {
			out = append(out, ProbeResult{NodeID: n.ID, LatencyMS: -1, Mode: mode, Error: errMsg})
		}
		return out
	}

	if androidMode {
		release, err := o.acquireAndroidSandboxSlot(ctx)
		if err != nil {
			return failAll(err.Error())
		}
		defer release()
	}

	tmpDir, err := o.makeTempDir("prismray-speed-*")
	if err != nil {
		return failAll(err.Error())
	}
	defer os.RemoveAll(tmpDir)

	compileNodes, compileGroups := expandDetourDependencies(nodes, allNodes, allGroups, groupDetourID)

	var xraySpecs []xraycfg.BridgeSpec
	bridgePorts := map[string]int{}
	for _, n := range compileNodes {
		if n.RequiresXray() {
			p, err := freePort()
			if err != nil {
				return failAll(err.Error())
			}
			bridgePorts[n.ID] = p
			xraySpecs = append(xraySpecs, xraycfg.BridgeSpec{Node: n, ListenPort: p})
		}
	}

	if len(xraySpecs) > 0 {
		xrayBin, err := o.ResolveXrayBinary()
		if err != nil {
			return failAll(fmt.Sprintf("Xray binary missing for speed test: %v", err))
		}
		xDoc, err := xraycfg.GenerateProbeConfig(xraySpecs)
		if err != nil {
			return failAll(err.Error())
		}
		xJSON, err := xDoc.ToJSON()
		if err != nil {
			return failAll(err.Error())
		}
		xCfgPath := filepath.Join(tmpDir, "xray-speed.json")
		if err := os.WriteFile(xCfgPath, xJSON, 0o600); err != nil {
			return failAll(err.Error())
		}
		xProc, err := spawnRaw("xray-speed", xrayBin, []string{"run", "-config", xCfgPath}, nil)
		if err != nil {
			return failAll(err.Error())
		}
		defer terminateAndWait(xProc, 2*time.Second)
		if err := waitPortOrExit(ctx, xraySpecs[0].ListenPort, 3*time.Second, xProc.doneCh); err != nil {
			return failAll(fmt.Sprintf("speed xray failed: %v", err))
		}
	}

	clashPort, err := freePort()
	if err != nil {
		return failAll(err.Error())
	}
	mixedPort, err := freePort()
	if err != nil {
		return failAll(err.Error())
	}

	nodePorts := make(map[string]int, len(nodes))
	listeners := make([]*config.ListenConfig, 0, len(nodes))
	for i, n := range nodes {
		lp, err := freePort()
		if err != nil {
			return failAll(err.Error())
		}
		nodePorts[n.ID] = lp
		lis := &config.ListenConfig{
			ID:       fmt.Sprintf("spd-%d", i),
			Name:     "speed-" + n.ID,
			Protocol: "mixed",
			Address:  "127.0.0.1",
			Port:     lp,
			Enabled:  true,
		}
		if groupDetourID != "" {
			synGroupID := fmt.Sprintf("probe-spd-detour-%d", i)
			compileGroups = append(compileGroups, storage.Group{
				ID:             synGroupID,
				Name:           "probe-" + n.ID,
				Strategy:       "selector",
				NodeIDs:        []string{n.ID},
				SelectedNodeID: n.ID,
				DetourID:       groupDetourID,
			})
			lis.TargetGroupID = synGroupID
		} else {
			lis.NodeIDs = []string{n.ID}
		}
		listeners = append(listeners, lis)
	}

	clashSecret := randomHexSecret(12)
	compiled, err := sbcfg.Compile(sbcfg.CompileInput{
		Nodes:          compileNodes,
		Groups:         compileGroups,
		Listeners:      listeners,
		ActiveNodeID:   nodes[0].ID,
		MixedPort:      mixedPort,
		ClashAPIPort:   clashPort,
		ClashAPISecret: clashSecret,
		EnableTUN:      false,
		AndroidMode:    androidMode,
		ProtectPath:    protectPath,
		DefaultMark:    defaultMark,
		Routing: ruleset.RoutingProfile{
			Mode:           "rule",
			DomainStrategy: "prefer_ipv4",
			LocalDNS:       localDNS,
			RemoteDNS:      "https://1.1.1.1/dns-query",
			WebRTCMode:     "direct",
			LogLevel:       "error",
		},
		XrayBridgePorts: bridgePorts,
		IncludeNaive:    includeNaive,
	})
	if err != nil {
		return failAll(err.Error())
	}

	sbCfgPath := filepath.Join(tmpDir, "sing-box-speed.json")
	if err := os.WriteFile(sbCfgPath, compiled.Raw, 0o600); err != nil {
		return failAll(err.Error())
	}
	var speedStderr stderrTail
	sbExtraEnv := androidSandboxExtraEnv(androidMode, protectPath, androidNetIfPath)
	sbProc, err := spawnCmdWithEnv("sing-box-speed", sbBin, []string{"run", "-c", sbCfgPath}, nil, sbExtraEnv, speedStderr.Add)
	if err != nil {
		return failAll(err.Error())
	}
	defer terminateAndWait(sbProc, 2*time.Second)

	sandboxClash := clashapi.New(fmt.Sprintf("127.0.0.1:%d", clashPort), clashSecret)
	defer sandboxClash.CloseIdleConnections()
	if err := waitClashReady(ctx, sandboxClash, 5*time.Second, sbProc.doneCh); err != nil {
		if detail := speedStderr.Summary(o.redactString); detail != "" {
			return failAll(fmt.Sprintf("speed sandbox failed: %v (%s)", err, detail))
		}
		return failAll(fmt.Sprintf("speed sandbox failed: %v", err))
	}

	results := make([]ProbeResult, len(nodes))
	var wg sync.WaitGroup
	sem := make(chan struct{}, speedConcurrency)
	for i, n := range nodes {
		i, n := i, n
		port := nodePorts[n.ID]
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
			transport := &http.Transport{
				Proxy:                 http.ProxyURL(proxyURL),
				TLSHandshakeTimeout:   timeout,
				ResponseHeaderTimeout: timeout,
			}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport}

			res := ProbeResult{NodeID: n.ID, Mode: mode}

			// Real-connection 204 latency test in full and speed_down modes.
			if mode == "full" || mode == "speed_down" {
				latCtx, latCancel := context.WithTimeout(ctx, timeout)
				req, reqErr := http.NewRequestWithContext(latCtx, http.MethodGet, testURL, nil)
				if reqErr == nil {
					t0 := time.Now()
					resp, doErr := client.Do(req)
					elapsed := time.Since(t0)
					if doErr == nil {
						_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
						_ = resp.Body.Close()
						ms := elapsed.Milliseconds()
						if ms < 1 {
							ms = 1
						}
						res.LatencyMS = ms
					} else {
						res.LatencyMS = -1
						res.Error = o.redactString(doErr.Error())
					}
				}
				latCancel()
			}

			// In speed_down mode, fail fast if the node failed the 204 connectivity check.
			if mode == "speed_down" && res.Error != "" && res.LatencyMS < 0 {
				results[i] = res
				return
			}

			// Measure download throughput (up to 4s active transfer window).
			dlCtx, dlCancel := context.WithTimeout(ctx, max(timeout, 6*time.Second))
			dlReq, dlReqErr := http.NewRequestWithContext(dlCtx, http.MethodGet, downURL, nil)
			if dlReqErr == nil {
				dlReq.Header.Set("User-Agent", "PrismRay/1.2.2")
				resp, dlErr := client.Do(dlReq)
				if dlErr == nil {
					readStart := time.Now()
					readDeadline := time.NewTimer(4 * time.Second)
					go func() {
						select {
						case <-readDeadline.C:
							dlCancel()
						case <-dlCtx.Done():
						}
					}()
					nBytes, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, 25<<20))
					readElapsed := time.Since(readStart)
					readDeadline.Stop()
					_ = resp.Body.Close()
					if nBytes > 0 && readElapsed > 20*time.Millisecond {
						res.DownSpeedMbps = roundMbps(nBytes, readElapsed)
					}
				} else if res.Error == "" && (mode != "speed_down" || res.LatencyMS <= 0) {
					res.LatencyMS = -1
					res.Error = o.redactString(dlErr.Error())
				}
			}
			dlCancel()

			// Skip upload test in speed_down mode to save bandwidth and wall-clock time.
			if mode != "speed_down" {
				// Measure upload throughput (up to 4s active transfer / 2 MiB payload).
				ulCtx, ulCancel := context.WithTimeout(ctx, max(timeout, 6*time.Second))
				const upLimit = 2 << 20
				pr, pw := io.Pipe()
				var sentBytes int64
				go func() {
					buf := make([]byte, 32*1024)
					var total int64
					for total < upLimit {
						chunk := len(buf)
						if rem := int(upLimit - total); rem < chunk {
							chunk = rem
						}
						w, wErr := pw.Write(buf[:chunk])
						total += int64(w)
						if wErr != nil {
							break
						}
					}
					_ = pw.Close()
				}()
				ulReq, ulReqErr := http.NewRequestWithContext(ulCtx, http.MethodPost, upURL, pr)
				if ulReqErr == nil {
					ulReq.ContentLength = upLimit
					ulReq.Header.Set("Content-Type", "application/octet-stream")
					ulReq.Header.Set("User-Agent", "PrismRay/1.2.2")
					ulStart := time.Now()
					resp, ulErr := client.Do(ulReq)
					ulElapsed := time.Since(ulStart)
					if ulErr == nil {
						_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
						_ = resp.Body.Close()
						sentBytes = upLimit
						res.UpSpeedMbps = roundMbps(sentBytes, ulElapsed)
					}
				}
				_ = pr.Close()
				ulCancel()
			}

			results[i] = res
		}()
	}
	wg.Wait()
	return results
}

func (o *Orchestrator) probeInSingleSandbox(
	ctx context.Context,
	sbBin string,
	includeNaive bool,
	nodes []*config.Node,
	allNodes []*config.Node,
	allGroups []storage.Group,
	groupDetourID string,
	testURL string,
	localDNS string,
	androidMode bool,
	protectPath string,
	androidNetIfPath string,
	defaultMark uint32,
	timeoutMS int,
) []ProbeResult {
	failAll := func(errMsg string) []ProbeResult {
		out := make([]ProbeResult, 0, len(nodes))
		for _, n := range nodes {
			out = append(out, ProbeResult{NodeID: n.ID, LatencyMS: -1, Error: errMsg})
		}
		return out
	}

	if androidMode {
		release, err := o.acquireAndroidSandboxSlot(ctx)
		if err != nil {
			return failAll(err.Error())
		}
		defer release()
	}

	tmpDir, err := o.makeTempDir("prismray-probe-*")
	if err != nil {
		return failAll(err.Error())
	}
	defer os.RemoveAll(tmpDir)

	compileNodes, compileGroups := expandDetourDependencies(nodes, allNodes, allGroups, groupDetourID)
	const synProbeGroupID = "probe-group-detour"
	if groupDetourID != "" {
		memberIDs := make([]string, 0, len(nodes))
		for _, n := range nodes {
			memberIDs = append(memberIDs, n.ID)
		}
		compileGroups = append(compileGroups, storage.Group{
			ID:       synProbeGroupID,
			Name:     "probe-group",
			Strategy: "selector",
			NodeIDs:  memberIDs,
			DetourID: groupDetourID,
		})
	}

	var xraySpecs []xraycfg.BridgeSpec
	bridgePorts := map[string]int{}
	for _, n := range compileNodes {
		if n.RequiresXray() {
			p, err := freePort()
			if err != nil {
				return failAll(err.Error())
			}
			bridgePorts[n.ID] = p
			xraySpecs = append(xraySpecs, xraycfg.BridgeSpec{Node: n, ListenPort: p})
		}
	}

	var xProc *managedProc
	if len(xraySpecs) > 0 {
		xrayBin, err := o.ResolveXrayBinary()
		if err != nil {
			return failAll(fmt.Sprintf("Xray binary missing for probe: %v", err))
		}
		xDoc, err := xraycfg.GenerateProbeConfig(xraySpecs)
		if err != nil {
			return failAll(err.Error())
		}
		xJSON, err := xDoc.ToJSON()
		if err != nil {
			return failAll(err.Error())
		}
		xCfgPath := filepath.Join(tmpDir, "xray-probe.json")
		if err := os.WriteFile(xCfgPath, xJSON, 0o600); err != nil {
			return failAll(err.Error())
		}
		xProc, err = spawnRaw("xray-probe", xrayBin, []string{"run", "-config", xCfgPath}, nil)
		if err != nil {
			return failAll(err.Error())
		}
		defer terminateAndWait(xProc, 2*time.Second)
		if err := waitPortOrExit(ctx, xraySpecs[0].ListenPort, 3*time.Second, xProc.doneCh); err != nil {
			return failAll(fmt.Sprintf("probe xray failed: %v", err))
		}
	}

	clashPort, err := freePort()
	if err != nil {
		return failAll(err.Error())
	}
	mixedPort, err := freePort()
	if err != nil {
		return failAll(err.Error())
	}
	clashSecret := randomHexSecret(12)

	compiled, err := sbcfg.Compile(sbcfg.CompileInput{
		Nodes:          compileNodes,
		Groups:         compileGroups,
		ActiveNodeID:   nodes[0].ID,
		MixedPort:      mixedPort,
		ClashAPIPort:   clashPort,
		ClashAPISecret: clashSecret,
		EnableTUN:      false,
		AndroidMode:    androidMode,
		ProtectPath:    protectPath,
		DefaultMark:    defaultMark,
		Routing: ruleset.RoutingProfile{
			Mode:           "rule",
			DomainStrategy: "prefer_ipv4",
			LocalDNS:       localDNS,
			RemoteDNS:      "https://1.1.1.1/dns-query",
			LogLevel:       "error",
		},
		XrayBridgePorts: bridgePorts,
		IncludeNaive:    includeNaive,
	})
	if err != nil {
		return failAll(err.Error())
	}

	sbCfgPath := filepath.Join(tmpDir, "sing-box-probe.json")
	if err := os.WriteFile(sbCfgPath, compiled.Raw, 0o600); err != nil {
		return failAll(err.Error())
	}
	var probeStderr stderrTail
	sbExtraEnv := androidSandboxExtraEnv(androidMode, protectPath, androidNetIfPath)
	sbProc, err := spawnCmdWithEnv("sing-box-probe", sbBin, []string{"run", "-c", sbCfgPath}, nil, sbExtraEnv, probeStderr.Add)
	if err != nil {
		return failAll(err.Error())
	}
	defer terminateAndWait(sbProc, 2*time.Second)

	sandboxClash := clashapi.New(fmt.Sprintf("127.0.0.1:%d", clashPort), clashSecret)
	defer sandboxClash.CloseIdleConnections()
	if err := waitClashReady(ctx, sandboxClash, 5*time.Second, sbProc.doneCh); err != nil {
		if detail := probeStderr.Summary(o.redactString); detail != "" {
			return failAll(fmt.Sprintf("probe sing-box failed: %v (%s)", err, detail))
		}
		return failAll(fmt.Sprintf("probe sing-box failed: %v", err))
	}

	proxiesRes, err := sandboxClash.GetProxies(ctx)
	if err != nil {
		return failAll(err.Error())
	}

	results := make([]ProbeResult, len(nodes))
	var wg sync.WaitGroup
	sem := make(chan struct{}, probeConcurrency)
	for i, n := range nodes {
		i, n := i, n
		tag := sbcfg.NodeTag(n.ID)
		if groupDetourID != "" {
			scoped := sbcfg.GroupScopedNodeTag(n.ID, synProbeGroupID)
			if _, ok := proxiesRes.Proxies[scoped]; ok {
				tag = scoped
			}
		}
		if _, exists := proxiesRes.Proxies[tag]; !exists {
			results[i] = ProbeResult{
				NodeID:    n.ID,
				LatencyMS: -1,
				Error:     fmt.Sprintf("tag %s does not expose Clash delay probing", tag),
			}
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			delay, err := sandboxClash.ProbeDelay(ctx, tag, testURL, timeoutMS)
			if err != nil {
				results[i] = ProbeResult{NodeID: n.ID, LatencyMS: -1, Error: o.redactString(err.Error())}
				return
			}
			results[i] = ProbeResult{NodeID: n.ID, LatencyMS: int64(delay)}
		}()
	}
	wg.Wait()
	return results
}

func (o *Orchestrator) startProcess(core, bin string, args []string) (*managedProc, error) {
	return o.startProcessWithEnv(core, bin, args, nil)
}

func (o *Orchestrator) startProcessWithEnv(core, bin string, args []string, extraEnv []string) (*managedProc, error) {
	return spawnCmdWithEnv(core, bin, args, nil, extraEnv, func(line string) {
		o.AppendLog(core, "", line)
	})
}

func (o *Orchestrator) startProcessWithSudo(core, bin string, args []string, password []byte) (*managedProc, error) {
	return o.startProcessWithSudoHook(core, bin, args, password, func(line string) {
		o.AppendLog(core, "", line)
	})
}

func (o *Orchestrator) startProcessWithSudoHook(core, bin string, args []string, password []byte, onLine func(string)) (*managedProc, error) {
	pwBuf := make([]byte, len(password)+1)
	copy(pwBuf, password)
	pwBuf[len(password)] = '\n'
	sudoArgs := append([]string{"-S", "-k", "-p", "", "--", bin}, args...)
	proc, err := spawnCmd(core, "sudo", sudoArgs, pwBuf, onLine)
	for i := range pwBuf {
		pwBuf[i] = 0
	}
	if err != nil {
		return nil, err
	}
	proc.sudoPass = make([]byte, len(password))
	copy(proc.sudoPass, password)
	return proc, nil
}

func spawnRaw(core, bin string, args []string, onLine func(string)) (*managedProc, error) {
	return spawnCmd(core, bin, args, nil, onLine)
}

func upsertEnv(env []string, key, value string) []string {
	prefix := key + "="
	for i, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			env[i] = prefix + value
			return env
		}
	}
	return append(env, prefix+value)
}

func scrubSecretEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if strings.HasPrefix(kv, "PRISMRAY_BIOMETRIC_") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func androidCoreEnv(core string) []string {
	if runtime.GOOS != "android" {
		return nil
	}
	env := scrubSecretEnv(os.Environ())
	env = upsertEnv(env, "GOGC", "200")
	// Explicitly override parent libprismray.so's GOMEMLIMIT=96MiB so sing-box receives
	// 160MiB for geo rule-sets + Tailscale tsnet while Xray stays bounded at 96MiB.
	limit := "160MiB"
	if strings.Contains(strings.ToLower(core), "xray") {
		limit = "96MiB"
	}
	env = upsertEnv(env, "GOMEMLIMIT", limit)
	return env
}

func spawnCmd(core, bin string, args []string, stdinData []byte, onLine func(string)) (*managedProc, error) {
	return spawnCmdWithEnv(core, bin, args, stdinData, nil, onLine)
}

func spawnCmdWithEnv(core, bin string, args []string, stdinData []byte, extraEnv []string, onLine func(string)) (*managedProc, error) {
	cmd := exec.Command(bin, args...)
	env := androidCoreEnv(core)
	if len(env) == 0 {
		env = scrubSecretEnv(os.Environ())
		if coreLimit := strings.TrimSpace(os.Getenv("PRISMRAY_CORE_GOMEMLIMIT")); coreLimit != "" {
			env = upsertEnv(env, "GOMEMLIMIT", coreLimit)
		}
		if coreGC := strings.TrimSpace(os.Getenv("PRISMRAY_CORE_GOGC")); coreGC != "" {
			env = upsertEnv(env, "GOGC", coreGC)
		}
	}
	if len(extraEnv) > 0 {
		for _, kv := range extraEnv {
			if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
				env = upsertEnv(env, k, v)
			} else {
				env = append(env, kv)
			}
		}
	}
	cmd.Env = env
	bindParent(cmd)
	var stdinPipe io.WriteCloser
	var err error
	if len(stdinData) > 0 {
		stdinPipe, err = cmd.StdinPipe()
		if err != nil {
			return nil, err
		}
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		if stdinPipe != nil {
			_ = stdinPipe.Close()
		}
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		if stdinPipe != nil {
			_ = stdinPipe.Close()
		}
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		if stdinPipe != nil {
			_ = stdinPipe.Close()
		}
		return nil, err
	}
	if runtime.GOOS == "linux" && cmd.Process != nil {
		if rawAdj := strings.TrimSpace(os.Getenv("PRISMRAY_CORE_OOM_SCORE_ADJ")); rawAdj != "" {
			if adj, convErr := strconv.Atoi(rawAdj); convErr == nil && adj >= -1000 && adj <= 1000 {
				_ = os.WriteFile(fmt.Sprintf("/proc/%d/oom_score_adj", cmd.Process.Pid), []byte(strconv.Itoa(adj)), 0o644)
			}
		}
	}
	if stdinPipe != nil {
		// Synchronously deliver credentials and close stdin before caller zeroes stdinData,
		// eliminating the Go data race with os/exec's async stdin copy goroutine.
		_, _ = stdinPipe.Write(stdinData)
		_ = stdinPipe.Close()
	}

	var ioWG sync.WaitGroup
	ioWG.Add(2)
	scan := func(r io.Reader) {
		defer ioWG.Done()
		sc := bufio.NewScanner(r)
		buf := make([]byte, 0, 16*1024)
		sc.Buffer(buf, 512*1024)
		for sc.Scan() {
			if onLine != nil {
				onLine(sc.Text())
			}
		}
	}
	go scan(stdout)
	go scan(stderr)

	doneCh := make(chan error, 1)
	go func() {
		ioWG.Wait()
		doneCh <- cmd.Wait()
		close(doneCh)
	}()

	return &managedProc{
		core:   core,
		cmd:    cmd,
		pid:    cmd.Process.Pid,
		doneCh: doneCh,
	}, nil
}

// SetUnexpectedExitHandler registers a callback invoked whenever a managed core exits unexpectedly
// (e.g. crash or OOM kill), enabling immediate Fail-Open teardown on router appliances.
func (o *Orchestrator) SetUnexpectedExitHandler(fn func(core string)) {
	o.mu.Lock()
	o.unexpectedExitFn = fn
	o.mu.Unlock()
}

func (o *Orchestrator) watchExit(proc *managedProc, core string) {
	if proc == nil {
		return
	}
	go func() {
		err, ok := <-proc.doneCh
		if !ok && err == nil {
			return
		}
		o.mu.Lock()
		expectedStop := o.stopping
		isCurrent := (core == "sing-box" && o.singBoxProc == proc) || (core == "xray" && o.xrayProc == proc)
		if isCurrent && !expectedStop {
			if core == "sing-box" {
				o.running = false
				o.singBoxProc = nil
				o.tunEnabled = false
				if o.clash != nil {
					o.clash.CloseIdleConnections()
				}
				o.clash = nil
			} else {
				o.xrayProc = nil
			}
			if err != nil {
				o.lastError = o.redactString(fmt.Sprintf("%s exited unexpectedly: %v", core, err))
			} else {
				o.lastError = fmt.Sprintf("%s exited unexpectedly", core)
			}
		}
		lastErr := o.lastError
		exitFn := o.unexpectedExitFn
		o.mu.Unlock()

		if isCurrent && !expectedStop {
			o.AppendLog(core, "error", lastErr)
			if exitFn != nil {
				exitFn(core)
			}
		}
	}()
}

func terminateAndWait(proc *managedProc, grace time.Duration) error {
	if proc == nil || proc.cmd == nil || proc.cmd.Process == nil {
		return nil
	}
	defer func() {
		for i := range proc.sudoPass {
			proc.sudoPass[i] = 0
		}
		proc.sudoPass = nil
	}()
	if len(proc.sudoPass) > 0 {
		sudoKill(proc.sudoPass, "TERM", proc.pid, proc.cfgPath)
	} else {
		_ = terminateGracefully(proc.cmd)
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case err := <-proc.doneCh:
		return err
	case <-timer.C:
		if len(proc.sudoPass) > 0 {
			sudoKill(proc.sudoPass, "KILL", proc.pid, proc.cfgPath)
		} else {
			_ = forceKillProcess(proc.cmd)
		}
		killTimer := time.NewTimer(5 * time.Second)
		defer killTimer.Stop()
		select {
		case err := <-proc.doneCh:
			return err
		case <-killTimer.C:
			return fmt.Errorf("process pid %d did not exit within 5s after SIGKILL", proc.pid)
		}
	}
}

func normalizeKillSignal(sig string) string {
	s := strings.ToUpper(strings.TrimPrefix(strings.TrimSpace(sig), "-"))
	switch s {
	case "TERM", "KILL", "INT", "HUP":
		return s
	default:
		return "TERM"
	}
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

// buildSudoKillScript builds a POSIX-portable /bin/sh script (compatible with both macOS BSD sh/awk/kill
// and Linux procps/dash/busybox) that recursively collects all descendants and process-group members of pid
// (plus any reparented sing-box/xray process running PrismRay's exact runtime cfgPath) and sends sig cleanly
// without GNU-only `--` or negative-PID syntax to `kill`.
func buildSudoKillScript(sig string, pid int, cfgPath string) string {
	cleanSig := normalizeKillSignal(sig)
	cfgEnv := ""
	if trimmed := strings.TrimSpace(cfgPath); trimmed != "" {
		cfgEnv = "PRISMRAY_KILL_CFG=" + shellSingleQuote(trimmed) + " "
	}
	return fmt.Sprintf(
		`self=$$; pids=$(ps -eo pid=,ppid=,pgid=,args= 2>/dev/null | %sawk -v root=%d -v self="$self" -v gopid=%d '`+
			`{ p=$1+0; pp=$2+0; pg=$3+0; if (p<=1) next; ppid[p]=pp; pgid[p]=pg; args[p]=$0; all[++n]=p; if (root>1 && pg==root && p!=root) seed[p]=1; } `+
			`END { `+
			`my_sudo=ppid[self]; `+
			`if (root>1) { seed[root]=1; changed=1; while (changed) { changed=0; for (i=1;i<=n;i++) { p=all[i]; if (!seed[p] && seed[ppid[p]]) { seed[p]=1; changed=1; } } } } `+
			`cfg=ENVIRON["PRISMRAY_KILL_CFG"]; `+
			`if (cfg!="") { for (i=1;i<=n;i++) { p=all[i]; if (p==self || p==my_sudo || p==gopid || ppid[p]==self) continue; a=args[p]; if (index(a, cfg)>0 && (index(a, "sing-box")>0 || index(a, "xray")>0) && index(a, "PRISMRAY_KILL_CFG")==0) seed[p]=1; } } `+
			`for (i=1;i<=n;i++) { p=all[i]; if (seed[p] && p!=root && p!=self && p!=my_sudo && p!=gopid && ppid[p]!=self) print p; } `+
			`if (root>1 && root!=self && root!=my_sudo && root!=gopid) print root; `+
			`}' ); for p in $pids; do kill -s %s "$p" 2>/dev/null || true; done`,
		cfgEnv, pid, os.Getpid(), cleanSig,
	)
}

func sudoKill(password []byte, sig string, pid int, cfgPath string) {
	if len(password) == 0 || (pid <= 0 && strings.TrimSpace(cfgPath) == "") {
		return
	}
	buf := make([]byte, len(password)+1)
	copy(buf, password)
	buf[len(password)] = '\n'
	script := buildSudoKillScript(sig, pid, cfgPath)
	cmd := exec.Command("sudo", "-S", "-k", "-p", "", "--", "/bin/sh", "-c", script)
	cmd.Stdin = bytes.NewReader(buf)
	_ = cmd.Run()
	for i := range buf {
		buf[i] = 0
	}
}

func parseOrphanedCorePIDs(psOutput string, cfgPath string, selfPID int, parentPID int) []int {
	cfg := strings.TrimSpace(cfgPath)
	if cfg == "" {
		return nil
	}
	var pids []int
	seen := map[int]bool{}
	for _, line := range strings.Split(psOutput, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		idx := strings.IndexAny(trimmed, " \t")
		if idx <= 0 {
			continue
		}
		pid, err := strconv.Atoi(trimmed[:idx])
		if err != nil || pid <= 1 || pid == selfPID || pid == parentPID || seen[pid] {
			continue
		}
		args := trimmed[idx:]
		if !strings.Contains(args, cfg) {
			continue
		}
		if !strings.Contains(args, "sing-box") && !strings.Contains(args, "xray") {
			continue
		}
		if strings.Contains(args, "PRISMRAY_KILL_CFG") {
			continue
		}
		seen[pid] = true
		pids = append(pids, pid)
	}
	return pids
}

func findOrphanedCorePIDs(cfgPath string) []int {
	if strings.TrimSpace(cfgPath) == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ps", "-eo", "pid=,args=").Output()
	if err != nil {
		return nil
	}
	return parseOrphanedCorePIDs(string(out), cfgPath, os.Getpid(), os.Getppid())
}

// cleanupOrphanedCore terminates any leftover sing-box/xray process still running PrismRay's exact
// runtime config file (e.g. from an unclean crash or elevated sudo process reparented to PID 1).
func cleanupOrphanedCore(cfgPath string, sudoPass []byte) {
	pids := findOrphanedCorePIDs(cfgPath)
	if len(pids) == 0 {
		return
	}
	needSudo := false
	for _, p := range pids {
		if err := signalPID(p, false); err != nil {
			needSudo = true
		}
	}
	if needSudo && len(sudoPass) > 0 {
		sudoKill(sudoPass, "TERM", 0, cfgPath)
	}
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if len(findOrphanedCorePIDs(cfgPath)) == 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	remaining := findOrphanedCorePIDs(cfgPath)
	if len(remaining) == 0 {
		return
	}
	needSudo = false
	for _, p := range remaining {
		if err := signalPID(p, true); err != nil {
			needSudo = true
		}
	}
	if needSudo && len(sudoPass) > 0 {
		sudoKill(sudoPass, "KILL", 0, cfgPath)
	}
	killDeadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(killDeadline) {
		if len(findOrphanedCorePIDs(cfgPath)) == 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func processAlive(proc *managedProc) bool {
	if proc == nil || proc.cmd == nil || proc.cmd.Process == nil {
		return false
	}
	select {
	case <-proc.doneCh:
		return false
	default:
		return true
	}
}

func runPreflight(ctx context.Context, bin string, args []string) error {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return errors.New(msg)
	}
	return nil
}

func waitPortOrExit(ctx context.Context, port int, timeout time.Duration, doneCh <-chan error) error {
	deadline := time.Now().Add(timeout)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for {
		select {
		case err := <-doneCh:
			if err != nil {
				return fmt.Errorf("process exited: %w", err)
			}
			return fmt.Errorf("process exited before listening on %s", addr)
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for %s", addr)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func waitClashReady(ctx context.Context, client *clashapi.Client, timeout time.Duration, doneCh <-chan error) error {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		select {
		case err := <-doneCh:
			if err != nil {
				return fmt.Errorf("sing-box exited: %w", err)
			}
			return fmt.Errorf("sing-box exited before Clash API became ready")
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		pctx, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
		_, err := client.GetProxies(pctx)
		cancel()
		if err == nil {
			return nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return fmt.Errorf("Clash API unreachable: %w", lastErr)
		}
		time.Sleep(75 * time.Millisecond)
	}
}

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func randomHexSecret(nBytes int) string {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}

func mapXrayLogLevel(sbLevel string) string {
	switch strings.ToLower(strings.TrimSpace(sbLevel)) {
	case "trace", "debug":
		return "debug"
	case "info":
		return "info"
	case "error", "fatal", "panic":
		return "error"
	default:
		return "warning"
	}
}

func (o *Orchestrator) setLastError(msg string) {
	o.mu.Lock()
	o.lastError = msg
	o.mu.Unlock()
}

func buildSecretReplacer(secrets []string) *strings.Replacer {
	if len(secrets) == 0 {
		return nil
	}
	pairs := make([]string, 0, len(secrets)*2)
	for _, sec := range secrets {
		if sec != "" {
			pairs = append(pairs, sec, "[REDACTED]")
		}
	}
	if len(pairs) == 0 {
		return nil
	}
	return strings.NewReplacer(pairs...)
}

func (o *Orchestrator) registerSecrets(in ApplyInput) {
	seen := make(map[string]bool)
	var list []string
	add := func(cand string) {
		if len(cand) >= 4 && !seen[cand] {
			seen[cand] = true
			list = append(list, cand)
		}
	}
	add(in.ClashAPISecret)
	if in.Tailscale != nil {
		add(in.Tailscale.AuthKey)
	}
	for _, l := range in.Listeners {
		if l != nil {
			add(l.Password)
		}
	}
	for _, n := range in.Nodes {
		if n == nil {
			continue
		}
		for _, cand := range []string{
			n.UUID, n.Password, n.PrivateKey, n.PreSharedKey, n.ObfsPassword, n.ShortID, n.VLESSEncryption,
		} {
			add(cand)
		}
	}
	sort.Slice(list, func(i, j int) bool { return len(list[i]) > len(list[j]) })
	o.secretsMu.Lock()
	o.secrets = list
	o.secretReplacer.Store(buildSecretReplacer(list))
	o.secretsMu.Unlock()
}

func (o *Orchestrator) registerLiteralSecret(s string) {
	if len(s) < 4 {
		return
	}
	o.secretsMu.Lock()
	defer o.secretsMu.Unlock()
	for _, existing := range o.secrets {
		if existing == s {
			return
		}
	}
	o.secrets = append(o.secrets, s)
	sort.Slice(o.secrets, func(i, j int) bool { return len(o.secrets[i]) > len(o.secrets[j]) })
	o.secretReplacer.Store(buildSecretReplacer(o.secrets))
}

var (
	uuidRegex     = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	kvSecretRegex = regexp.MustCompile(`(?i)((?:password|secret|token|private_key|pre_shared_key)=)([^\s&"']+)`)
)

func (o *Orchestrator) redactString(s string) string {
	if repl := o.secretReplacer.Load(); repl != nil {
		s = repl.Replace(s)
	}
	s = uuidRegex.ReplaceAllString(s, "[REDACTED-UUID]")
	s = kvSecretRegex.ReplaceAllString(s, `${1}[REDACTED]`)
	return s
}

func inferLogLevel(msg string) string {
	upper := strings.ToUpper(msg)
	switch {
	case strings.Contains(upper, "FATAL"), strings.Contains(upper, "PANIC"), strings.Contains(upper, "ERROR"), strings.Contains(upper, "[ERR]"):
		return "error"
	case strings.Contains(upper, "WARN"):
		return "warn"
	case strings.Contains(upper, "DEBUG"), strings.Contains(upper, "TRACE"):
		return "debug"
	default:
		return "info"
	}
}

// topologyFingerprint computes a canonical SHA-256 over structural proxy/network state,
// ignoring latency measurements and selector SelectedNodeID so node switches remain hot-swappable.
func topologyFingerprint(in ApplyInput, includeNaive bool) (string, error) {
	type fpGroup struct {
		ID                string
		Strategy          string
		Filter            string
		ToleranceMS       int
		Interval          string
		FailoverTrigger   string
		HighLatencyMS     int
		LoadBalanceShards int
		DetourID          string
		SortOrder         int
		NodeIDs           []string
	}
	nodes := make([]config.Node, 0, len(in.Nodes))
	for _, n := range in.Nodes {
		if n == nil {
			continue
		}
		cp := *n
		cp.Name = ""
		cp.UserAlias = ""
		cp.Favorite = false
		// Preserve only unhealthy (<0) vs healthy (>=0) boolean state so LoadBalance dead-shard
		// eviction triggers a reload while ordinary latency fluctuations remain hot-swappable.
		if cp.Latency < 0 {
			cp.Latency = -1
		} else {
			cp.Latency = 0
		}
		cp.PingMS = 0
		cp.DownSpeedMbps = 0
		cp.UpSpeedMbps = 0
		cp.SubID = ""
		cp.Group = ""
		cp.Tags = nil
		nodes = append(nodes, cp)
	}
	activeLBGroupID := ""
	groups := make([]fpGroup, 0, len(in.Groups))
	for _, g := range in.Groups {
		strat := storage.CanonicalGroupStrategy(g.Strategy)
		if g.ID == in.ActiveGroupID && strat == "loadbalance" {
			activeLBGroupID = g.ID
		}
		groups = append(groups, fpGroup{
			ID:                g.ID,
			Strategy:          strat,
			Filter:            g.Filter,
			ToleranceMS:       g.ToleranceMS,
			Interval:          g.Interval,
			FailoverTrigger:   storage.CanonicalFailoverTrigger(g.FailoverTrigger),
			HighLatencyMS:     g.HighLatencyMS,
			LoadBalanceShards: g.LoadBalanceShards,
			DetourID:          g.DetourID,
			SortOrder:         g.SortOrder,
			NodeIDs:           g.NodeIDs,
		})
	}
	payload := struct {
		Nodes                 []config.Node
		Groups                []fpGroup
		Listeners             []*config.ListenConfig
		Routing               ruleset.RoutingProfile
		RuleSets              []ruleset.RuleSetSpec
		ActiveLBGroupID       string
		HighLatencyMS         int
		ProbeURL              string
		ConnectTimeoutSeconds int
		ResolvedNodeIPs       map[string][]string
		MixedListen           string
		MixedPort             int
		DefaultInterface      string
		SecondaryNICSubnets   []sbcfg.InterfaceDirectSubnet
		TProxyListen          string
		TProxyPort            int
		RouterTUNStack        string
		DNSListen             string
		DNSPort               int
		DefaultMark           uint32
		EnableTUN             bool
		TUNStack              string
		MultiNIC              bool
		AndroidMode           bool
		ProtectPath           string
		IncludeNaive          bool
		Tailscale             *ruleset.TailscaleConfig
		TailscaleStateDir     string
		SystemTailscale       *sbcfg.SystemTailscaleInfo
		SystemZeroTier        *sbcfg.SystemZeroTierInfo
		TUNExcludeInterfaces  []string
	}{
		Nodes:                 nodes,
		Groups:                groups,
		Listeners:             in.Listeners,
		Routing:               in.Routing,
		RuleSets:              in.RuleSets,
		ActiveLBGroupID:       activeLBGroupID,
		HighLatencyMS:         in.HighLatencyMS,
		ProbeURL:              in.ProbeURL,
		ConnectTimeoutSeconds: in.ConnectTimeoutSeconds,
		ResolvedNodeIPs:       in.ResolvedNodeIPs,
		MixedListen:           in.MixedListen,
		MixedPort:             in.MixedPort,
		DefaultInterface:      in.DefaultInterface,
		SecondaryNICSubnets:   in.SecondaryNICSubnets,
		TProxyListen:          in.TProxyListen,
		TProxyPort:            in.TProxyPort,
		RouterTUNStack:        in.RouterTUNStack,
		DNSListen:             in.DNSListen,
		DNSPort:               in.DNSPort,
		DefaultMark:           in.DefaultMark,
		EnableTUN:             in.EnableTUN,
		TUNStack:              in.TUNStack,
		MultiNIC:              in.MultiNIC,
		AndroidMode:           in.AndroidMode,
		ProtectPath:           in.ProtectPath,
		IncludeNaive:          includeNaive,
		Tailscale:             in.Tailscale,
		TailscaleStateDir:     in.TailscaleStateDir,
		SystemTailscale:       in.SystemTailscale,
		SystemZeroTier:        in.SystemZeroTier,
		TUNExcludeInterfaces:  in.TUNExcludeInterfaces,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
