<div align="center">
  <img src="frontend/src-tauri/icons/128x128@2x.png" alt="PrismRay Logo" width="96" height="96" />
  <h1>PrismRay</h1>
  <p><strong>Cross-platform dual-core proxy client, transparent gateway &amp; OpenWrt appliance</strong></p>
  <p>
    Built with <strong>Go 1.26</strong> · <strong>React 19 + Tailwind CSS 4</strong> · <strong>Tauri v2</strong> · <strong>sing-box 1.14+</strong> · <strong>Xray-core v26+</strong>
  </p>

  <p>
    <a href="https://github.com/CRACKRAMMER/PrismRay/releases"><img src="https://img.shields.io/badge/version-v1.2.1-6366f1?style=flat-square" alt="Version v1.2.1" /></a>
    <a href="https://github.com/CRACKRAMMER/PrismRay/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/CRACKRAMMER/PrismRay/ci.yml?branch=main&style=flat-square&label=CI" alt="CI Status" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MPL--2.0-10b981?style=flat-square" alt="License MPL-2.0" /></a>
    <img src="https://img.shields.io/badge/platforms-Linux%20%7C%20Windows%20%7C%20macOS%20%7C%20Android%20%7C%20OpenWrt-0f172a?style=flat-square" alt="Supported Platforms" />
  </p>

  <p>
    <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a>
  </p>

  <p>
    <a href="#interface-preview">Screenshots</a> ·
    <a href="#highlights">Highlights</a> ·
    <a href="#installation">Installation</a> ·
    <a href="#openwrt-router-deployment">OpenWrt</a> ·
    <a href="#architecture">Architecture</a> ·
    <a href="CHANGELOG.md">Changelog</a>
  </p>
</div>

---

## Interface Preview

> Crisp Light & Dark adaptive UI across Desktop, Web, OpenWrt routers, and Android — all screenshots captured from a clean `v1.2.0` instance with synthetic demo data.

<table>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/overview-dark-en.png" alt="PrismRay Overview (Dark Mode)" />
      <p align="center"><strong>Overview · Dark Mode</strong><br /><sub>Inline 4-mode TPROXY/TUN switcher, multi-NIC status badge, WebRTC &amp; Tailscale cards, and live dual-channel throughput chart</sub></p>
    </td>
    <td width="50%">
      <img src="docs/screenshots/nodes-light-en.png" alt="PrismRay Proxies & Policy Groups (Light Mode)" />
      <p align="center"><strong>Proxies &amp; Policy Groups · Light Mode</strong><br /><sub>URLTest / Selector / Fallback policy groups with hybrid latency + speed scoring and 11-protocol node cards</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/routing-dark-en.png" alt="PrismRay Routing & DNS Policy (Dark Mode)" />
      <p align="center"><strong>Routing, DNS &amp; Tailscale Mesh · Dark Mode</strong><br /><sub>DNS leak diagnostics, built-in parallel Tailscale/Headscale coexistence, and ordered custom rules with curated presets</sub></p>
    </td>
    <td width="50%">
      <img src="docs/screenshots/settings-light-en.png" alt="PrismRay Transparent Proxy & Multi-NIC Settings (Light Mode)" />
      <p align="center"><strong>Transparent Proxy &amp; Multi-NIC Guard · Light Mode</strong><br /><sub>Unified 4-card TPROXY / TUN engine selector, primary outbound NIC pinning, and automatic Fail-Open protection</sub></p>
    </td>
  </tr>
</table>

---

## Highlights

| Capability | Details |
| :--- | :--- |
| **Dual-Core Data Plane** | **sing-box 1.14+** primary runtime (`with_tailscale`, `.srs` rule sets, Clash API, TUN/TPROXY) paired with an on-demand **Xray-core v26+** authenticated loopback coprocessor for `XHTTP`, `HTTPUpgrade`, `VLESS Encryption`, and post-quantum `REALITY ML-DSA-65`. |
| **Unified 4-Mode Transparent Proxy** | Switch seamlessly between **`TPROXY`** (isolated `nftables` on Linux Desktop / `iptables` on OpenWrt), **`TUN · system`**, **`TUN · gVisor`**, and **`TUN · mixed`** with automatic **Fail-Open** teardown on stop or crash so connectivity never drops. |
| **Multi-NIC Default-Route Guard** | Inspects physical default routes & metrics, detects dual-homed workstations, lets you pin the outbound interface in one click, and relaxes Linux desktop multi-NIC TUN `strict_route` to eliminate secondary-NIC socket resets. |
| **OpenWrt Low-Memory Appliance** | Dedicated router deployment scripts ([deploy-openwrt.sh](scripts/deploy-openwrt.sh), [tproxy-openwrt.sh](scripts/tproxy-openwrt.sh)) with `.1–.99` exact CIDR source bypass, Fail-Open `dnsmasq -> :1053` real-IP split DNS (FakeIP disabled), `mtkhnat` offload control, and 512 MiB flash-friendly memory budgets (`GOMEMLIMIT`, bounded SQLite cache). |
| **Tailscale & ZeroTier Coexistence** | IPv4/IPv6 `PRISMRAY_VPN_GUARD` firewall rules isolate LAN proxy ports from `tailscale0`/`zt+`, bypass UDP `41641`/`9993` P2P traffic, auto-detect host Tailscale MagicDNS, and support built-in `sing-box` `tsnet` parallel mesh (even on Android without a second VPN). |
| **Lock UI Without Dropping Proxy** | Idle auto-lock and one-click Lock/Logout immediately block node/subscription APIs (`HTTP 401/423`) and revoke WebSocket streams while keeping active proxy cores and transparent proxy uninterrupted. |
| **11 Protocols & Resilient Subscriptions** | `VLESS`, `VMess`, `Trojan`, `Shadowsocks` (AEAD / SS2022 / UoT), `Hysteria2`, `TUIC v5`, `AnyTLS`, `WireGuard`, `NaiveProxy`, `SOCKS5`, and `HTTP/HTTPS` across Share Links, Base64, Clash/Mihomo YAML, sing-box JSON, Xray JSON, SIP008, and WireGuard `.conf` — with structured skip diagnostics & alias preservation. |
| **Visual Routing & Leak Protection** | 6 curated one-click routing rule presets (AI, Dev, Telegram, Google, Domestic Direct, Private/LAN), 13 built-in `.srs` rule sets, rule simulation & DNS leak checks, WebRTC guard, default-on IPv6 control, and proxy-only subscription fetching with SSRF protection. |
| **Encrypted Vault & Native Apps** | **SQLite `v100`** encrypted with Argon2id + AES-256-GCM, Backup v4 encrypted export/restore, Desktop Tauri v2 native tray + biometric unlock, and full **Android ARM64** native `VpnService` (`SCM_RIGHTS` FD protect, Quick Settings Tile, Home Widget, Per-App proxy, QR scanner). |

---

## Installation

### Package Matrix

| Platform | Editions / Formats | Where to Get |
| :--- | :--- | :--- |
| **Linux (x64)** | Full (bundled `sing-box` + `Xray`, offline ready) & Lite (shell only): `.deb`, `.rpm`, `.AppImage` | [GitHub Releases](https://github.com/CRACKRAMMER/PrismRay/releases) |
| **Arch Linux** | `prismray` (Desktop) & `prismray-server` (Headless Web + systemd) | [Pacman Repo](#arch-linux-pacman) / [AUR Recipes](packaging/aur/README.md) |
| **Windows (x64)** | Full & Lite: `.exe` (NSIS) and `.msi` (WiX) | [GitHub Releases](https://github.com/CRACKRAMMER/PrismRay/releases) |
| **macOS (ARM64)** | Full & Lite: `.dmg` (Apple Silicon, macOS 12+) | [Homebrew Tap](#macos-homebrew) / [GitHub Releases](https://github.com/CRACKRAMMER/PrismRay/releases) |
| **Headless Linux / Routers** | `x64` & `arm64` `.tar.gz` (embedded Go backend + Web UI) | [GitHub Releases](https://github.com/CRACKRAMMER/PrismRay/releases) |
| **Android (ARM64)** | `.apk` (in-process Rust control plane in `libfrontend_lib.so` + `libsingbox.so`, `libxray.so`, `libhev-socks5-tunnel.so`, full TUN VPN) | [GitHub Releases](https://github.com/CRACKRAMMER/PrismRay/releases) |

> Always verify downloaded packages against `SHA256SUMS.txt` attached to each release (`sha256sum -c SHA256SUMS.txt`).

### macOS (`Homebrew`)

```sh
# Full edition (bundled sing-box + Xray, ready offline out of the box)
brew install --cask --no-quarantine CRACKRAMMER/tap/prismray

# Lite edition (minimal shell, downloads cores on demand; conflicts with prismray)
brew install --cask --no-quarantine CRACKRAMMER/tap/prismray-lite
```

> Open-source builds use ad-hoc signing (without Apple Developer ID notarization). If installed without `--no-quarantine`, clear quarantine before first launch: `xattr -dr com.apple.quarantine "/Applications/PrismRay.app"`.

### Arch Linux (`pacman`)

Add the [`CRACKRAMMER/arch-repo`](https://github.com/CRACKRAMMER/arch-repo) repository to `/etc/pacman.conf`:

```ini
[crackrammer]
SigLevel = Optional TrustAll
Server = https://crackrammer.github.io/arch-repo/arch/$arch
```

```sh
sudo pacman -Syu prismray          # Desktop client (Tauri v2 + Go sidecar)
sudo pacman -Syu prismray-server   # Optional headless Web server + systemd user unit
```

See [packaging/aur/README.md](packaging/aur/README.md) for GPG verification, direct `pacman -U`, and local `makepkg -si` recipes.

### Headless Linux Web Server

```sh
tar -xzf prismray-headless-linux-x64.tar.gz
cd prismray-headless-linux-x64
./prismray-server
# Open http://127.0.0.1:2178 and enter the one-time bootstrap token printed to stderr
```

### OpenWrt Router Deployment

Deploy directly onto ARM64 OpenWrt routers (including 512 MiB NAND appliances) with automated `sing-box` cross-compilation, `tproxy-openwrt.sh` Fail-Open guards, low-memory tuning, and `PRISMRAY_VPN_GUARD` firewall rules:

```sh
./scripts/deploy-openwrt.sh root@<router-ip>
```

> Supports live UI switching across `TPROXY`, `TUN · system`, `TUN · gVisor`, and `TUN · mixed`, `.1–.99` LAN source bypass, and optional unattended boot unlock (`.appliance.key`). See [docs/HEADLESS.md](docs/HEADLESS.md) for details.

---

## Architecture

```
                         ┌────────────────────────────────────┐
  Web / Desktop /        │   Go 1.26 Control Plane            │
  OpenWrt / Android UI ◄─┤   • REST + WebSocket API           │
  (React 19 + TS)        │   • Encrypted SQLite v100 Vault    │
                         │   • Session Lock (Proxy Stays Up)  │
                         └─────────────────┬──────────────────┘
                                           │
               ┌───────────────────────────┴───────────────────────────┐
               ▼                                                       ▼
┌─────────────────────────────────────┐         ┌──────────────────────────────────────┐
│   sing-box 1.14+ (Primary Plane)    │         │   Xray-core v26+ (Coprocessor)       │
│  • Linux nftables / OpenWrt TPROXY  │ SOCKS5  │  • Spawned on demand only when a     │
│  • TUN (system / gVisor / mixed)    │◄───────►│    node uses XHTTP, HTTPUpgrade,     │
│  • Android tun_fd (SCM_RIGHTS)      │ bridge  │    VLESS Encryption, or REALITY      │
│  • Built-in Tailscale (tsnet)       │         │    ML-DSA-65 (`pqv`)                 │
│  • .srs Rule Sets & Clash API       │         └──────────────────────────────────────┘
└─────────────────────────────────────┘
```

<details>
<summary><strong>Project Layout</strong></summary>

```
PrismRay/
├── backend/                          # Go 1.26 control plane & dual-core orchestrator
│   ├── cmd/server/main.go            # Entry point (--desktop, --config, --data-dir, --web-dir)
│   └── internal/
│       ├── androidvpn/               # Android Unix SCM_RIGHTS protect() & VPN bridge
│       ├── api/                      # REST + WebSocket API, auth/session lock, Linux/OpenWrt TPROXY
│       ├── config/                   # 11-protocol parser, WireGuard .conf, URI export
│       ├── orchestrator/             # Dual-core lifecycle, Fail-Open watchdog, failover
│       ├── singbox/                  # sing-box 1.14 compiler, Clash API, .srs rulesets, installer
│       ├── storage/                  # SQLite v100 encrypted vault + migrations
│       └── xray/                     # On-demand Xray v26 coprocessor & installer
├── frontend/                         # React 19 + Vite 7 + Tailwind CSS 4 + Tauri v2
│   ├── src/
│   │   ├── components/               # AuthGate, NodeFormModal (<dialog>), ProfileSwitcher, UI kit
│   │   ├── lib/                      # api.ts, helpers.ts, i18n.ts (EN/ZH), theme.ts
│   │   ├── store/appStore.ts         # Unified state + WebSocket telemetry + Android bridge
│   │   └── views/                    # Overview, Proxies, Connections, Subscriptions, Routing, Settings
│   └── src-tauri/                    # Tauri v2 desktop & mobile shell + Android Kotlin VPN/Tile
├── packaging/                        # AUR PKGBUILDs, desktop entry, systemd user unit
├── scripts/                          # Build, OpenWrt deploy/TPROXY, release & integration tests
└── docs/                             # Screenshots, feature matrix, headless & release guides
```

</details>

<details>
<summary><strong>Build From Source &amp; Verification Commands</strong></summary>

### Prerequisites

- **Go** `1.26+`, **Node.js** `22+`, **Rust** (`stable`)
- **Linux Desktop deps**: `webkit2gtk-4.1`, `gtk3`, `libayatana-appindicator3`, `openssl`, `librsvg`
- **Android APK deps (optional)**: JDK 21, Android SDK (`platforms;android-36`, `build-tools;35.0.0`), NDK `29.0.14206865`, Rust target `aarch64-linux-android`

### Desktop Dev & Headless Build

```sh
# Desktop dev
cd frontend && npm install && npm run desktop:dev

# Headless Linux tarball
python3 scripts/build_headless.py
```

### Android APK (`arm64-v8a`)

```sh
python3 scripts/build_android_natives.py --download --abi arm64-v8a
JAVA_HOME=/usr/lib/jvm/java-21-openjdk \
ANDROID_HOME="$HOME/Android/Sdk" \
NDK_HOME="$HOME/Android/Sdk/ndk/29.0.14206865" \
CC_aarch64_linux_android="$NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang" \
AR_aarch64_linux_android="$NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-ar" \
CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android" \
npm --prefix frontend run tauri -- android build --apk --debug --target aarch64
```

### Verification Suite

```sh
go -C backend test -race ./... && go -C backend vet ./...
npm --prefix frontend test && npm --prefix frontend run build
cargo check --manifest-path frontend/src-tauri/Cargo.toml --locked
python3 -m unittest discover -s scripts -p 'test_*.py'
```

> Default desktop paths: configuration (`settings.json`, `prismray.db`) lives in `~/.config/prismray/` on Linux (`%APPDATA%\prismray\` on Windows, `~/Library/Application Support/prismray/` on macOS); cores and rulesets live in `~/.local/share/prismray/`. Android package ID: `com.crackrammer.prismray`.

</details>

---

## Documentation

- [Changelog (English)](CHANGELOG.md) · [更新日志（简体中文）](CHANGELOG.zh-CN.md)
- [Features & Verification Scope](docs/FEATURES.md)
- [Headless Linux / OpenWrt Web Deployment](docs/HEADLESS.md)
- [Subscription Compatibility Matrix](docs/SUBSCRIPTIONS.md)
- [Arch Linux / AUR Recipes](packaging/aur/README.md)
- [GitHub Actions Release Guide](docs/RELEASING.md)

## License

Licensed under [MPL-2.0](LICENSE). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
