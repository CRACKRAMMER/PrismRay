<div align="center">
  <img src="frontend/src-tauri/icons/128x128@2x.png" alt="PrismRay Logo" width="96" height="96" />
  <h1>PrismRay</h1>
  <p><strong>Cross-platform dual-core proxy client, transparent gateway &amp; OpenWrt appliance</strong></p>
  <p>
    Built with <strong>Rust</strong> · <strong>React 19 + Tailwind CSS 4</strong> · <strong>Tauri v2</strong> · <strong>sing-box 1.14+</strong> · <strong>Xray-core v26+</strong>
  </p>

  <p>
    <a href="https://github.com/CRACKRAMMER/PrismRay/releases"><img src="https://img.shields.io/badge/version-v2.0.2-6366f1?style=flat-square" alt="Version v2.0.2" /></a>
    <a href="https://github.com/CRACKRAMMER/PrismRay/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/CRACKRAMMER/PrismRay/ci.yml?branch=main&style=flat-square&label=CI" alt="CI Status" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MPL--2.0-10b981?style=flat-square" alt="License MPL-2.0" /></a>
    <img src="https://img.shields.io/badge/platforms-Linux%20%7C%20Windows%20%7C%20macOS%20%7C%20Android%20%7C%20OpenWrt-0f172a?style=flat-square" alt="Supported Platforms" />
  </p>

  <p>
    <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a>
  </p>

  <p>
    <a href="#interface-preview">Screenshots</a> ·
    <a href="#capabilities">Capabilities</a> ·
    <a href="#installation">Installation</a> ·
    <a href="#openwrt-router-deployment">OpenWrt</a> ·
    <a href="#architecture">Architecture</a> ·
    <a href="CHANGELOG.md">Changelog</a>
  </p>
</div>

---

## Interface Preview

> Light &amp; Dark adaptive UI across Desktop, Headless Web, OpenWrt routers, and Android — screenshots captured from a clean `v2.0.0` instance with synthetic demo data.

<table>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/overview-dark-en.png" alt="PrismRay Overview (Dark Mode)" />
      <p align="center"><strong>Overview · Dark Mode</strong><br /><sub>Inline 4-mode TPROXY/TUN switcher, multi-NIC status badge, outage policy, WebRTC &amp; Tailscale cards, and dual-channel traffic chart</sub></p>
    </td>
    <td width="50%">
      <img src="docs/screenshots/nodes-light-en.png" alt="PrismRay Proxies & Policy Groups (Light Mode)" />
      <p align="center"><strong>Proxies &amp; Policy Groups · Light Mode</strong><br /><sub>URLTest / Selector / Fallback policy groups with latency + throughput scoring and 11-protocol node cards</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/routing-dark-en.png" alt="PrismRay Routing & DNS Policy (Dark Mode)" />
      <p align="center"><strong>Routing, DNS &amp; Tailscale Mesh · Dark Mode</strong><br /><sub>DNS leak diagnostics, built-in parallel Tailscale/Headscale coexistence, and ordered custom rules with curated presets</sub></p>
    </td>
    <td width="50%">
      <img src="docs/screenshots/settings-light-en.png" alt="PrismRay Transparent Proxy & Multi-NIC Settings (Light Mode)" />
      <p align="center"><strong>Transparent Proxy &amp; Multi-NIC Guard · Light Mode</strong><br /><sub>4-mode TPROXY / TUN engine selector, primary outbound NIC pinning, and automatic Fail-Open teardown</sub></p>
    </td>
  </tr>
</table>

---

## Capabilities

| Capability | Details |
| :--- | :--- |
| **Rust Control Plane** | Implemented in pure Rust (`crates/prismray-core` + `crates/prismray-server`). Embedded in-process on Desktop (Tauri v2) and Android (`libfrontend_lib.so` JNI) without a control-plane sidecar process, and compiled as a standalone static musl binary (`~6.4 MiB`, `~8 MiB` RSS) for Headless Linux and OpenWrt routers. |
| **Dual-Core Data Plane** | **sing-box 1.14+** primary runtime (`with_tailscale`, `.srs` rule sets, Clash API, TUN/TPROXY) paired with an on-demand **Xray-core v26+** authenticated loopback coprocessor for `XHTTP`, `HTTPUpgrade`, `VLESS Encryption`, and `REALITY ML-DSA-65`. |
| **4-Mode Transparent Proxy** | Switch between **`TPROXY`** (isolated `nftables` on Linux Desktop / `iptables` on OpenWrt), **`TUN · system`**, **`TUN · gVisor`**, and **`TUN · mixed`** with automatic **Fail-Open** teardown on stop or unexpected exit. |
| **Multi-NIC Default-Route Guard** | Inspects physical default routes &amp; metrics, detects dual-homed workstations, supports pinning the primary outbound interface, and relaxes Linux desktop multi-NIC TUN `strict_route` to avoid secondary-NIC routing conflicts. |
| **OpenWrt Router Support** | Dedicated router deployment scripts ([deploy-openwrt.sh](scripts/deploy-openwrt.sh), [tproxy-openwrt.sh](scripts/tproxy-openwrt.sh)) with LAN CIDR source bypass, Fail-Open `dnsmasq -> :1053` real-IP split DNS (FakeIP disabled), `mtkhnat` offload control, 2-worker Tokio runtime, and bounded SQLite cache for 512 MiB flash / RAM routers. |
| **Tailscale &amp; ZeroTier Coexistence** | IPv4/IPv6 `PRISMRAY_VPN_GUARD` firewall rules isolate LAN proxy ports from `tailscale0`/`zt+`, bypass UDP `41641`/`9993` P2P traffic, auto-detect host Tailscale MagicDNS, and support built-in `sing-box` `tsnet` parallel mesh (including on Android without a second VPN). |
| **Lock UI Without Dropping Proxy** | Idle auto-lock and manual Lock/Logout block management APIs (`HTTP 401/423`) and close WebSocket streams while keeping active proxy cores and transparent proxy running. |
| **11 Protocols &amp; Multi-Format Subscriptions** | `VLESS`, `VMess`, `Trojan`, `Shadowsocks` (AEAD / SS2022 / UoT), `Hysteria2`, `TUIC v5`, `AnyTLS`, `WireGuard`, `NaiveProxy`, `SOCKS5`, and `HTTP/HTTPS` across Share Links, Base64, Clash/Mihomo YAML, sing-box JSON, Xray JSON, SIP008, and WireGuard `.conf` — with structured skip diagnostics &amp; alias preservation. |
| **Routing, Outage Policy &amp; Leak Checks** | 6 curated routing rule presets (AI, Dev, Telegram, Google, Domestic Direct, Private/LAN), 13 built-in `.srs` rule sets, 3-mode outage policy (`kill_switch` / `keep_retrying` / `direct_fallback`), rule simulation &amp; DNS leak checks, WebRTC guard, IPv6 control, and proxy-only subscription fetching with SSRF checks. |
| **Encrypted Vault &amp; Native Apps** | **SQLite `v100`** encrypted with Argon2id + AES-256-GCM, Backup v5/v4 encrypted export/restore, Desktop Tauri v2 native tray + biometric unlock, and **Android ARM64** native `VpnService` (`SCM_RIGHTS` FD protect, Quick Settings Tile, Home Widget, Per-App proxy, QR scanner). |

---

## Installation

### Package Matrix

| Platform | Editions / Formats | Where to Get |
| :--- | :--- | :--- |
| **Linux (x64)** | Full (bundled `sing-box` + `Xray`, offline ready) &amp; Lite (shell only): `.deb`, `.rpm`, `.AppImage` | [GitHub Releases](https://github.com/CRACKRAMMER/PrismRay/releases) |
| **Arch Linux** | `prismray` (Desktop) &amp; `prismray-server` (Headless Web + systemd) | [Pacman Repo](#arch-linux-pacman) / [AUR Recipes](packaging/aur/README.md) |
| **Windows (x64)** | Full &amp; Lite: `.exe` (NSIS) and `.msi` (WiX) | [GitHub Releases](https://github.com/CRACKRAMMER/PrismRay/releases) |
| **macOS (ARM64)** | Full &amp; Lite: `.dmg` (Apple Silicon, macOS 12+) | [Homebrew Tap](#macos-homebrew) / [GitHub Releases](https://github.com/CRACKRAMMER/PrismRay/releases) |
| **Headless Linux / Routers** | `x64` &amp; `arm64` `.tar.gz` (static musl Rust `prismray-server` + `sing-box` + Web UI) | [GitHub Releases](https://github.com/CRACKRAMMER/PrismRay/releases) |
| **Android (ARM64)** | `.apk` (in-process Rust control plane in `libfrontend_lib.so` + `libsingbox.so`, `libxray.so`, `libhev-socks5-tunnel.so`, full TUN VPN) | [GitHub Releases](https://github.com/CRACKRAMMER/PrismRay/releases) |

> Verify downloaded packages against `SHA256SUMS.txt` attached to each release (`sha256sum -c SHA256SUMS.txt`).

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
sudo pacman -Syu prismray          # Desktop client (Tauri v2 + in-process Rust control plane)
sudo pacman -Syu prismray-server   # Optional headless Web server + systemd user unit
```

See [packaging/aur/README.md](packaging/aur/README.md) for GPG verification, direct `pacman -U`, and local `makepkg -si` recipes.

### Headless Linux Web Server

```sh
tar -xzf prismray-v<VERSION>-headless-linux-x64.tar.gz
cd prismray-headless-linux-x64
./prismray-server
# Open http://127.0.0.1:2178 and enter the one-time bootstrap token printed to stderr
```

### OpenWrt Router Deployment

Deploy onto ARM64 OpenWrt routers (including 512 MiB NAND appliances) with static musl Rust `prismray-server`, cross-compiled `sing-box`, `tproxy-openwrt.sh` Fail-Open guards, and `PRISMRAY_VPN_GUARD` firewall rules:

```sh
./scripts/deploy-openwrt.sh root@<router-ip>
```

> Supports live UI switching across `TPROXY`, `TUN · system`, `TUN · gVisor`, and `TUN · mixed`, configurable LAN CIDR source bypass, and optional unattended boot unlock (`.appliance.key`). See [docs/HEADLESS.md](docs/HEADLESS.md) for details.

---

## Architecture

```
                         ┌────────────────────────────────────────────────┐
  Web / Desktop /        │   Rust Control Plane (prismray-core)           │
  OpenWrt / Android UI ◄─┤   • In-process in Tauri Desktop & Android JNI  │
  (React 19 + TS)        │   • Static musl prismray-server on Linux/Wrt   │
                         │   • Axum REST/WS API · SQLite v100 Vault       │
                         └───────────────────────┬────────────────────────┘
                                                 │
               ┌─────────────────────────────────┴─────────────────────────────────┐
               ▼                                                                   ▼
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
├── crates/
│   ├── prismray-core/                # Pure Rust control-plane library (storage, crypto, auth, parsers,
│   │                                 # sing-box/Xray compilers, orchestrator, Axum REST/WS API, embedded)
│   └── prismray-server/              # Standalone headless Linux / OpenWrt static musl CLI binary
├── backend/
│   └── singbox-android/              # Go 1.26 custom sing-box wrapper (Android tun_fd & platform builds)
├── frontend/                         # React 19 + Vite 7 + Tailwind CSS 4 + Tauri v2
│   ├── src/
│   │   ├── components/               # AuthGate, NodeFormModal (<dialog>), ProfileSwitcher, UI kit
│   │   ├── lib/                      # api.ts, helpers.ts, i18n.ts (EN/ZH), theme.ts
│   │   ├── store/appStore.ts         # Unified state + WebSocket telemetry + Android bridge
│   │   └── views/                    # Overview, Proxies, Connections, Subscriptions, Routing, Settings
│   └── src-tauri/                    # Tauri v2 desktop & Android JNI shell (embeds prismray-core in-process)
├── packaging/                        # Arch / AUR PKGBUILDs, desktop entry, systemd user unit
├── scripts/                          # Build, OpenWrt deploy/TPROXY, release & integration tests
└── docs/                             # Screenshots, feature matrix, headless & release guides
```

</details>

<details>
<summary><strong>Build From Source &amp; Verification Commands</strong></summary>

### Prerequisites

- **Rust** (`stable`), **Node.js** `22+`, **Go** `1.26+` (used for building custom `sing-box` data-plane binaries in `backend/singbox-android`)
- **Static musl cross-build (optional, for Headless / OpenWrt)**: `zig` `0.14+` and `cargo-zigbuild` with targets `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`
- **Linux Desktop deps**: `webkit2gtk-4.1`, `gtk3`, `libayatana-appindicator3`, `openssl`, `librsvg`
- **Android APK deps (optional)**: JDK 21, Android SDK (`platforms;android-36`, `build-tools;35.0.0`), NDK `29.0.14206865`, Rust target `aarch64-linux-android`

### Desktop Dev &amp; Headless Build

```sh
# Desktop dev (in-process Rust control plane)
cd frontend && npm install && npm run desktop:dev

# Headless Linux tarballs (static musl x64 / arm64)
python3 scripts/build_headless.py
```

### Android APK (`arm64-v8a`)

```sh
python3 scripts/build_android_natives.py --download --abis arm64-v8a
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
cargo test --workspace --locked
cargo clippy --workspace --all-targets -- -D warnings
cargo test --manifest-path frontend/src-tauri/Cargo.toml --locked
go -C backend/singbox-android vet ./... && go -C backend/singbox-android test -race ./...
npm --prefix frontend test && npm --prefix frontend run build
python3 -m unittest discover -s scripts -p 'test_*.py'
```

> Default desktop paths: configuration (`settings.json`, `prismray.db`) lives in `~/.config/prismray/` on Linux (`%APPDATA%\prismray\` on Windows, `~/Library/Application Support/prismray/` on macOS); cores and rulesets live in `~/.local/share/prismray/`. Android package ID: `com.crackrammer.prismray`.

</details>

---

## Documentation

- [Changelog (English)](CHANGELOG.md) · [更新日志（简体中文）](CHANGELOG.zh-CN.md)
- [Features &amp; Verification Scope](docs/FEATURES.md)
- [Headless Linux / OpenWrt Web Deployment](docs/HEADLESS.md)
- [Subscription Compatibility Matrix](docs/SUBSCRIPTIONS.md)
- [Arch Linux / AUR Recipes](packaging/aur/README.md)
- [GitHub Actions Release Guide](docs/RELEASING.md)

## License

Licensed under [MPL-2.0](LICENSE). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
