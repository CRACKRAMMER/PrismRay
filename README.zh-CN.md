<div align="center">
  <img src="frontend/src-tauri/icons/128x128@2x.png" alt="PrismRay Logo" width="96" height="96" />
  <h1>PrismRay</h1>
  <p><strong>跨平台双核代理客户端、Linux / OpenWrt 透明代理网关与移动端 VPN</strong></p>
  <p>
    基于 <strong>Rust</strong> · <strong>React 19 + Tailwind CSS 4</strong> · <strong>Tauri v2</strong> · <strong>sing-box 1.14+</strong> · <strong>Xray-core v26+</strong> 构建
  </p>

  <p>
    <a href="https://github.com/CRACKRAMMER/PrismRay/releases"><img src="https://img.shields.io/badge/version-v2.0.2-6366f1?style=flat-square" alt="版本 v2.0.2" /></a>
    <a href="https://github.com/CRACKRAMMER/PrismRay/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/CRACKRAMMER/PrismRay/ci.yml?branch=main&style=flat-square&label=CI" alt="CI 状态" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MPL--2.0-10b981?style=flat-square" alt="MPL-2.0 协议" /></a>
    <img src="https://img.shields.io/badge/platforms-Linux%20%7C%20Windows%20%7C%20macOS%20%7C%20Android%20%7C%20OpenWrt-0f172a?style=flat-square" alt="支持平台" />
  </p>

  <p>
    <a href="README.md">English</a> · <strong>简体中文</strong>
  </p>

  <p>
    <a href="#界面预览">界面截图</a> ·
    <a href="#核心能力">核心能力</a> ·
    <a href="#安装指南">安装指南</a> ·
    <a href="#openwrt-路由器部署">OpenWrt 部署</a> ·
    <a href="#系统架构">系统架构</a> ·
    <a href="CHANGELOG.zh-CN.md">更新日志</a>
  </p>
</div>

---

## 界面预览

> 深色 / 浅色自适应界面，适配桌面端、无桌面 Web、OpenWrt 路由器与 Android 客户端（以下截图均采集自 `v2.0.0` 脱敏演示实例）。

<table>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/overview-dark-zh.png" alt="PrismRay 概览（深色模式）" />
      <p align="center"><strong>概览控制台 · 深色模式</strong><br /><sub>行内四模式 TPROXY/TUN 引擎切换、多网卡主路由标识、断流保护策略、WebRTC / Tailscale 状态卡片与代理/直连双通道实时曲线</sub></p>
    </td>
    <td width="50%">
      <img src="docs/screenshots/nodes-light-zh.png" alt="PrismRay 节点与策略分组（浅色模式）" />
      <p align="center"><strong>节点与策略分组 · 浅色模式</strong><br /><sub>自动优选 / 手动选择 / 故障转移策略组，支持延迟与带宽综合评分及 11 种协议卡片展示</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/routing-dark-zh.png" alt="PrismRay 路由与 DNS 策略（深色模式）" />
      <p align="center"><strong>路由分流、DNS 检测与 Tailscale 组网 · 深色模式</strong><br /><sub>DNS 泄漏自检、并行 Tailscale/Headscale 组网兼容，以及 6 套可视化分流规则预设与自由排序</sub></p>
    </td>
    <td width="50%">
      <img src="docs/screenshots/settings-light-zh.png" alt="PrismRay 透明代理与多网卡设置（浅色模式）" />
      <p align="center"><strong>透明代理引擎与多网卡保护 · 浅色模式</strong><br /><sub>四模式透明代理卡片、默认出站网卡锁定与 Fail-Open 规则回收保护</sub></p>
    </td>
  </tr>
</table>

---

## 核心能力

| 能力模块 | 说明 |
| :--- | :--- |
| **Rust 控制面** | 控制面完全由 Rust 实现（`crates/prismray-core` + `crates/prismray-server`）：桌面端（Tauri v2）与 Android（`libfrontend_lib.so` JNI）均为进程内直嵌运行，无控制面 Sidecar 子进程；无桌面 Linux 与 OpenWrt 提供静态 musl 单文件 `prismray-server`（体积约 `6.4 MiB`，常驻内存约 `8 MiB`）。 |
| **双核数据面** | **sing-box 1.14+** 承担主数据面（内置 `with_tailscale`、`.srs` 规则集、Clash API、TPROXY/TUN）；**Xray-core v26+** 仅在节点使用 `XHTTP`、`HTTPUpgrade`、`VLESS Encryption` 或 `REALITY ML-DSA-65` 时按需拉起为回环认证 SOCKS 协处理器。 |
| **Linux 桌面与 OpenWrt 四模式透明代理** | 支持 **`TPROXY`**（Linux 桌面隔离 `nftables` / OpenWrt `iptables`）、**`TUN · system`**、**`TUN · gVisor`** 与 **`TUN · mixed`** 模式切换；代理停止或异常退出时自动执行 **Fail-Open** 清理规则，避免整机或局域网断网。 |
| **多网卡默认路由保护** | 自动解析主机物理网卡默认路由与 Metric，检测多物理网卡共存场景，支持在透明代理面板锁定默认出站网卡，并在 Linux 桌面多网卡 TUN 下放宽 `strict_route` 以降低副网卡路由冲突。 |
| **OpenWrt 低内存路由器适配** | 内置部署与透明代理脚本（[deploy-openwrt.sh](scripts/deploy-openwrt.sh) / [tproxy-openwrt.sh](scripts/tproxy-openwrt.sh)），支持局域网 CIDR 源地址绕过、Fail-Open `dnsmasq -> :1053` 真实 IP 分流（自动关闭 FakeIP）、`mtkhnat` 硬件加速控制、2 线程 Tokio 运行时与受限 SQLite 缓存，适配 512 MiB 闪存与内存机型。 |
| **Tailscale 与 ZeroTier 共存** | IPv4/IPv6 双栈 `PRISMRAY_VPN_GUARD` 隔离内网免密代理端口防止跨虚拟网暴露，自动放行 UDP `41641`/`9993` P2P 流量；支持自动识别宿主机 Tailscale MagicDNS，也支持 `sing-box` 内置 `tsnet` 并行组网（Android 无需第二套 VPN）。 |
| **退出 / 锁屏不断代理** | 空闲自动锁屏与侧边栏锁定 / 退出登录会立即拦截节点、订阅与配置管理接口（返回 `HTTP 401/423` 并断开 WebSocket），同时保持代理内核与透明代理继续转发，重新验证密码或生物识别后恢复管理控制台。 |
| **11 种协议与多格式订阅** | 支持 `VLESS`、`VMess`、`Trojan`、`Shadowsocks`（AEAD / SS2022 / UoT）、`Hysteria2`、`TUIC v5`、`AnyTLS`、`WireGuard`、`NaiveProxy`、`SOCKS5`、`HTTP/HTTPS`，兼容分享链接、Base64、Clash/Mihomo YAML、sing-box JSON、Xray JSON、SIP008 与 WireGuard `.conf`，刷新时保留用户别名与收藏并返回结构化跳过诊断。 |
| **分流规则、断流策略与隐私自检** | 内置 6 套常用分流预设（AI 服务、开发者平台、Telegram、Google、国内直连、私有/局域网直连）与 13 套 `.srs` 规则集，提供三模式节点异常断流策略（`kill_switch` / `keep_retrying` / `direct_fallback`）、路由模拟与 DNS 泄漏自检、WebRTC 防护、IPv6 管控，以及代理通道订阅拉取与 SSRF 校验。 |
| **加密存储与多端原生集成** | **SQLite `v100`** 加密库（Argon2id + AES-256-GCM）、Backup v5/v4 加密备份还原、Tauri v2 桌面托盘与系统生物识别解锁；**Android ARM64** 原生 `VpnService`（`SCM_RIGHTS` FD 保护、快捷磁贴、桌面小组件、分应用代理、原生相机扫码）。 |

---

## 安装指南

### 各平台安装包选型速查

| 平台 | 版本 / 格式 | 获取方式 |
| :--- | :--- | :--- |
| **Linux (x64)** | **Full 版**（内置 `sing-box` + `Xray`，离线可用）&amp; **Lite 版**（精简壳体，按需下载核心）：`.deb` / `.rpm` / `.AppImage` | [GitHub Releases](https://github.com/CRACKRAMMER/PrismRay/releases) |
| **Arch Linux** | `prismray`（桌面端）&amp; `prismray-server`（无桌面 Web + systemd） | [Pacman 软件源](#arch-linux-pacman-统一源) / [AUR 构建说明](packaging/aur/README.md) |
| **Windows (x64)** | Full 版 &amp; Lite 版：`.exe`（NSIS 安装器）与 `.msi`（WiX） | [GitHub Releases](https://github.com/CRACKRAMMER/PrismRay/releases) |
| **macOS (ARM64)** | Full 版 &amp; Lite 版：`.dmg`（Apple Silicon，macOS 12+） | [Homebrew Tap](#macos-homebrew-tap) / [GitHub Releases](https://github.com/CRACKRAMMER/PrismRay/releases) |
| **无桌面 Linux / 路由器** | `x64` &amp; `arm64` `.tar.gz`（静态 musl Rust `prismray-server` + `sing-box` + Web 控制台） | [GitHub Releases](https://github.com/CRACKRAMMER/PrismRay/releases) |
| **Android (ARM64)** | `.apk`（Rust 控制面内嵌于 `libfrontend_lib.so` + `libsingbox.so` / `libxray.so` / `libhev-socks5-tunnel.so` 全流量 TUN） | [GitHub Releases](https://github.com/CRACKRAMMER/PrismRay/releases) |

> 下载后请使用 Release 附带的 `SHA256SUMS.txt` 校验文件完整性（`sha256sum -c SHA256SUMS.txt`）。

### macOS (`Homebrew Tap`)

```sh
# Full 版（内置 sing-box + Xray，离线可用）
brew install --cask --no-quarantine CRACKRAMMER/tap/prismray

# Lite 版（精简壳体，按需在线下载核心；与 Full 版互斥）
brew install --cask --no-quarantine CRACKRAMMER/tap/prismray-lite
```

> 开源发行版采用 ad-hoc 签名（无 Apple Developer ID 公证）；若未附带 `--no-quarantine`，首次启动前可执行 `xattr -dr com.apple.quarantine "/Applications/PrismRay.app"`。

### Arch Linux (`pacman` 统一源)

将 [`CRACKRAMMER/arch-repo`](https://github.com/CRACKRAMMER/arch-repo) 写入 `/etc/pacman.conf`：

```ini
[crackrammer]
SigLevel = Optional TrustAll
Server = https://crackrammer.github.io/arch-repo/arch/$arch
```

```sh
sudo pacman -Syu prismray          # 桌面端客户端（Tauri v2 + 进程内 Rust 控制面）
sudo pacman -Syu prismray-server   # 可选：无桌面 Web 服务 + systemd 用户单元
```

GPG 签名配置、`pacman -U` 单包安装与本地 `makepkg -si` 见 [packaging/aur/README.md](packaging/aur/README.md)。

### 无桌面 Linux Web 服务

```sh
tar -xzf prismray-v<VERSION>-headless-linux-x64.tar.gz
cd prismray-headless-linux-x64
./prismray-server
# 浏览器打开 http://127.0.0.1:2178 并输入终端 stderr 打印的一次性初始化令牌
```

### OpenWrt 路由器部署

将静态 musl Rust 控制面与交叉编译的 `sing-box` 部署至 ARM64 OpenWrt 路由器（适配 512 MiB NAND 机型），自动下发 `tproxy-openwrt.sh` 与 `PRISMRAY_VPN_GUARD` 防护规则：

```sh
./scripts/deploy-openwrt.sh root@<路由器IP>
```

> 支持后台界面切换 `TPROXY`、`TUN · system`、`TUN · gVisor`、`TUN · mixed`，支持局域网源地址绕过配置与可选无人值守开机自解（`.appliance.key`）。详见 [docs/HEADLESS.md](docs/HEADLESS.md)。

---

## 系统架构

```
                         ┌────────────────────────────────────────────────┐
  Web / Desktop /        │   Rust 控制面（prismray-core）                  │
  OpenWrt / Android UI ◄─┤   • 桌面端与 Android JNI 进程内直嵌             │
  (React 19 + TS)        │   • 无桌面 / OpenWrt 静态 musl prismray-server  │
                         │   • Axum REST/WS API · SQLite v100 加密库       │
                         └───────────────────────┬────────────────────────┘
                                                 │
               ┌─────────────────────────────────┴─────────────────────────────────┐
               ▼                                                                   ▼
┌─────────────────────────────────────┐         ┌──────────────────────────────────────┐
│   sing-box 1.14+ (主数据面)          │         │   Xray-core v26+ (按需协处理器)       │
│  • Linux nftables / OpenWrt TPROXY  │ SOCKS5  │  • 仅当节点使用 XHTTP、HTTPUpgrade、  │
│  • TUN (system / gVisor / mixed)    │◄───────►│    VLESS 加密或 REALITY ML-DSA-65    │
│  • Android tun_fd (SCM_RIGHTS)      │  桥接    │    (`pqv`) 时按需拉起                │
│  • 内置 Tailscale 并行组网 (tsnet)   │         └──────────────────────────────────────┘
│  • .srs 规则集与 Clash API 遥测      │
└─────────────────────────────────────┘
```

<details>
<summary><strong>源码编译与本地测试命令</strong></summary>

### 构建依赖

- **Rust**（`stable`）、**Node.js** `22+`、**Go** `1.26+`（用于编译 `backend/singbox-android` 自定义 `sing-box` 数据面内核）
- **静态 musl 交叉编译（无桌面 / OpenWrt 可选）**：`zig` `0.14+`、`cargo-zigbuild` 及 Rust 目标 `x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl`
- **Linux 桌面依赖**：`webkit2gtk-4.1`、`gtk3`、`libayatana-appindicator3`、`openssl`、`librsvg`
- **Android APK 可选依赖**：JDK 21、Android SDK（`platforms;android-36`、`build-tools;35.0.0`）、NDK `29.0.14206865`、Rust target `aarch64-linux-android`

### 桌面端开发与无桌面打包

```sh
# 桌面端开发模式（进程内 Rust 控制面）
cd frontend && npm install && npm run desktop:dev

# 构建无桌面 Linux 静态 musl tar.gz 包（x64 / arm64）
python3 scripts/build_headless.py
```

### Android APK 构建 (`arm64-v8a`)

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

### 全量验证测试

```sh
cargo test --workspace --locked
cargo clippy --workspace --all-targets -- -D warnings
cargo test --manifest-path frontend/src-tauri/Cargo.toml --locked
go -C backend/singbox-android vet ./... && go -C backend/singbox-android test -race ./...
npm --prefix frontend test && npm --prefix frontend run build
python3 -m unittest discover -s scripts -p 'test_*.py'
```

> 默认路径：桌面端配置与 `prismray.db` 位于 `~/.config/prismray/`（Windows：`%APPDATA%\prismray\`；macOS：`~/Library/Application Support/prismray/`），内核与 `.srs` 规则集位于 `~/.local/share/prismray/`。Android 包名为 `com.crackrammer.prismray`。

</details>

---

## 相关文档

- [更新日志（简体中文）](CHANGELOG.zh-CN.md) · [Changelog (English)](CHANGELOG.md)
- [功能清单与验证边界](docs/FEATURES.md)
- [无桌面 Linux / OpenWrt 部署指南](docs/HEADLESS.md)
- [订阅协议与格式兼容矩阵](docs/SUBSCRIPTIONS.md)
- [Arch Linux / AUR 打包说明](packaging/aur/README.md)
- [GitHub Actions 发布流程](docs/RELEASING.md)

## 开源协议

本项目基于 [MPL-2.0](LICENSE) 协议开源。第三方许可说明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
