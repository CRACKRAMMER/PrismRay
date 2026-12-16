<div align="center">
  <img src="frontend/src-tauri/icons/128x128@2x.png" alt="PrismRay Logo" width="96" height="96" />
  <h1>PrismRay</h1>
  <p><strong>跨平台双核代理客户端、Linux / OpenWrt 透明代理网关与移动端 VPN</strong></p>
  <p>
    基于 <strong>Go 1.26</strong> · <strong>React 19 + Tailwind CSS 4</strong> · <strong>Tauri v2</strong> · <strong>sing-box 1.14+</strong> · <strong>Xray-core v26+</strong> 构建
  </p>

  <p>
    <a href="https://github.com/CRACKRAMMER/PrismRay/releases"><img src="https://img.shields.io/badge/version-v1.2.1-6366f1?style=flat-square" alt="版本 v1.2.1" /></a>
    <a href="https://github.com/CRACKRAMMER/PrismRay/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/CRACKRAMMER/PrismRay/ci.yml?branch=main&style=flat-square&label=CI" alt="CI 状态" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MPL--2.0-10b981?style=flat-square" alt="MPL-2.0 协议" /></a>
    <img src="https://img.shields.io/badge/platforms-Linux%20%7C%20Windows%20%7C%20macOS%20%7C%20Android%20%7C%20OpenWrt-0f172a?style=flat-square" alt="支持平台" />
  </p>

  <p>
    <a href="README.md">English</a> · <strong>简体中文</strong>
  </p>

  <p>
    <a href="#界面预览">界面截图</a> ·
    <a href="#核心亮点">核心亮点</a> ·
    <a href="#安装指南">安装指南</a> ·
    <a href="#openwrt-路由器一键部署">OpenWrt 部署</a> ·
    <a href="#系统架构">系统架构</a> ·
    <a href="CHANGELOG.zh-CN.md">更新日志</a>
  </p>
</div>

---

## 界面预览

> 深色 / 浅色高对比度自适应界面，完整适配桌面端、无桌面 Web、OpenWrt 路由器与 Android 手机（以下截图均采集自 `v1.2.0` 脱敏演示实例）。

<table>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/overview-dark-zh.png" alt="PrismRay 概览（深色模式）" />
      <p align="center"><strong>概览控制台 · 深色模式</strong><br /><sub>行内四模式 TPROXY/TUN 引擎切换、多网卡主路由标识、WebRTC / Tailscale 状态卡片与代理/直连双通道实时曲线</sub></p>
    </td>
    <td width="50%">
      <img src="docs/screenshots/nodes-light-zh.png" alt="PrismRay 节点与策略分组（浅色模式）" />
      <p align="center"><strong>节点与策略分组 · 浅色模式</strong><br /><sub>自动优选 / 手动选择 / 故障转移策略组，支持延迟与带宽综合评分及 11 种现代协议卡片展示</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/routing-dark-zh.png" alt="PrismRay 路由与 DNS 策略（深色模式）" />
      <p align="center"><strong>路由分流、DNS 检测与 Tailscale 组网 · 深色模式</strong><br /><sub>DNS 泄漏自检、并行 Tailscale/Headscale 组网兼容，以及 6 套可视化分流规则预设与自由排序</sub></p>
    </td>
    <td width="50%">
      <img src="docs/screenshots/settings-light-zh.png" alt="PrismRay 透明代理与多网卡设置（浅色模式）" />
      <p align="center"><strong>透明代理引擎与多网卡防串线 · 浅色模式</strong><br /><sub>统一四模式透明代理卡片、一键锁定默认出站网卡（多网卡防串线）与 Fail-Open 断流保护</sub></p>
    </td>
  </tr>
</table>

---

## 核心亮点

| 核心能力 | 特性说明 |
| :--- | :--- |
| **双核协同数据面** | **sing-box 1.14+** 承担主数据面（内置 `with_tailscale`、`.srs` 规则集、Clash API、TPROXY/TUN），**Xray-core v26+** 按需作为回环认证 SOCKS 协处理器唤醒，完整支持 `XHTTP`、`HTTPUpgrade`、`VLESS Encryption` 与后量子 `REALITY ML-DSA-65`。 |
| **Linux 桌面 & OpenWrt 统一四模式透明代理** | 原生支持 **`TPROXY`**（Linux 桌面隔离 `nftables` / OpenWrt `iptables`）、**`TUN · system`**、**`TUN · gVisor`** 与 **`TUN · mixed`** 一键无感热切换；进程停止或异常崩溃时自动 **Fail-Open** 清理规则，杜绝整机/局域网断网。 |
| **多网卡主路由识别与防串线** | 自动解析主机物理网卡默认路由与 Metric，检测多物理网卡共存场景，在透明代理面板内一键锁定默认出站网卡，并在 Linux 桌面多网卡 TUN 下智能放宽 `strict_route`，彻底消除副网卡连接重置报错。 |
| **OpenWrt 低内存路由器深度优化** | 内置一键部署与透明代理脚本（[deploy-openwrt.sh](scripts/deploy-openwrt.sh) / [tproxy-openwrt.sh](scripts/tproxy-openwrt.sh)），支持 `.1–.99` 精准 CIDR 源地址绕过、Fail-Open `dnsmasq -> :1053` 真实 IP 分流（自动关闭 FakeIP）、`mtkhnat` 硬件加速协同，以及 512 MiB 闪存友好内存限额（`GOMEMLIMIT` + SQLite 缓存限流）。 |
| **Tailscale / ZeroTier 零冲突共存** | IPv4/IPv6 双栈 `PRISMRAY_VPN_GUARD` 隔离内网免密代理端口防止跨虚拟网暴露，自动放行 UDP `41641`/`9993` P2P 打洞流量；支持自动识别宿主机 Tailscale MagicDNS，也支持 `sing-box` 内置 `tsnet` 并行组网（Android 无需第二套 VPN）。 |
| **退出/锁屏不断代理** | 空闲自动锁屏与侧边栏一键锁定/退出登录立即隐藏节点、订阅与敏感配置（API 返回 `HTTP 401/423` 并断开 WebSocket 推送），但**代理内核与透明代理保持在线不断流**，重新验证密码或生物识别即可回到控制台。 |
| **11 种协议与弹性多格式订阅** | 完整支持 `VLESS`、`VMess`、`Trojan`、`Shadowsocks`（AEAD / SS2022 / UoT）、`Hysteria2`、`TUIC v5`、`AnyTLS`、`WireGuard`、`NaiveProxy`、`SOCKS5`、`HTTP/HTTPS`，兼容分享链接、Base64、Clash/Mihomo YAML、sing-box JSON、Xray JSON、SIP008 与 WireGuard `.conf`，自动保留用户备注与收藏。 |
| **可视化分流预设与隐私防泄漏** | 内置 6 套常用分流预设（AI 服务、开发者平台、Telegram、Google、国内直连、私有/局域网直连）与 13 套 `.srs` 规则集，提供路由模拟与 DNS 泄漏自检、WebRTC 防泄漏、默认开启 IPv6 管控，以及严格的纯代理订阅拉取与 SSRF 防护。 |
| **加密存储与全平台原生集成** | **SQLite `v100`** 加密库（Argon2id + AES-256-GCM）、Backup v4 加密备份还原、Tauri v2 桌面托盘与系统生物识别解锁；**Android ARM64** 原生 `VpnService`（`SCM_RIGHTS` FD 保护、快捷磁贴、桌面小组件、分应用代理、原生相机扫码）。 |

---

## 安装指南

### 各平台安装包选型速查

| 平台 | 版本 / 格式 | 获取方式 |
| :--- | :--- | :--- |
| **Linux (x64)** | **Full 版**（内置 `sing-box` + `Xray`，离线开箱即用）& **Lite 版**（精简壳体，按需下载核心）：`.deb` / `.rpm` / `.AppImage` | [GitHub Releases](https://github.com/CRACKRAMMER/PrismRay/releases) |
| **Arch Linux** | `prismray`（桌面端）& `prismray-server`（无桌面 Web + systemd） | [Pacman 软件源](#arch-linux-pacman-统一源) / [AUR 构建说明](packaging/aur/README.md) |
| **Windows (x64)** | Full 版 & Lite 版：`.exe`（NSIS 安装器）与 `.msi`（WiX） | [GitHub Releases](https://github.com/CRACKRAMMER/PrismRay/releases) |
| **macOS (ARM64)** | Full 版 & Lite 版：`.dmg`（Apple Silicon，macOS 12+） | [Homebrew Tap](#macos-homebrew-tap) / [GitHub Releases](https://github.com/CRACKRAMMER/PrismRay/releases) |
| **无桌面 Linux / 路由器** | `x64` & `arm64` `.tar.gz`（内置 Go 后端 + Web 控制台） | [GitHub Releases](https://github.com/CRACKRAMMER/PrismRay/releases) |
| **Android (ARM64)** | `.apk`（Rust 控制面内嵌于 `libfrontend_lib.so` + `libsingbox.so` / `libxray.so` / `libhev-socks5-tunnel.so` 全流量 TUN） | [GitHub Releases](https://github.com/CRACKRAMMER/PrismRay/releases) |

> 下载后请使用 Release 附带的 `SHA256SUMS.txt` 校验文件完整性（`sha256sum -c SHA256SUMS.txt`）。

### macOS (`Homebrew Tap`)

```sh
# Full 版（内置 sing-box + Xray，离线开箱即用）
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
sudo pacman -Syu prismray          # 桌面端客户端（Tauri v2 + Go 后端）
sudo pacman -Syu prismray-server   # 可选：无桌面 Web 服务 + systemd 用户单元
```

GPG 签名配置、`pacman -U` 单包安装与本地 `makepkg -si` 见 [packaging/aur/README.md](packaging/aur/README.md)。

### 无桌面 Linux Web 服务

```sh
tar -xzf prismray-headless-linux-x64.tar.gz
cd prismray-headless-linux-x64
./prismray-server
# 浏览器打开 http://127.0.0.1:2178 并输入终端 stderr 打印的一次性初始化令牌
```

### OpenWrt 路由器一键部署

一键将 PrismRay 部署至 ARM64 OpenWrt 路由器（深度适配 512 MiB NAND 内存机型），自动交叉编译低内存 `sing-box`、下发 `tproxy-openwrt.sh` 与 `PRISMRAY_VPN_GUARD` 防护规则：

```sh
./scripts/deploy-openwrt.sh root@<路由器IP>
```

> 支持后台界面热切换 `TPROXY`、`TUN · system`、`TUN · gVisor`、`TUN · mixed`，支持 `.1–.99` 局域网源地址绕过与可选无人值守开机自解（`.appliance.key`）。详见 [docs/HEADLESS.md](docs/HEADLESS.md)。

---

## 系统架构

```
                         ┌────────────────────────────────────┐
  Web / Desktop /        │   Go 1.26 控制面                   │
  OpenWrt / Android UI ◄─┤   • REST + WebSocket 实时推送      │
  (React 19 + TS)        │   • SQLite v100 加密凭据库         │
                         │   • 锁屏/退出仅锁界面不断代理       │
                         └─────────────────┬──────────────────┘
                                           │
               ┌───────────────────────────┴───────────────────────────┐
               ▼                                                       ▼
┌─────────────────────────────────────┐         ┌──────────────────────────────────────┐
│   sing-box 1.14+ (主数据面)          │         │   Xray-core v26+ (按需协处理器)       │
│  • Linux nftables / OpenWrt TPROXY  │ SOCKS5  │  • 仅当节点使用 XHTTP、HTTPUpgrade、  │
│  • TUN (system / gVisor / mixed)    │◄───────►│    VLESS 加密或后量子 REALITY        │
│  • Android tun_fd (SCM_RIGHTS)      │  桥接    │    ML-DSA-65 (`pqv`) 时按需拉起      │
│  • 内置 Tailscale 并行组网 (tsnet)   │         └──────────────────────────────────────┘
│  • .srs 规则集与 Clash API 遥测      │
└─────────────────────────────────────┘
```

<details>
<summary><strong>源码编译与本地测试命令</strong></summary>

### 构建依赖

- **Go** `1.26+`、**Node.js** `22+`、**Rust**（`stable`）
- **Linux 桌面依赖**：`webkit2gtk-4.1`、`gtk3`、`libayatana-appindicator3`、`openssl`、`librsvg`
- **Android APK 可选依赖**：JDK 21、Android SDK（`platforms;android-36`、`build-tools;35.0.0`）、NDK `29.0.14206865`、Rust target `aarch64-linux-android`

### 桌面端开发与无桌面打包

```sh
# 桌面端开发模式
cd frontend && npm install && npm run desktop:dev

# 构建无桌面 Linux tar.gz 包
python3 scripts/build_headless.py
```

### Android APK 构建 (`arm64-v8a`)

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

### 全量验证测试

```sh
go -C backend test -race ./... && go -C backend vet ./...
npm --prefix frontend test && npm --prefix frontend run build
cargo check --manifest-path frontend/src-tauri/Cargo.toml --locked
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
