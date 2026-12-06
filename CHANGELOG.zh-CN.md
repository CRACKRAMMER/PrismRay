# 更新日志

PrismRay 的所有重要变更均记录于此文件。

> For the English changelog, see [CHANGELOG.md](CHANGELOG.md).

## [1.2.0] - 2026-12-06

### 版本亮点
- **Linux 桌面原生 `nftables` TPROXY 与统一四模式透明代理**：为 Linux 桌面端新增独立隔离的 `inet prismray_tproxy` 透明代理支持，与 OpenWrt 统一提供 `TPROXY`、`TUN · system`、`TUN · gVisor`、`TUN · mixed` 四模式热切换（策略路由 `fwmark 0x2178` / 表 `2179` / 优先级 `5255`），支持 `sudo` 缓存与 `pkexec` 提权、进程退出或异常自动 Fail-Open 清理规则，并在概览页与设置页提供一致的视觉切换面板。
- **全平台多网卡主路由识别、防串线与副网卡局域网保护**：同时解析 Linux `/proc/net/route` 与 macOS `netstat -rn -f inet`（自动过滤苹果 `awdl`/`anpi`/`llw`/`bridge` 等虚拟接口），在多物理网卡环境下自动锁定主路由出站，同时为副物理网卡及 ZeroTier 等独立局域网子网自动生成专属 `bind_interface` 直连出站（杜绝 TUN 下锁定主网卡导致副网卡 NAS/内网断连）；当手动锁定的网卡拔线/离线时自动降级到当前在线主路由；在 Linux/macOS 多网卡 TUN 下自动放宽 `strict_route`，全平台提供一键出站网卡选择器，并按 RFC 6761 本地 0ms 响应 `.invalid` 域名避免无效 DNS 报错。
- **OpenWrt 路由器透明代理与低内存深度优化**：完整支持路由器无桌面模式下 `tproxy` / `tun-system` / `tun-gvisor` / `tun-mixed`（`prismray0`）实时切换、`.1–.99` 精准 CIDR 局域网源地址绕过、Fail-Open `dnsmasq -> :1053` 真实 IP 分流（路由器端强制关闭 FakeIP）、`mtkhnat` 硬件加速管理、`sing-box` 崩溃/OOM 自动回退看门狗，以及面向 512 MiB 闪存机型的内存优化（SQLite `cache_size=-1024` / `mmap_size=0`、精简日志缓冲、默认构建剔除 `with_gvisor` 并收紧 `GOMEMLIMIT`/`GOGC`），配套可复用脚本 [deploy-openwrt.sh](scripts/deploy-openwrt.sh) 与 [tproxy-openwrt.sh](scripts/tproxy-openwrt.sh)。
- **虚拟组网共存与安全纵深加固**：新增 IPv4/IPv6 双栈 `PRISMRAY_VPN_GUARD` 防火墙隔离规则，防止内网免密 Mixed 代理端口暴露给 `tailscale0` / `zt+` 虚拟网卡；放行 UDP `41641` / `9993` P2P 打洞流量；统一桌面端、Android 与 Web 端锁屏/退出登录语义——锁定或退出后立即拦截 `/api/nodes` 等敏感接口（`401/423`）并断开 WebSocket 推送，同时**保持代理内核与透明代理持续在线不断流**（锁屏页展示 `proxy_running` 在线徽章）；新增可选无人值守开机自解（`.appliance.key`）、严格纯代理订阅拉取与 SSRF/IPv4 映射 IPv6 回环防护。
- **界面重构与可视化分流预设**：全新响应式顶部 Hero 工具栏与右对齐连接按钮、侧边栏/顶栏一键锁屏入口、概览行内四模式引擎切换器与设置四卡片引擎面板、6 套精选可视化分流预设（AI 服务、开发者平台、Telegram、Google、国内直连、私有/局域网直连）、修复跨标签页锚点跳转，并根据宿主运行环境动态隐藏不支持的系统代理或桌面 TUN 选项。
- **跨平台桌面端与 Android VPN 体验打磨**：为 macOS 内核 `utun` 透明代理补齐管理员 `sudo` 实时验密弹窗与安全设置加密凭证管理（禁用不安全的 `setuid root` 且避免密码透传子进程）；修复 Linux 桌面端 `.desktop` 快捷方式被历史 `NoDisplay=true` 残留覆盖隐藏的问题并为 `.deb`/`.rpm` 绑定标准桌面模板；Android 端新增常驻通知栏开关与主流 OEM 后台保活指引、运行时 IPC 安全加固与无桌面环境启动恢复优化。

## [1.1.0] - 2026-11-28

### 版本亮点
- **统一 `sing-box` 内核封装与特权 TUN 加固**：内置 `with_tailscale` 统一内核、支持 `PRISMRAY_TAILSCALE_STATUS_TOKEN` 实例匹配、`sudo` TUN 下原子 `0o600` 文件属主移交（防符号链接攻击）以及 Linux IPv4/IPv6 残留 `2178` 路由表自动清理。
- **宿主机 Tailscale 共存、IPv6 管控与 WebRTC 防泄漏**：自动检测宿主机外部 Tailscale 并直连分流（含 MagicDNS `100.100.100.100:53`）、默认开启**禁用 IPv6**（抢先拦截 `AAAA`/`HTTPS` 解析）、云元数据 IMDS 地址阻断、WebRTC STUN/TURN 泄漏管控与负载均衡分片熔断修复。
- **安全鉴权与跨端可靠性提升**：Argon2id `recordGen` 竞态消除、确定性订阅内容哈希节点 ID 迁移、SSRF 内网网段与 FakeIP 加固、编译配置脱敏、Windows DPAPI `.device.key`、macOS Touch ID ObjC ABI 修复以及 Android `ProxyVpnService` 代际守卫与严格 HTTPS/SHA-256 应用内更新校验。
- **实用功能拓展**：实时连接一键转分流规则、批量节点去重/克隆/导出（`PATCH /api/nodes/batch`）、13 套内置 `.srs` 规则集目录、Tailscale 子网/出口节点宣告与 Taildrop 文件发送、单连接实时速率监控、多场景配置切换及二维码分享。
- **桌面 UI 现代化与打包 CI 升级**：Linear/Raycast 风格浅色/深色对比度体系、双色 SVG 渐变吞吐量图表、原生顶层 `<ModalDialog>` 过渡动效、Arch `/usr/lib/prismray-server/sing-box` 路径对齐与 Windows 签名后 `.sig` 重签。

## [1.0.1] - 2026-11-21

- 策略分组升级、DNS/TUN 分流修复、Android 端交互细节打磨与节点多选筛选标签。

## [1.0.0] - 2026-11-21

**PrismRay** 首个公开开源版本（MPL-2.0）。

### 版本亮点
- **双核数据面**：`sing-box 1.14+` 主数据面协同按需唤醒的 `Xray-core v26+` 认证 SOCKS 协处理器（支持 VLESS XHTTP / HTTPUpgrade / VLESS 加密 / REALITY ML-DSA-65）。
- **11 种协议与弹性多格式订阅**：覆盖 VLESS、VMess、Trojan、Shadowsocks（AEAD / SS2022 / UoT）、Hysteria2、TUIC v5、AnyTLS、WireGuard、NaiveProxy、SOCKS5、HTTP/HTTPS，兼容分享链接、Base64、Clash/Mihomo/Stash YAML、sing-box JSON、Xray/V2Ray JSON、SIP008 与 WireGuard `.conf`。
- **SQLite `v100` 加密存储与平台自适应鉴权**：Argon2id + AES-256-GCM 凭据加密、无桌面 Web 一次性令牌 + HttpOnly 会话、桌面/Android 随机回环端口 Bearer 认证 + 可选启动密码锁与生物识别解锁、Backup v4 导出与恢复。
- **桌面端与 Android 原生集成**：Tauri v2 原生 5 状态托盘图标、系统代理自动接管与还原、Linux `pkexec setcap` 无密 TUN 授权与 Arch Pacman 软件源；Android ARM64 原生内置 `libprismray.so`/`libsingbox.so`/`libxray.so` 全设备 TUN VPN、快捷磁贴、桌面小组件、分应用代理与原生相机扫码。
