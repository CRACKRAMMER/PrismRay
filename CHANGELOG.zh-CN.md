# 更新日志

PrismRay 的所有重要变更均记录于此文件。

> For the English changelog, see [CHANGELOG.md](CHANGELOG.md).

## [未发布]

## [2.1.1] - 2026-12-27

- 负载均衡界面显示运行中核心的活跃、备用、冷却和探测失败节点。TCP 和 UDP 分别轮询、分别补位。域名哈希按公共后缀列表识别同一可注册域名。
- 单节点延迟测试会把结果同步给出口和探测地址相同的负载均衡组，避免逐组重复探测其他节点。手动测试整个策略组仍会刷新全组。
- 负载均衡组可作为节点和策略组的前置中转。自动切换时保留现有连接，并延长中转线路的 TLS 握手等待时间。
- 修复升级、切换和状态显示时节点与策略组 ID 冲突的问题，兼容包含 `--via-` 的自定义 ID。控制面确认核心完成模式和策略切换后再更新状态。
- 修复密钥环或设置存储异常时会话设置的回滚问题，同步订阅刷新按钮与实际请求状态。

## [2.1.0] - 2026-12-26

- **原生负载均衡 v2（`round_robin` / `random` / `domain_hash`）与统一动态 Top-N 健康池**：在统一 `sing-box` 封装（`backend/singbox-android`，版本输出 `Features: load-balance,load-balance-v2`）中升级自定义 `load-balance` 出站，原生支持按连接轮询（默认）、按连接随机及基于 eTLD+1 根域名的 Rendezvous（HRW）一致性哈希；三种模式统一支持自定义启用节点数量（留空或 `0` 启用全部健康节点，`1..=256` 动态选取延迟最低的前 N 个健康节点，含启动探活、`tolerance` 滞回与被动冷却时无需重启内核的备选池即时回填）；内置 DNS 与亲和域名最快节点优先路径，避免将 SOCKS5 目标端拒绝码（`code=2`/`code=5`）误计为代理节点冷却，并通过外层薄 `selector` 包裹确保直接指向负载均衡组的自定义规则与监听端口同样服从 Kill Switch 与 `direct_fallback`。前端在「负载均衡」策略下提供二级路由模式菜单、客观场景说明与统一节点数配置，并在旧版内核上平滑降级。
- **数据面延迟与前端渲染优化**：启用 `dns.optimistic: true`、按内存分级的 `dns.cache_capacity`（桌面 `4096` / 路由器与 Android `2048`）及持久化 `experimental.cache_file`（启动时同步校准 `clash_mode` 与选择器）；在未启用独立或定向监听器时将纯 IP 本地/组网直连规则（Tailscale、ZeroTier、`secondary_direct`、`bypass_lan` 与 `clash_mode: Direct`）前置至 `action: "sniff"` 之前，避免局域网与直连流量进入嗅探慢路径。前端隔离 `OverviewView` 每秒流量遥测订阅、消除 `ConnectionsView` 级联二次渲染、合并共享 `useIsMobile` 监听、按需挂载 `HoverPopover`、统一 IPv6 禁用状态读写并修复后端重启后日志 `seq` 回滚停滞。
- **策略组超时驱逐与故障切换修复**：在 `evict_and_refresh_auto_group` 中新增逐节点 `/proxies/{tag}/delay` 探测以驱逐过期 URLTest 历史并持久化 `-1` 延迟；将出站 TLS `handshake_timeout` 与 `connect_timeout_seconds` 对齐；将 `failover` 的 `unavailable_only` 容差上限收敛至 `30000` 以消除 `uint16` 回绕；启动时校准 `proxy`、`group-*`、`lb-shard-*` 与 `clash_mode` 防止 `cache.db` 复活过期状态；修复 ID 以 `-auto` 结尾的策略组选路跳过问题，并完善 `LB-1` 活分片对比驱逐与后台次级组巡检。
- **控制面、原生外壳、脚本与 CI 安全加固**：加固 `system-proxy.json` 恢复命令白名单、订阅/规则集/探活与测速 URL 的 SSRF 校验（含 DoH/CNAME/本地 DNS 及特殊 IPv4/IPv6 网段）、规则集符号链接与路径穿越拦截、`AuthManager` 状态与密钥环串行提交、订阅删除原子化与前缀隔离、YAML 锚点流式内存预算、Shadowsocks UTF-8 `%` 链接解码、锁态 fail-closed 拦截及 Xray 运行时随机 SOCKS5 凭据与日志脱敏。修复 macOS Objective-C 生物识别 RAII 与超时取消、Linux `.desktop` 换行注入与 GPU 检测、Android `ProxyVpnService` 静默前台通知通道、`Os.poll()` 自管道安全关闭、重叠停机代际保护与 `MainActivity` 异步图标读取。加固 `build_appimage.py` fail-closed SHA-256 校验、`deploy-openwrt.sh` Xray 端口 `10809` 与参数严格校验、CI 桌面 Clippy、`cargo-zigbuild` 固定 SHA-256、Windows Lite/Full 签名与 `.sig` 一致性、临时签名材料自动清理、Homebrew Tap 预发布过滤与凭据助手认证，以及 Arch `pkgrel` 动态匹配。
- **分层端到端测试与版本化发布附件**：在 `tests/e2e/` 新增纯标准库分层 E2E 测试并接入 CI，覆盖控制面 API/WS、真实内核故障切换、原生 v2 负载均衡（轮询、分片随机下载、Rendezvous 域名哈希、动态 Top-N 与备选即时回填、直指负载均衡组自定义规则 Kill Switch）与安全回归；将带版本号的发布附件命名（`prismray-v<VERSION>-...`）固化到发布脚本、发布说明、Homebrew Cask 识别与文档中，同时保留 `SHA256SUMS.txt`、`ARCH-SHA256SUMS.txt` 与无桌面压缩包内目录结构。

## [2.0.2] - 2026-12-20

- 修复 Android 横屏时侧栏导航被挤压、系统栏遮挡标题的问题。系统栏图标随应用明暗主题切换。
- 场景切换期间或读取路由配置失败时，禁用快捷修改，避免覆盖已有规则。

- 冷启动时等待内嵌后台就绪，超时可重新连接。停核前先恢复系统代理并撤销正在生效的流量接管。
- 后台刷新时保留节点和路由草稿。订阅告警与上次导入结果分开显示，删除订阅及批量删除节点前增加确认。
- 节点去重时保留中继、策略组、监听器及其他路由配置仍在使用的节点。切换路由配置前保护未保存的编辑。
- 路由模拟可填写源端口。目标端口与端口范围按并集合并，支持省略范围一端。
- 停机时等待正在写入的流量记录落库，阻止迟到的订阅重启采样。
- 暂停连接刷新时固定总流量和时长。按实际持续时间排序，区分历史记录为空和筛选无匹配。
- 新增可检索的日志快照，支持键盘定位和整行复制。切换手机与桌面布局时保留侧栏宽度偏好。
- 共用控件和日志表格使用 PrismDesign 1.1.0 正式归档。
- 校验两份锁文件的本地 Rust 包版本和 Android 安装包元数据，单独生成 Arch 软件包校验清单。

## [2.0.1] - 2026-12-19

- 桌面端、Android 和 Web 控制台的共用控件迁移至 PrismDesign 1.0.0，沿用原有主题、布局密度和输入框清空操作。
- 在节点编辑器中，关闭选择面板会保留表单草稿并将焦点移回触发按钮。Android 系统返回键优先关闭最上层面板。
- 修复节点密码输入框与标签的关联，并在提权请求失败后将焦点移回密码框。
- 无桌面安装包包含更新后的 Web 控制台。OpenWrt 用户可参考[部署脚本](scripts/deploy-openwrt.sh)。
- 已知问题：Linux AppImage 首次启动时可能提示后台仍在启动。等待片刻后点击“重新连接”即可。

## [2.0.0] - 2026-12-17

- **Rust 控制面迁移（`prismray-core` + `prismray-server`）**：将控制面由 Go 迁移为 Rust 实现（`crates/prismray-core` 核心库与 `crates/prismray-server` 无桌面服务程序）；数据面继续保留统一的 Go `sing-box 1.14.4` 封装（`backend/singbox-android`）、按需启停的 `Xray-core v26+` 协处理器与 Android C `libhev-socks5-tunnel.so`。
- **桌面端与 Android 进程内集成**：桌面端将 `prismray-core` 直接编译进 Tauri 主进程（不再附带 `prismray-server` sidecar 进程，生物识别 HMAC 密钥进程内共享）；Android 端将 `prismray-core` 编入 `libfrontend_lib.so` 并通过 JNI（`PrismRayCoreNative`）在 `MainActivity`、`ProxyVpnService`、快捷磁贴、桌面小组件与开机自启之间共享同一核心实例（不再附带 `libprismray.so` 子进程）。
- **OpenWrt / 无桌面静态 `musl` 构建**：`prismray-server` 采用静态链接的 `aarch64-unknown-linux-musl` 构建（二进制约 6.3 MiB，原 Go 版本约 16.4 MiB），512 MiB OpenWrt 路由器实测匿名堆内存 `RssAnon` 约 1.7 MiB、3 线程、无 GC 停顿；兼容 [deploy-openwrt.sh](scripts/deploy-openwrt.sh) 与 [tproxy-openwrt.sh](scripts/tproxy-openwrt.sh)。
- **数据与接口兼容**：兼容既有 `v1.2.x` SQLite `v100` 数据库、Argon2id/AES-256-GCM 密文、v5 加密备份、`.appliance.key` / `.device.key` 密钥环、`settings.json` 及全部前后端 HTTP/WebSocket API，并通过 33 份 `sing-box` / `Xray` Golden-File 编译一致性测试与 `sing-box check` 校验。
- **代理、测速、故障切换与安全审计修复**：修复 Linux 桌面 TUN 下沙盒延迟/速度测试回环（自动附加 `SO_MARK`、`default_interface`、`disable_ipv6` 与沙盒进程 `Drop` 回收）、`urltest`/`failover` 与 `speed_first` 策略组选路、负载均衡分片 `direct_fallback` 回落及切网退避重置；修复 Android TUN 接收线程 `poll()` 自管道关闭竞态、Fail-Open 停机清理顺序与 Tailscale 状态令牌文件传递；加固 SSRF（拦截 NAT64/6to4/Teredo/保留段与代理重定向绕过）、`system-proxy.json` 恢复命令白名单、Windows DPAPI 密钥环、SQLite 锁态 fail-closed 与密钥哨兵校验、以及内核/规则集受限流式下载。

## [1.2.2] - 2026-12-16

- **Android 延迟测速超时、VPN `protect.sock` 与切网 DNS 深度修复**：使用 `Os.dup()` 修复 `ProxyVpnService` 中 `protect.sock` / `owner.sock` 的内核 FD 双重关闭与 GC 误关复用句柄问题，为每个监听实例引入独立退出标志并扩容 `protect` 线程池；在 `MainActivity` 注册进程级 `ConnectivityManager.registerDefaultNetworkCallback` 与切回前台强制刷新，确保未开 VPN 时 Wi-Fi ↔ 蜂窝切网也能实时同步系统 DNS；`androiddns` 新增实现 `net.PacketConn` 的 `failoverUDPConn`，遇到旧网络死 DNS 首包即自动切至备用 DNS 并冷却 30s；`effectiveProtectPath()` / `effectiveOwnerPath()` 改为真实 Unix Socket 拨号探活；禁止 `ProxyVpnService` 退出后后端无头复活 `libsingbox.so`；Android 编译配置不再输出失效的 `type: "local"` DNS；为 `singbox-android` `protectFD()` 增加 2s 拨号超时；移除 `clashapi.Client` 硬编码 15s 超时并优化连接池与空闲连接释放；Android 沙盒测速透传原生环境变量并串行排队以防并发多核撑爆内存。
- **路由器低内存稳定、`failover` 容差与 `speed_first` 策略组选路升级**：将 `BypassProxyNodesAutoReload` 默认设为关闭，收紧 512 MiB OpenWrt 自动分级内存档位（控制面 `24MiB` / 内核 `48MiB` / `GOGC=50`，配合 [deploy-openwrt.sh](scripts/deploy-openwrt.sh) 生效）；将 `failover` 切换容差提升至 `150ms`（保留旧 `1000ms` 兼容防抖）；支持多策略组并发测速动画、上游 `DetourID` 策略组自底向上预探测以及 `speed_first` 专属 `speed_down` 下载测速（移除 `hybrid_score`）；修复 `urltest` / `failover` 策略组在 `speed_first` 测完后被纯延迟重测覆盖的问题（改为直接热切并保持带宽最优节点，故障时自动回退优选）；单节点探测遇到上游 `speed_first` 策略组时改为轻量 `urltest` 探活，避免副作用全量下载测速。
- **蒙版防穿透与全端输入框清除按钮 `×`**：新增共享 `overlayDismiss` 工具，覆盖 `<ModalDialog>`、`<BottomSheetDialog>`、`<ContextInspector>`、`<RuleEditorModal>`、`<NodeFormModal>`、`<CommandPalette>`、桌面下拉浮层、`<HelpTip>`、`<HoverPopover>`、`<ColorWheelPicker>` 与 `<ListenerRoutingModal>`，补齐原生 `<dialog closedby="any">` `onCancel` 吞点击拦截；修复移动端规则预设弹窗被外层监听拦截不可点与自定义规则拖拽误触滚动的问题；为共享 `<Input>` 新增兼容全版本 Android WebView 与 Windows WebView2 的清除 `×` 按钮（修复 `color-mix` / 高度拉伸 / 软键盘失焦 / 密码眼重叠），修复 `||` 默认值受控框清空弹回、日志窄屏搜索挤压、命令面板移动端空态关闭 `×` 及标签筛选器嵌套按钮问题。
- **核心清理与备份恢复修复**：修复 `buildSudoKillScript` POSIX 环境变量作用域错误（确保 `PRISMRAY_KILL_CFG` 正确传入 `awk` `ENVIRON` 完成提权孤儿核心清理），并修复 `POST /api/restore` 校验节点中转时未传入既有策略组导致合法备份被拒的问题。

## [1.2.1] - 2026-12-12

- **OpenWrt 路由器性能、绕过段延迟与分级内存/GC 调优**：将路由器透明 DNS 分流由全局改写 `dnsmasq` 改为 `iptables -t nat PREROUTING -> PRISMRAY_DNS` 按源 IP 分流，使 `.1–.99` 绕过设备直连原生 `dnsmasq`/ISP DNS（零 `sing-box` 转发开销），并为 `.lan`/`.local`/`.arpa` 增加 `lan-dns` 规则；路由器透明模式下移除 `process_name` 规则消除 `SOCK_DIAG` + `/proc` 扫描抖动；`PRISMRAY_DIVERT` 前移、`ENABLED != 1` 自动恢复 `mtkhnat`、新增停机状态短路避免 15s 循环 fork；支持按 `MemTotal` 自动分级或自定义 `mem_profile` / `GOMEMLIMIT` / `GOGC`（[deploy-openwrt.sh](scripts/deploy-openwrt.sh) / [tproxy-openwrt.sh](scripts/tproxy-openwrt.sh) 与控制面/设置页全链路生效）。
- **连接检测、中转 (`DetourID`) 超时与 `keep_retrying` 断网修复**：非 `kill_switch` 策略时顶层 `"proxy"` 选择器不再包含 `"block-out"`，核心就绪后主动同步活动出站防止 `cache.db` 复活历史阻断态；按 `connect_timeout` 与中转跳数动态扩展测速超时（`7s–18s`），探测前自底向上预探测上游 `DetourID` 中转组，并针对 `sing-box` 并发组测速空返回竞态回退并发逐成员探测；修复串行化锁、复测上下文复用、`loadbalance` 死分片恢复与手动测速自动解异常；概览页升级为 3 态「异常兜底策略」选择器卡片并支持异常态倒计时与轻量化状态轮询。
- **多路入站监听独立路由策略**：支持为每条独立入站监听配置专属路由策略（默认直绑 / 继承全局 / 独立规则分流〔白名单 / 黑名单 `!CN` 或 `GFW` / 仅自定义〕/ 独立全局 / 独立直连，含独立广告拦截与自定义规则模式），编译器生成 `inbound: ["in-<id>"]` 隔离规则并自动保留/同步 `.srs` 规则集，路由模拟器与设置/概览页同步支持。
- **安全与并发加固**：代理 DoH SSRF 校验在网络异常或非 HTTP 200 时改为 fail-closed 并限制响应体大小；移除遗留路由 `GET /api/export` 与 `GET /api/nodes/{id}/probe`；`POST /api/restore` 补全监听、端口冲突与中转回环校验；修复 `s.cfg`/`s.lastHealth` 数据竞争；限制 `/api/router/tproxy/hwnat` 仅 OpenWrt 可用；对齐备份健康检查最小间隔 `15s`；收紧 `deploy-openwrt.sh` 参数校验及未认证 Web `/api/auth/status` 状态暴露。

## [1.2.0] - 2026-12-07

- **三选一规则策略（白名单 / 黑名单 / 自定义）与防双层套娃节点直连**：规则模式升级为「绕过大陆白名单」「仅代理黑名单（可选 `geosite-geolocation-!cn` 或新增内置 `geosite-gfw.srs`，自动联动 DNS 设为 `local-dns` 兜底）」「仅自定义规则（支持默认直连/代理）」；新增默认关闭的**已保存代理节点地址+端口直连（防双层套娃）**开关（支持 Hysteria2 跳跃端口段与 3 分钟 DDNS IP 后台刷新，规则与全局模式均生效），避免路由器与 PC 嵌套代理死循环。
- **彻底解决 `17.95s` 建连超时、策略组死锁与全组超时持续自动恢复**：为所有出站与 WireGuard/Xray 桥接注入可配置 `connect_timeout`（默认 `5s`，支持 `2–15s`），将 `pre_resolve_ipv4` 拆分为独立可选项（默认关闭），为策略组开启 `interrupt_exist_connections: true` 并透传用户 `ProbeURL`；修复日志失败监听以响应 `urltest`/`wireguard`/前置代理失败并立即触发 Clash API `/group/<autoTag>/delay` 全组并发快测；Kill Switch 熔断前先全组探测防死锁，提供 3 选 1 **全组超时兜底策略**（`kill_switch` 断网保护 / `keep_retrying` 保持重试 / `direct_fallback` 临时直连），并内置指数退避后台持续复测（桌面 `30s→60s→120s`，Android `180s`）直至自动恢复。
- **Linux 桌面 4 模式统一局域网透明中转（旁路由模式）与 IPv6 防泄漏**：为 Linux 桌面端 `TPROXY`、`TUN · system`、`TUN · gVisor`、`TUN · mixed` 统一新增可选**局域网透明中转（旁路由模式）**，支持网口与网段自动识别、`.1–.99` 源地址 CIDR 绕过、局域网 `:53→:1053` DNS 转发（严格限制仅 `lo`/`lan_iface` 可访问）、`ip_forward` 备份与 Fail-Open 自动还原、MSS 钳制与单/双网口 NAT Masquerade；Linux 桌面与 OpenWrt（`PRISMRAY_V6_BLOCK`）同步补齐禁用 IPv6 时的内核级 `2000::/3` 防泄漏拦截。
- **Android 锁屏后 Tailscale 快捷磁贴与真实代理状态修复**：锁屏时保持 `/api/tailscale`、`/api/nodes`、`/api/routing` 严格 `401` 隔离，同时开放最小无敏本地 IPC 接口 `/api/vpn/android/tailscale/{status,toggle}`，使锁屏后下拉控制栏 Tailscale 磁贴保持亮起与可用（遥测名称自动脱敏为 `PrismRay VPN`）；修正 Android `/api/auth/status` 中 `proxy_running` 需同时校验核心与 `VpnService` 存活，彻底消除锁屏页“未连接却显示正在连接”的误报。
- **全平台多网卡主路由识别、防串线与副网卡局域网保护**：同时解析 Linux `/proc/net/route` 与 macOS `netstat -rn -f inet`（过滤苹果虚拟网卡），多网卡下自动锁定主路由出站，同时为副物理网卡及 ZeroTier 子网自动生成专属 `bind_interface` 直连出站；手动锁定网卡离线时自动回退在线主路由；多网卡 TUN 下放宽 `strict_route`，并按 RFC 6761 本地 0ms 响应 `.invalid` 域名。
- **6 组显式互斥配置、深度 Bug 修复与纵深安全加固**：梳理路由模式、FakeIP 与 DNS 劫持、WebRTC（新增 `webrtc_exempt_p2p` P2P 豁免与 `zerotier-one` 放行）、Tailscale（新增 `exit_node_route_all`、Linux table-52 子网自动发现与 detour DNS 死锁修复）及健康设置互斥逻辑；修复 Linux 桌面标准 TUN 下 FakeIP 误锁、TUN/TPROXY 硬互斥、Hysteria2 跳跃端口短横线转冒号、Xray sidecar `fwmark`/网卡绑定、核心重启失败自动回滚、全局模式自定义直连 DNS 顺序、代理内 Cloudflare DoH SSRF 防重绑定校验、规则集/DoT 代理模式零本地 DNS 泄漏、`sudo -k` 口令缓冲清零及 FakeIP 禁止与私网/CGNAT/回环重叠。
- **OpenWrt 路由器透明代理与低内存优化**：支持路由器无桌面模式下 4 模式热切换、`.1–.99` 绕过、Fail-Open `dnsmasq -> :1053` 分流、`mtkhnat` 硬件加速管理、崩溃看门狗及低内存 SQLite/GC 调优（[deploy-openwrt.sh](scripts/deploy-openwrt.sh) / [tproxy-openwrt.sh](scripts/tproxy-openwrt.sh)）。
- **Linux 桌面 TUN 与外部 Tailscale / ZeroTier 共存及防火墙深度修复**：将 Linux TUN `iproute2_rule_index` 调整至 `5256`（彻底避开 Tailscale `5270` 表 52 规则被误删），无条件将外部 Tailscale（`100.64.0.0/10`、`fd7a:115c:a1e0::/48` 及 IPv4/IPv6 table 52 宣告子网）与 ZeroTier（`zt*` 子网及受管路由）加入 TUN `route_exclude_address`（解决 `ts-input` 丢弃 MagicDNS 回包与 ZeroTier `zeronsd` 劫持），增加虚拟网桥 `exclude_interface`、UDP `41641`/`9993` 进程+端口直连、开机网卡/Mesh 拓扑自动热同步、`systemd-resolved` 检测与残留 `nft`/`pref 1` 清理；修复黑名单/自定义 DNS 规则优先级与 `rule_set` 支持、代理节点 IP 滚动缓存防 CDN 反复冷重启、Linux 桌面旁路由 MSS 顺序 / `prismray0` SNAT / 绕过段 DNS / CIDR 重叠合并、OpenWrt `BLOCK_IPV6` / `BUILTIN_TAILSCALE` / `dnsmasq` 启动竞态与缓存问题，并精简 UI 冗余文案及完善绕过段置空支持。
- **界面重构与桌面/移动端打磨**：全新响应式 Hero 工具栏、一键锁屏、6 套可视化分流预设、节点表单 uTLS `none` 显式关闭选项、macOS 加密 `sudo` 验密弹窗、Linux `.desktop` 模板修复与 Android 通知栏保活指引。

## [1.1.0] - 2026-11-28

- **统一 `sing-box` 内核封装与特权 TUN 加固**：内置 `with_tailscale` 统一内核、支持 `PRISMRAY_TAILSCALE_STATUS_TOKEN` 实例匹配、`sudo` TUN 下原子 `0o600` 文件属主移交（防符号链接攻击）以及 Linux IPv4/IPv6 残留 `2178` 路由表自动清理。
- **宿主机 Tailscale 共存、IPv6 管控与 WebRTC 防泄漏**：自动检测宿主机外部 Tailscale 并直连分流（含 MagicDNS `100.100.100.100:53`）、默认开启**禁用 IPv6**（抢先拦截 `AAAA`/`HTTPS` 解析）、云元数据 IMDS 地址阻断、WebRTC STUN/TURN 泄漏管控与负载均衡分片熔断修复。
- **安全鉴权与跨端可靠性提升**：Argon2id `recordGen` 竞态消除、确定性订阅内容哈希节点 ID 迁移、SSRF 内网网段与 FakeIP 加固、编译配置脱敏、Windows DPAPI `.device.key`、macOS Touch ID ObjC ABI 修复以及 Android `ProxyVpnService` 代际守卫与严格 HTTPS/SHA-256 应用内更新校验。
- **实用功能拓展**：实时连接一键转分流规则、批量节点去重/克隆/导出（`PATCH /api/nodes/batch`）、13 套内置 `.srs` 规则集目录、Tailscale 子网/出口节点宣告与 Taildrop 文件发送、单连接实时速率监控、多场景配置切换及二维码分享。
- **桌面 UI 现代化与打包 CI 升级**：Linear/Raycast 风格浅色/深色对比度体系、双色 SVG 渐变吞吐量图表、原生顶层 `<ModalDialog>` 过渡动效、Arch `/usr/lib/prismray-server/sing-box` 路径对齐与 Windows 签名后 `.sig` 重签。

## [1.0.1] - 2026-11-21

- 策略分组升级、DNS/TUN 分流修复、Android 端交互细节打磨与节点多选筛选标签。

## [1.0.0] - 2026-11-21

**PrismRay** 首个公开开源版本（MPL-2.0）。

- **双核数据面**：`sing-box 1.14+` 主数据面协同按需唤醒的 `Xray-core v26+` 认证 SOCKS 协处理器（支持 VLESS XHTTP / HTTPUpgrade / VLESS 加密 / REALITY ML-DSA-65）。
- **11 种协议与弹性多格式订阅**：覆盖 VLESS、VMess、Trojan、Shadowsocks（AEAD / SS2022 / UoT）、Hysteria2、TUIC v5、AnyTLS、WireGuard、NaiveProxy、SOCKS5、HTTP/HTTPS，兼容分享链接、Base64、Clash/Mihomo/Stash YAML、sing-box JSON、Xray/V2Ray JSON、SIP008 与 WireGuard `.conf`。
- **SQLite `v100` 加密存储与平台自适应鉴权**：Argon2id + AES-256-GCM 凭据加密、无桌面 Web 一次性令牌 + HttpOnly 会话、桌面/Android 随机回环端口 Bearer 认证 + 可选启动密码锁与生物识别解锁、Backup v4 导出与恢复。
- **桌面端与 Android 原生集成**：Tauri v2 原生 5 状态托盘图标、系统代理自动接管与还原、Linux `pkexec setcap` 无密 TUN 授权与 Arch Pacman 软件源；Android ARM64 原生内置 `libprismray.so`/`libsingbox.so`/`libxray.so` 全设备 TUN VPN、快捷磁贴、桌面小组件、分应用代理与原生相机扫码。
