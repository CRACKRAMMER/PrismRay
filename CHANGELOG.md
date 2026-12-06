# Changelog

All notable changes to PrismRay are documented in this file.

> 中文更新日志请见 [CHANGELOG.zh-CN.md](CHANGELOG.zh-CN.md)。

## [1.2.0] - 2026-12-06

### Highlights
- **Linux Desktop native `nftables` TPROXY & unified 4-mode engine**: Added isolated `inet prismray_tproxy` transparent proxy support on Linux desktops alongside OpenWrt (`TPROXY`, `TUN · system`, `TUN · gVisor`, and `TUN · mixed`) with policy routing (`fwmark 0x2178`, table `2179`, pref `5255`), automatic Fail-Open teardown on stop or crash, cached `sudo` / `pkexec` authorization, and a unified 4-mode switcher in Overview and Settings.
- **Multi-NIC default-route detection & outbound interface guard**: Parses `/proc/net/route` default routes and metrics to detect multi-NIC hosts, embeds a 1-click **Default Outbound Interface** selector inside the transparent proxy panel, and relaxes Linux desktop multi-NIC TUN `strict_route` to prevent secondary-interface socket resets (`use of closed network connection`).
- **OpenWrt transparent proxy (`TPROXY` / `TUN`) & low-memory appliance tuning**: Full headless router mode supporting live switching across `tproxy`, `tun-system`, `tun-gvisor`, and `tun-mixed` (`prismray0`), `.1–.99` exact CIDR LAN source bypass, Fail-Open `dnsmasq -> :1053` real-IP split DNS (FakeIP disabled on routers), `mtkhnat` hardware offload management, `sing-box` crash/OOM Fail-Open watchdog, bounded SQLite page cache (`cache_size=-1024`, `mmap_size=0`), low-memory log buffers, `with_gvisor`-free default router builds, and tuned `GOMEMLIMIT` / `GOGC` defaults in [deploy-openwrt.sh](scripts/deploy-openwrt.sh) / [tproxy-openwrt.sh](scripts/tproxy-openwrt.sh).
- **Mesh VPN coexistence & security hardening**: IPv4/IPv6 `PRISMRAY_VPN_GUARD` isolating passwordless LAN Mixed proxy ports from `tailscale0` / `zt+` interfaces, UDP `41641` / `9993` P2P hole-punching bypass, UI-only idle/manual session lock and unified Desktop/Android logout locking that immediately blocks `/api/nodes` and revokes WebSockets while keeping active proxy cores and transparent proxy uninterrupted (`proxy_running` lock-screen status indicator), optional unattended appliance boot unlock (`.appliance.key`), strict proxy-only subscription fetching with SSRF/loopback protection, and IPv4-mapped IPv6 (`::ffff:127.0.0.0/104`) loopback rejection on `mixed-in`.
- **UI/UX redesign & routing presets**: Responsive Hero toolbar with right-aligned connection control, one-click sidebar/header session lock button, inline 4-mode `TPROXY` / `TUN` switcher on Overview and 4-card visual engine selector in Settings, 6 curated visual routing rule presets (AI Services, Developer Platforms, Telegram, Google, Domestic Direct, Private/LAN Direct), repaired cross-tab section anchor jumps, and dynamic host capability gating.
- **Android VPN & cross-platform desktop refinements**: Foreground notification toggle with OEM persistence guidance, runtime IPC hardening, WebSocket query-token validation restricted strictly to WS endpoints while unlocked, macOS encrypted `sudo` verification modal & Security Settings credential management for kernel `utun` (without unsafe `setuid root`), Linux desktop launcher entry cleanup & `.deb`/`.rpm` desktop template integration, and clean startup session restoration skipping unsupported system proxy in headless environments.

## [1.1.0] - 2026-11-28

### Highlights
- **Unified `sing-box` wrapper & privileged TUN hardening**: Built-in `with_tailscale` unified `sing-box` core with `PRISMRAY_TAILSCALE_STATUS_TOKEN` instance matching, atomic `0o600` status/state ownership handoff under `sudo` TUN (`chownFileFD`, symlink-safe `os.Lstat`/`os.Lchown`, `cache.db` ownership transfer), bounded `SIGKILL` reaper wait, and Linux IPv4/IPv6 stale table `2178` route cleanup.
- **Host Tailscale coexistence, IPv6 control & WebRTC leak prevention**: Automatic host external Tailscale detection (`system-tailscale-direct` interface binding & MagicDNS `100.100.100.100:53`), default-on **Disable IPv6** switch (`AAAA`/`HTTPS` preemption and `2000::/3 -> reject` before `Global`), DoH/DoT bootstrap resolver, cloud IMDS metadata host rejection, WebRTC leak hardening (STUN/TURN TCP+UDP rules, `tailscaled` UDP `3478` exemption, LoadBalance shard alignment, and non-TUN warning banner), plus LoadBalance shard circuit-breaker & affinity fixes.
- **Security, auth & cross-platform reliability**: Argon2id `recordGen` re-check eliminating unlock-vs-lockout/disable races, keyring delete rollback, deterministic subscription content-hash node IDs migrating `DetourID` & SQLite group memberships, SSRF `0.0.0.0/8`/`fc00::/7`/FakeIP hardening, compiled-config WS header redaction & Xray bridge injection, Windows DPAPI `.device.key`, macOS Touch ID ObjC `BOOL` ABI & timeout fixes, and Android `ProxyVpnService` generation guards + strict HTTPS/SHA-256 in-app updater verification.
- **New capabilities**: One-click connection-to-routing rule creation, batch node cleanup/dedupe/clone/export (`PATCH /api/nodes/batch`), 13 built-in `.srs` rule-set catalog entries, Tailscale subnet route & Exit Node advertising + Taildrop send, live per-connection throughput + recently-closed ring buffer, kernel log level selector with dynamic `DEBUG` filter, and multi-profile switcher with QR share/import.
- **PC Desktop UI modernization & packaging/CI**: Linear/Raycast Light & Dark contrast tokens, balanced 3+2 Overview control grid, strict 2-color SVG-gradient throughput charts, native top-layer `<ModalDialog>` discrete transitions, accessible `<Checkbox>` & `<Slider>`, standardized thin scrollbars, anchored drawer multi-select popovers, Arch `/usr/lib/prismray-server/sing-box` alignment, pinned CI actions, and Windows post-`signtool` Tauri `.sig` re-signing.

## [1.0.1] - 2026-11-21

- Policy group upgrades, DNS/TUN routing fixes, Android UX refinements, and multi-select filter tabs.

## [1.0.0] - 2026-11-21

Initial public open-source release of **PrismRay** (MPL-2.0).

### Highlights
- **Dual-core engine**: `sing-box 1.14+` primary data plane paired with an on-demand `Xray-core v26+` authenticated SOCKS coprocessor (VLESS XHTTP / HTTPUpgrade / VLESS Encryption / REALITY ML-DSA-65).
- **11 protocols & resilient multi-format subscriptions**: VLESS, VMess, Trojan, Shadowsocks (AEAD / SS2022 / UoT), Hysteria2, TUIC v5, AnyTLS, WireGuard, NaiveProxy, SOCKS5, and HTTP/HTTPS across share links, Base64, Clash/Mihomo/Stash YAML, sing-box JSON, Xray/V2Ray JSON, SIP008, and WireGuard `.conf`.
- **Encrypted SQLite `v100` storage & adaptive auth**: Argon2id + AES-256-GCM encrypted credentials, Headless Web bootstrap token + HttpOnly sessions, Desktop/Android ephemeral loopback Bearer auth + optional Startup Password & Biometric Lock, Backup v4 export/restore.
- **Desktop integration (Linux / Windows / macOS)**: Tauri v2 native tray with 5-state icons, system proxy management with safe self-loop sanitization, Linux `pkexec setcap` TUN authorization with automatic AppImage core staging and hot reload, Wayland/DMA-BUF GPU control, and Arch Linux Pacman repository recipes.
- **Android ARM64 native app**: Bundled `libprismray.so`, `libsingbox.so`, and `libxray.so` full-device TUN VPN with `SCM_RIGHTS` FD `protect()`, Quick Settings Tile, resizable Home Screen VPN toggle widget, Boot Autostart, native `BiometricPrompt` lock, Per-App proxy (all / whitelist / blacklist), optional LAN broadcast & multicast discovery bypass (for KDE Connect / casting / mDNS), and native camera QR scanning.
- **Cross-platform responsive UI**: Automatic system theme (`System` / `Light` / `Dark`) & system locale detection (`zh-CN` for Chinese locales, `en-US` default for all others), custom glass appearance, custom top-layer `<Select>` / `<dialog>` controls, unsaved-tab switch guard, and ANSI-cleaned live log viewer.
