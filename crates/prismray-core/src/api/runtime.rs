// SPDX-License-Identifier: MPL-2.0

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{MODE_ANDROID, MODE_DESKTOP};
use crate::autostart::{AutostartManager, AutostartStatus};
use crate::config::models::Node;
use crate::fileutil::ensure_private_dir;
use crate::installer::{is_ephemeral_mount_path, stage_ephemeral_core};
use crate::orchestrator::{ApplyInput, Orchestrator, OrchestratorOptions, OrchestratorStatus};
use crate::singbox::compiler::{compile as compile_singbox, CompileInput};
use crate::singbox::outbounds::{cronet_available, BLOCK_OUTBOUND_TAG};
use crate::singbox::system_mesh::{
    detect_system_tailscale, detect_system_zerotier, detect_tun_exclude_interfaces,
};
use crate::systemproxy::SystemProxyManager;
use crate::tun;
use crate::version::APP_VERSION;

use super::subscriptions::build_host_net_topology_fingerprint;
use super::tools::{
    inspect_network_interfaces, redact_compiled_json_value, resolve_effective_multi_nic_routing,
};
use super::{new_random_id, ApiError, ApiServer};

struct ReconcileGuard<'a>(&'a AtomicI32);

impl Drop for ReconcileGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

// A TPROXY change may still fail after the new core starts. Publish the
// selection, launch preference and network state only after the rules mount.
pub(super) struct PendingRuntime<'a> {
    _guard: ReconcileGuard<'a>,
    status: OrchestratorStatus,
    node_id: String,
    group_id: String,
    enable_tun: bool,
    pinned_nic: String,
    topology: String,
    compiled_ips: Option<HashMap<String, Vec<String>>>,
    kill_switch: bool,
}

fn is_unix_socket_listening(p: &str) -> bool {
    if p.trim().is_empty() {
        return false;
    }
    #[cfg(unix)]
    {
        if !Path::new(p).exists() {
            return false;
        }
        std::os::unix::net::UnixStream::connect(p).is_ok()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

impl ApiServer {
    pub fn ensure_orchestrator(&self) -> Arc<Orchestrator> {
        let mut guard = self.orch_mu.lock().unwrap();
        if let Some(ref o) = *guard {
            return Arc::clone(o);
        }
        let mut work_dir = self.runtime_dir();
        if work_dir.as_os_str().is_empty() {
            work_dir = std::env::temp_dir();
        }
        let mut sb_bin = self.singbox_binary();
        let mut xray_bin = self.xray_binary();
        if let Some(cfg) = self.config_snapshot() {
            if sb_bin.is_empty() {
                sb_bin = cfg.sing_box.binary_path;
            }
            if xray_bin.is_empty() {
                xray_bin = cfg.xray.binary_path;
            }
        }
        let log_cap = if crate::crypto::is_low_memory_host() {
            400
        } else {
            0
        };
        let orch = Orchestrator::new(OrchestratorOptions {
            work_dir,
            singbox_binary: sb_bin,
            xray_binary: xray_bin,
            log_capacity: log_cap,
            ..Default::default()
        });
        *guard = Some(Arc::clone(&orch));
        orch
    }

    pub fn wire_orchestrator_callbacks(self: &Arc<Self>) {
        let orch = self.ensure_orchestrator();
        let weak_fail = Arc::downgrade(self);
        orch.set_outbound_failure_handler(Arc::new(move |tag, line| {
            if let Some(server) = weak_fail.upgrade() {
                tokio::spawn(async move {
                    server.handle_outbound_failure_event(tag, line).await;
                });
            }
        }));
        let weak_exit = Arc::downgrade(self);
        orch.set_unexpected_exit_handler(Arc::new(move |core| {
            if let Some(server) = weak_exit.upgrade() {
                if core == "sing-box" {
                    tokio::spawn(async move {
                        let _op = server.op_mu.lock().await;
                        if !server.shutting_down() && !server.ensure_orchestrator().status().running
                        {
                            server.detach_proxy_routes(true).await;
                            server.cleanup_stale_tun_routes();
                        }
                    });
                } else if core == "xray" {
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(600)).await;
                        let _op = server.op_mu.lock().await;
                        let st = server.ensure_orchestrator().status();
                        if !server.shutting_down() && st.running && !st.xray_running {
                            let rs = server.runtime_state();
                            server.ensure_orchestrator().append_log(
                                "xray",
                                "warn",
                                "Xray 协处理器意外退出，正在自动重建运行拓扑恢复节点",
                            );
                            let _ = server
                                .reconcile_runtime(
                                    &rs.active_node_id,
                                    &rs.active_group_id,
                                    rs.tun_enabled,
                                )
                                .await;
                        }
                    });
                }
            }
        }));
    }

    pub fn effective_protect_path(&self) -> String {
        let p = self
            .state_mu
            .read()
            .unwrap()
            .protect_path
            .trim()
            .to_string();
        if is_unix_socket_listening(&p) {
            p
        } else {
            String::new()
        }
    }

    pub fn effective_owner_path(&self) -> String {
        let p = self.state_mu.read().unwrap().owner_path.trim().to_string();
        if is_unix_socket_listening(&p) {
            p
        } else {
            String::new()
        }
    }

    pub fn android_runtime_settings(&self) -> (bool, String) {
        let p = self.effective_protect_path();
        if self.mode() == MODE_ANDROID {
            return (true, p);
        }
        (!p.is_empty(), p)
    }

    pub fn proxy_manager(&self) -> SystemProxyManager {
        let mut dir = self.runtime_dir();
        if dir.as_os_str().is_empty() {
            dir = self.data_dir();
        }
        SystemProxyManager::new(dir.join("system-proxy.json"), self.mixed_proxy_host())
    }

    pub fn restore_system_proxy(&self) -> Result<(), String> {
        self.proxy_manager().restore()
    }

    pub fn resolve_persistent_singbox_binary(&self) -> Result<String, String> {
        let sb_bin = self.ensure_orchestrator().resolve_singbox_binary()?;
        if self.mode() != MODE_ANDROID
            && !cfg!(target_os = "android")
            && is_ephemeral_mount_path(&sb_bin)
        {
            let data_dir = self.data_dir();
            let staged = stage_ephemeral_core(&sb_bin, &data_dir.to_string_lossy(), "sing-box")
                .map_err(|e| format!("无法将 AppImage 内置 sing-box 复制到持久目录：{e}"))?;
            self.set_singbox_path(&staged);
            return Ok(staged);
        }
        Ok(sb_bin)
    }

    pub fn is_managed_singbox_path(&self, bin_path: &str) -> bool {
        self.is_managed_core_path(bin_path, "sing-box")
    }

    pub fn is_managed_core_path(&self, bin_path: &str, expected_name: &str) -> bool {
        let real_bin = std::fs::canonicalize(bin_path)
            .or_else(|_| std::path::absolute(bin_path))
            .unwrap_or_else(|_| PathBuf::from(bin_path));
        let Some(base) = real_bin.file_name().and_then(|n| n.to_str()) else {
            return false;
        };
        let prefix = format!("{expected_name}-");
        if base != expected_name && !base.starts_with(&prefix) {
            return false;
        }
        let mut allowed_roots = vec![
            PathBuf::from("/usr/bin"),
            PathBuf::from("/usr/local/bin"),
            PathBuf::from("/opt/homebrew/bin"),
            PathBuf::from("/usr/lib/prismray"),
            PathBuf::from("/usr/lib/prismray-server"),
        ];
        let dd = self.data_dir();
        if !dd.as_os_str().is_empty() {
            allowed_roots.push(dd);
        }
        let rd = self.runtime_dir();
        if !rd.as_os_str().is_empty() {
            allowed_roots.push(rd);
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(exe_dir) = exe.parent() {
                allowed_roots.push(exe_dir.to_path_buf());
                allowed_roots.push(exe_dir.join("..").join("lib").join("prismray"));
            }
        }
        for root in allowed_roots {
            let resolved = std::fs::canonicalize(&root)
                .or_else(|_| std::path::absolute(&root))
                .unwrap_or(root);
            if let Ok(rel) = real_bin.strip_prefix(&resolved) {
                if !rel.as_os_str().is_empty() {
                    return true;
                }
            }
        }
        false
    }

    async fn detach_proxy_routes(&self, restore_proxy: bool) {
        // Restore first: even a slow or denied firewall operation must not
        // leave the system proxy pointing at a listener about to be stopped.
        if restore_proxy && self.proxy_manager().active() && self.restore_system_proxy().is_err() {
            tracing::warn!("system proxy restore failed during runtime cleanup");
        }
        // The router dispatcher already selects the Linux desktop backend.
        self.stop_router_tproxy_if_active().await;
    }

    fn cleanup_stale_tun_routes(&self) {
        if cfg!(any(target_os = "linux", target_os = "macos")) && self.mode() != MODE_ANDROID {
            let sudo = self.effective_sudo_password();
            let pass = sudo.as_deref().map(|v| v.as_slice()).unwrap_or(&[]);
            let _ = tun::cleanup_stale_routes(pass);
        }
    }

    pub async fn stop_core_and_cleanup_routes(&self, restore_proxy: bool) -> Result<(), String> {
        self.detach_proxy_routes(restore_proxy).await;
        self.ensure_orchestrator().stop().await;
        // Let sing-box release its TUN device first, then recover leftovers.
        self.cleanup_stale_tun_routes();
        Ok(())
    }

    // Called under op_mu so stop cannot interleave between checking the
    // listener and changing the host's proxy settings.
    pub(super) fn enable_wanted_system_proxy(&self, st: &OrchestratorStatus) {
        if st.running
            && st.mixed_port > 0
            && self.mode() != MODE_ANDROID
            && !self.shutting_down()
            && self.runtime_state().system_proxy_wanted
            && !self.proxy_manager().active()
        {
            let _ = self.proxy_manager().enable(st.mixed_port);
        }
    }

    pub async fn stop_tun(&self) -> Result<(), ApiError> {
        let _op = self.op_mu.lock().await;
        let rs = self.runtime_state();
        let was_tun = rs.tun_enabled || self.ensure_orchestrator().status().tun_enabled;
        self.set_tun_enabled_state(false);
        let _ = self.store.put_setting("runtime.tun_enabled", &false);
        if self.ensure_orchestrator().status().running && was_tun {
            let res = self
                .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, false)
                .await;
            if cfg!(any(target_os = "linux", target_os = "macos")) {
                let sudo = self.effective_sudo_password();
                let pass = sudo.as_deref().map(|v| v.as_slice()).unwrap_or(&[]);
                let _ = tun::cleanup_stale_routes(pass);
            }
            return res.map(|_| ());
        }
        if was_tun && cfg!(any(target_os = "linux", target_os = "macos")) {
            let sudo = self.effective_sudo_password();
            let pass = sudo.as_deref().map(|v| v.as_slice()).unwrap_or(&[]);
            tun::cleanup_stale_routes(pass).map_err(ApiError::internal)?;
        }
        Ok(())
    }

    pub async fn reconcile_runtime(
        &self,
        active_node_id: &str,
        active_group_id: &str,
        enable_tun: bool,
    ) -> Result<OrchestratorStatus, ApiError> {
        self.reconcile_runtime_with_options(active_node_id, active_group_id, enable_tun, true)
            .await
    }

    pub async fn reconcile_runtime_with_options(
        &self,
        active_node_id_in: &str,
        active_group_id_in: &str,
        enable_tun: bool,
        sync_tproxy: bool,
    ) -> Result<OrchestratorStatus, ApiError> {
        let pending = self
            .prepare_runtime(active_node_id_in, active_group_id_in, enable_tun)
            .await?;
        if sync_tproxy && !pending.status.android_mode && !self.shutting_down() {
            self.sync_router_tproxy_after_start().await;
        }
        Ok(self.commit_runtime(pending))
    }

    pub(super) async fn prepare_runtime(
        &self,
        active_node_id_in: &str,
        active_group_id_in: &str,
        enable_tun: bool,
    ) -> Result<PendingRuntime<'_>, ApiError> {
        self.check_runtime_available()?;
        self.reconciling.fetch_add(1, Ordering::SeqCst);
        let guard = ReconcileGuard(&self.reconciling);
        let orch = self.ensure_orchestrator();
        let (android_mode, protect_path) = self.android_runtime_settings();

        if enable_tun && cfg!(target_os = "linux") && !android_mode {
            let sb_bin = orch.resolve_singbox_binary().unwrap_or_default();
            let priv_info = tun::check_privilege(&sb_bin);
            let sudo_pass = self.effective_sudo_password();
            if !priv_info.ready_without_password && sudo_pass.is_none() {
                return Err(ApiError::new(
                    StatusCode::PRECONDITION_REQUIRED,
                    "启用 TUN 前，请先在设置中授予 cap_net_admin 权限或验证保存 sudo 密码",
                ));
            }
        }

        let nodes = self.store.list_nodes();
        if nodes.is_empty() {
            return Err(ApiError::bad_request("请先添加至少一个代理节点"));
        }
        let groups = self
            .store
            .list_groups()
            .map_err(|e| ApiError::internal(e.to_string()))?;

        let mut active_node_id = active_node_id_in.trim().to_string();
        let mut active_group_id = active_group_id_in.trim().to_string();
        if !active_node_id.is_empty() && !nodes.iter().any(|n| n.id == active_node_id) {
            return Err(ApiError::bad_request("node not found"));
        }
        if !active_group_id.is_empty() && !groups.iter().any(|g| g.id == active_group_id) {
            return Err(ApiError::bad_request("group not found"));
        }
        if !active_node_id.is_empty() && !active_group_id.is_empty() {
            active_node_id.clear();
        }
        if active_node_id.is_empty() && active_group_id.is_empty() {
            if let Some(first_grp) = groups.first() {
                active_group_id = first_grp.id.clone();
            } else if let Some(first_node) = nodes.first() {
                active_node_id = first_node.id.clone();
            }
        }

        let listeners = self.store.list_listeners();
        let mut routing = self.routing_profile().map_err(ApiError::internal)?;
        let rule_sets = self.effective_rule_sets().map_err(ApiError::internal)?;

        let mut mixed_listen = String::new();
        let mut mixed_port = 10808i32;
        let mut default_interface = String::new();
        let mut tproxy_listen = String::new();
        let mut tproxy_port = 0i32;
        let mut router_tun_stack = String::new();
        let mut dns_listen = String::new();
        let mut dns_port = 0i32;
        let mut default_mark = 0u32;
        let mut clash_port = 0i32;
        let mut clash_secret = String::new();
        if let Some(cfg) = self.config_snapshot() {
            mixed_listen = cfg.sing_box.mixed_listen.trim().to_string();
            mixed_port = if cfg.sing_box.mixed_port > 0 {
                cfg.sing_box.mixed_port as i32
            } else {
                0
            };
            default_interface = cfg.sing_box.default_interface.trim().to_string();
            tproxy_listen = cfg.sing_box.tproxy_listen.trim().to_string();
            tproxy_port = cfg.sing_box.tproxy_port as i32;
            router_tun_stack = cfg.sing_box.router_tun_stack.trim().to_string();
            dns_listen = cfg.sing_box.dns_listen.trim().to_string();
            dns_port = cfg.sing_box.dns_port as i32;
            default_mark = cfg.sing_box.default_mark;
            clash_port = cfg.sing_box.clash_api_port as i32;
            clash_secret = cfg.sing_box.clash_api_secret;
        }

        let sudo_pass = if cfg!(any(target_os = "linux", target_os = "macos")) && !android_mode {
            let need_sb_sudo = enable_tun && {
                let sb_bin = orch.resolve_singbox_binary().unwrap_or_default();
                !tun::check_privilege(&sb_bin).ready_without_password
            };
            let need_xray_mark_sudo = cfg!(target_os = "linux")
                && (enable_tun
                    || tproxy_port > 0
                    || !router_tun_stack.is_empty()
                    || default_mark != 0)
                && nodes.iter().any(|n| n.requires_xray())
                && {
                    let xray_bin = orch.resolve_xray_binary().unwrap_or_default();
                    !xray_bin.is_empty() && !tun::has_mark_capability(&xray_bin)
                };
            if need_sb_sudo || need_xray_mark_sudo {
                self.effective_sudo_password()
            } else {
                None
            }
        } else {
            None
        };

        let hs = self.health_settings().unwrap_or_default();
        let mut ts_cfg_opt = None;
        let mut ts_state_dir = String::new();
        if let Ok(ts_cfg) = self.tailscale_config(true) {
            if ts_cfg.enabled {
                let dir = self.tailscale_state_dir();
                let _ = ensure_private_dir(&dir);
                ts_state_dir = dir.to_string_lossy().into_owned();
                ts_cfg_opt = Some(ts_cfg);
            }
        }

        if cfg!(target_os = "macos") && enable_tun && !android_mode && routing.hijack_dns_enabled()
        {
            let local_low = routing.local_dns.trim().to_ascii_lowercase();
            if local_low.is_empty() || local_low == "local" || local_low.starts_with("dhcp://") {
                let mut upstream = tun::detect_darwin_upstream_dns();
                if upstream.is_empty() {
                    upstream = "223.5.5.5".into();
                }
                routing.local_dns = upstream.clone();
                orch.append_log(
                    "tun",
                    "info",
                    &format!("macOS TUN: local-dns pinned to {upstream} to avoid hijack loop"),
                );
            }
        }

        let resolved_node_ips = if routing.bypass_proxy_nodes && routing.mode != "direct" {
            self.resolve_proxy_node_domain_ips(&nodes, &routing.local_dns, false)
                .await
        } else {
            HashMap::new()
        };

        let mut multi_nic = false;
        let mut effective_default_interface = default_interface.clone();
        let mut secondary_nic_subnets = Vec::new();
        if !android_mode && cfg!(any(target_os = "linux", target_os = "macos")) {
            let (ifaces, primary_default, phys_count) =
                tokio::task::spawn_blocking(inspect_network_interfaces)
                    .await
                    .unwrap_or_default();
            let resolved = resolve_effective_multi_nic_routing(
                &default_interface,
                &ifaces,
                &primary_default,
                phys_count,
            );
            multi_nic = resolved.multi_nic || !resolved.effective_default.is_empty();
            effective_default_interface = resolved.effective_default.clone();
            secondary_nic_subnets = resolved.secondary_subnets;
            if resolved.fell_back {
                if !resolved.effective_default.is_empty() {
                    orch.append_log(
                        "system",
                        "warn",
                        &format!(
                            "configured default_interface {:?} is offline; automatically failing over to active primary interface {:?}",
                            default_interface, resolved.effective_default
                        ),
                    );
                } else {
                    orch.append_log(
                        "system",
                        "warn",
                        &format!(
                            "configured default_interface {:?} is offline; falling back to auto_detect_interface",
                            default_interface
                        ),
                    );
                }
            } else if resolved.auto_pinned {
                orch.append_log(
                    "system",
                    "info",
                    &format!(
                        "multi-NIC detected ({phys_count} active physical IPv4 interfaces); auto-pinning outbound default_interface to primary route {:?}",
                        resolved.effective_default
                    ),
                );
            }
        }

        let mut sys_ts = None;
        let mut sys_zt = None;
        let mut tun_exclude_ifaces = None;
        if !android_mode {
            let want_ts = ts_cfg_opt.is_none() && routing.bypass_system_tailscale_enabled();
            let want_tun_excl = enable_tun && cfg!(target_os = "linux");
            if let Ok((ts_res, zt_res, excl_res)) = tokio::task::spawn_blocking(move || {
                let ts = if want_ts {
                    Some(detect_system_tailscale())
                } else {
                    None
                };
                let zt = Some(detect_system_zerotier());
                let excl = if want_tun_excl {
                    Some(detect_tun_exclude_interfaces())
                } else {
                    None
                };
                (ts, zt, excl)
            })
            .await
            {
                sys_ts = ts_res;
                sys_zt = zt_res;
                tun_exclude_ifaces = excl_res;
            }
        }

        let net_topology_fp = build_host_net_topology_fingerprint(
            &effective_default_interface,
            &secondary_nic_subnets,
            sys_ts.as_ref(),
            sys_zt.as_ref(),
            tun_exclude_ifaces.as_deref(),
        );
        let (android_native_tun, android_tun_fd, android_tun_mtu, android_tun_generation) =
            self.active_android_native_tun();
        let sb_meta = super::capabilities::detect_core_meta(&self.singbox_binary());
        let input = ApplyInput {
            nodes,
            groups,
            listeners,
            routing: routing.clone(),
            rule_sets,
            active_node_id: active_node_id.clone(),
            active_group_id: active_group_id.clone(),
            mixed_listen,
            mixed_port,
            default_interface: effective_default_interface.clone(),
            secondary_nic_subnets,
            tproxy_listen,
            tproxy_port,
            router_tun_stack,
            dns_listen,
            dns_port,
            default_mark,
            clash_api_port: clash_port,
            clash_api_secret: clash_secret,
            enable_tun,
            tun_stack: self.runtime_state().tun_stack,
            multi_nic,
            android_mode,
            protect_path,
            owner_path: self.effective_owner_path(),
            android_netif_path: self.android_netif_path(),
            android_native_tun,
            android_tun_fd,
            android_tun_mtu,
            android_tun_generation,
            sudo_password: sudo_pass,
            high_latency_ms: hs.high_latency_ms,
            health_priority_rule: hs.priority_rule,
            probe_url: hs.url,
            connect_timeout_seconds: hs.connect_timeout_seconds,
            resolved_node_ips: resolved_node_ips.clone(),
            tailscale: ts_cfg_opt,
            tailscale_state_dir: ts_state_dir,
            tailscale_status_path: self.tailscale_status_path().to_string_lossy().into_owned(),
            system_tailscale: sys_ts,
            system_zerotier: sys_zt,
            tun_exclude_interfaces: tun_exclude_ifaces,
            supports_native_load_balance: sb_meta.has_load_balance,
            supports_native_load_balance_v2: sb_meta.has_load_balance_v2,
        };

        let was_running = orch.status().running;
        let st = match orch.apply(input).await {
            Ok(st) if st.running => st,
            result => {
                // A failed preflight leaves the original core alive. An
                // unsuccessful reload may also have rolled back successfully.
                if was_running && !orch.status().running {
                    self.detach_proxy_routes(true).await;
                    self.cleanup_stale_tun_routes();
                }
                return Err(ApiError::bad_gateway(
                    result
                        .err()
                        .unwrap_or_else(|| "sing-box exited during startup".into()),
                ));
            }
        };
        if enable_tun
            && st.running
            && st.tun_enabled
            && !android_mode
            && routing.hijack_dns_enabled()
        {
            let sudo = self.effective_sudo_password();
            let pass = sudo.as_deref().map(|v| v.as_slice()).unwrap_or(&[]);
            if cfg!(target_os = "linux") {
                let warn = tun::ensure_systemd_resolved_tun(pass);
                if !warn.is_empty() {
                    orch.append_log("tun", "warn", &warn);
                }
            } else if cfg!(target_os = "macos") {
                let warn = tun::ensure_darwin_tun_dns(pass);
                if !warn.is_empty() {
                    orch.append_log("tun", "warn", &warn);
                }
            }
        }

        Ok(PendingRuntime {
            _guard: guard,
            status: st,
            node_id: active_node_id,
            group_id: active_group_id,
            enable_tun,
            pinned_nic: effective_default_interface,
            topology: net_topology_fp,
            compiled_ips: routing.bypass_proxy_nodes.then_some(resolved_node_ips),
            kill_switch: routing.kill_switch_enabled() && routing.mode != "direct",
        })
    }

    pub(super) fn commit_runtime(&self, pending: PendingRuntime<'_>) -> OrchestratorStatus {
        let st = pending.status;
        {
            let mut sm = self.state_mu.write().unwrap();
            sm.active_pinned_nic = pending.pinned_nic;
            sm.active_net_topology_fp = pending.topology;
        }
        if let Some(ips) = pending.compiled_ips {
            self.record_compiled_proxy_node_ips(&ips);
        }
        self.persist_runtime_selection(&pending.node_id, &pending.group_id, pending.enable_tun);
        self.persist_want_running(true);

        if !st.active_tag.is_empty() && st.active_tag != BLOCK_OUTBOUND_TAG {
            self.set_kill_switch_baseline(&st.active_tag);
        } else if pending.kill_switch && st.active_tag == BLOCK_OUTBOUND_TAG {
            self.set_kill_switch_tripped(
                "",
                "无可用代理节点，Kill Switch 已阻断代理流量防止直连泄漏",
            );
        } else {
            self.clear_kill_switch();
        }

        st
    }

    pub async fn restore_last_session(self: &Arc<Self>) {
        if self.is_android_power_mode() {
            return;
        }
        if let Some(auth) = self.auth() {
            let (initialized, unlocked) = auth.status();
            if !initialized || !unlocked {
                return;
            }
        }
        let (want, want_tun, want_sys, node_id, group_id, already_running) = {
            let _op = self.op_mu.lock().await;
            let rs = self.runtime_state();
            let running = self.ensure_orchestrator().status().running;
            (
                rs.want_running,
                rs.tun_enabled,
                rs.system_proxy_wanted,
                rs.active_node_id,
                rs.active_group_id,
                running,
            )
        };
        if !want || already_running || self.store.count_nodes().unwrap_or(0) == 0 {
            self.maybe_seed_common_rules();
            return;
        }
        self.maybe_seed_common_rules();
        self.hydrate_desktop_transparent_config();
        self.hydrate_router_transparent_config();

        let orch = self.ensure_orchestrator();
        let mut effective_tun = want_tun;
        if effective_tun && !self.runtime_capabilities().tun.supported {
            effective_tun = false;
            self.persist_runtime_selection(&node_id, &group_id, false);
        } else if effective_tun
            && cfg!(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "windows"
            ))
            && self.mode() != MODE_ANDROID
        {
            let sb_bin = self.resolve_persistent_singbox_binary().unwrap_or_default();
            if !tun::check_privilege(&sb_bin).ready_without_password
                && self.effective_sudo_password().is_none()
            {
                effective_tun = false;
                orch.append_log(
                    "system",
                    "warn",
                    "启动恢复：TUN 缺少免密权限，保留 TUN 偏好并先以普通模式恢复连接",
                );
            }
        }

        let _op = self.op_mu.lock().await;
        if !self.runtime_state().want_running || orch.status().running {
            return;
        }
        let res = {
            let r = self
                .reconcile_runtime(&node_id, &group_id, effective_tun)
                .await;
            if r.is_ok() && want_tun && !effective_tun && self.runtime_capabilities().tun.supported
            {
                let after = self.runtime_state();
                self.persist_runtime_selection(&after.active_node_id, &after.active_group_id, true);
            }
            r
        };
        let st = match res {
            Ok(s) => {
                if s.running {
                    self.maybe_auto_sync_rule_sets_async();
                }
                s
            }
            Err(e) => {
                orch.append_log(
                    "system",
                    "warn",
                    &format!("启动恢复上次连接失败: {}", e.message),
                );
                return;
            }
        };

        if want_sys
            && self.runtime_state().system_proxy_wanted
            && !self.shutting_down()
            && st.running
            && st.mixed_port > 0
            && self.mode() != MODE_ANDROID
        {
            if !self.runtime_capabilities().system_proxy.supported {
                self.persist_system_proxy_wanted(false);
            } else {
                let m = self.proxy_manager();
                if !m.active() {
                    if let Err(e) = m.enable(st.mixed_port) {
                        orch.append_log("system", "warn", &format!("启动恢复系统代理失败: {e}"));
                    }
                }
            }
        }
    }

    pub async fn build_status_payload(&self) -> Value {
        let orch = self.ensure_orchestrator();
        let st = orch.status();
        let profile = self.routing_profile().unwrap_or_default();
        let mode = if profile.mode.is_empty() {
            "rule".to_string()
        } else {
            profile.mode.clone()
        };
        let outage = self.outage_snapshot();
        let next_recovery_str = if outage.outage_active || outage.tripped {
            outage
                .next_probe_utc
                .map(|t| t.to_rfc3339())
                .unwrap_or_default()
        } else {
            String::new()
        };
        let outage_policy = profile.effective_outage_policy();
        let status_str = if st.running { "running" } else { "stopped" };

        let rs = self.runtime_state();
        let mut active_node_id = rs.active_node_id.clone();
        let mut active_group_id = rs.active_group_id.clone();
        if st.running && active_node_id.is_empty() && active_group_id.is_empty() {
            active_node_id = st.active_node_id.clone();
            active_group_id = st.active_group_id.clone();
        }
        let active_node_name = if !active_node_id.is_empty() {
            self.store
                .get_node(&active_node_id)
                .map(|n| n.display_name().trim().to_string())
                .unwrap_or_default()
        } else {
            String::new()
        };
        let mut active_group_name = String::new();
        let mut active_resolved_node_name = String::new();
        let live_group_nodes = if st.running {
            orch.resolve_all_group_selections().await
        } else {
            HashMap::new()
        };
        let live_lb_pools = if st.running {
            orch.native_lb_status(Duration::from_millis(500)).await
        } else {
            HashMap::new()
        };
        if !active_group_id.is_empty() {
            let mut selected_node_id = String::new();
            if let Ok(groups) = self.store.list_groups() {
                if let Some(g) = groups.into_iter().find(|g| g.id == active_group_id) {
                    active_group_name = g.name.trim().to_string();
                    selected_node_id = g.selected_node_id.trim().to_string();
                }
            }
            if let Some(live_id) = live_group_nodes.get(&active_group_id) {
                if !live_id.is_empty() {
                    if let Some(n) = self.store.get_node(live_id) {
                        active_resolved_node_name = n.display_name().trim().to_string();
                    }
                }
            }
            if active_resolved_node_name.is_empty() && !selected_node_id.is_empty() {
                if let Some(n) = self.store.get_node(&selected_node_id) {
                    active_resolved_node_name = n.display_name().trim().to_string();
                }
            }
        }

        let mut mixed_listen = "127.0.0.1".to_string();
        let mut default_interface = String::new();
        let mut tproxy_port = 0i32;
        let mut tproxy_mode = "tproxy".to_string();
        let mut router_tun_stack = String::new();
        if let Some(cfg) = self.config_snapshot() {
            if !cfg.sing_box.mixed_listen.trim().is_empty() {
                mixed_listen = cfg
                    .sing_box
                    .mixed_listen
                    .trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_string();
            }
            default_interface = cfg.sing_box.default_interface.trim().to_string();
            tproxy_port = cfg.sing_box.tproxy_port as i32;
            router_tun_stack = cfg.sing_box.router_tun_stack.trim().to_string();
            if !router_tun_stack.is_empty() {
                tproxy_mode = format!("tun-{}", router_tun_stack.to_ascii_lowercase());
            }
        }

        let mut tproxy_active = st.running
            && (tproxy_port > 0 || !router_tun_stack.is_empty())
            && self.router_tproxy_capability().supported;
        let mut lan_relay_active = tproxy_active;
        let mut fakeip_disabled = tproxy_active;
        if self.is_linux_desktop_tproxy_mode() {
            let dcfg = self.load_desktop_tproxy_config();
            tproxy_mode = dcfg.mode.clone();
            if dcfg.mode == "tproxy" || dcfg.lan_relay_enabled {
                tproxy_active = st.running && self.desktop_tproxy_mounted.load(Ordering::SeqCst);
                lan_relay_active = tproxy_active && dcfg.lan_relay_enabled;
                fakeip_disabled = tproxy_active;
                if dcfg.mode == "tproxy" && tproxy_port == 0 {
                    tproxy_port = dcfg.tproxy_port;
                }
            } else {
                tproxy_active = false;
                lan_relay_active = false;
                fakeip_disabled = false;
            }
        }

        let (ifaces, primary_default_iface, phys_ipv4_count) =
            tokio::task::spawn_blocking(inspect_network_interfaces)
                .await
                .unwrap_or_default();
        let nic_res = resolve_effective_multi_nic_routing(
            &default_interface,
            &ifaces,
            &primary_default_iface,
            phys_ipv4_count,
        );
        json!({
            "status": status_str,
            "app_version": APP_VERSION,
            "capabilities": self.runtime_capabilities(),
            "running": st.running,
            "singbox_running": st.singbox_running,
            "xray_running": st.xray_running,
            "singbox_pid": st.singbox_pid,
            "xray_pid": st.xray_pid,
            "active_node_id": active_node_id,
            "active_group_id": active_group_id,
            "active_node_name": active_node_name,
            "active_group_name": active_group_name,
            "active_resolved_node_name": active_resolved_node_name,
            "live_group_nodes": live_group_nodes,
            "live_lb_pools": live_lb_pools,
            "active_tag": st.active_tag,
            "tun_enabled": st.tun_enabled,
            "tproxy_enabled": tproxy_active,
            "lan_relay_active": lan_relay_active,
            "fakeip_disabled": fakeip_disabled,
            "tproxy_mode": tproxy_mode,
            "tproxy_port": tproxy_port,
            "default_interface": default_interface,
            "effective_default_interface": nic_res.effective_default,
            "default_interface_auto_pinned": nic_res.auto_pinned,
            "default_interface_fallback": nic_res.fell_back,
            "primary_default_interface": primary_default_iface,
            "physical_ipv4_count": phys_ipv4_count,
            "multi_nic_detected": phys_ipv4_count >= 2,
            "android_mode": st.android_mode,
            "android_vpn_active": self.ensure_android_vpn().status().active,
            "mixed_listen": mixed_listen,
            "mixed_port": st.mixed_port,
            "clash_api_port": st.clash_api_port,
            "uptime_seconds": st.uptime_seconds,
            "last_error": st.last_error,
            "skipped_naive": st.skipped_naive,
            "resolved_singbox": st.resolved_singbox,
            "resolved_xray": st.resolved_xray,
            "listener_health": rs.listener_health,
            "mode": mode,
            "system_proxy_enabled": self.proxy_manager().active(),
            "system_proxy_wanted": rs.system_proxy_wanted,
            "kill_switch_enabled": profile.kill_switch_enabled(),
            "kill_switch_tripped": outage.tripped,
            "kill_switch_reason": outage.reason,
            "outage_policy": outage_policy,
            "outage_active": outage.outage_active,
            "all_nodes_timed_out": outage.all_timed_out,
            "recovery_attempt": outage.attempt,
            "next_recovery_probe_at": next_recovery_str,
        })
    }
}

pub async fn handle_status(State(s): State<Arc<ApiServer>>) -> Json<Value> {
    Json(s.build_status_payload().await)
}

pub async fn handle_start(State(s): State<Arc<ApiServer>>) -> Result<Json<Value>, ApiError> {
    let st = {
        let _op = s.op_mu.lock().await;
        let rs = s.runtime_state();
        let st = s
            .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
            .await?;
        s.enable_wanted_system_proxy(&st);
        st
    };
    if st.running {
        s.maybe_auto_sync_rule_sets_async();
    }
    Ok(Json(s.build_status_payload().await))
}

pub async fn handle_stop(State(s): State<Arc<ApiServer>>) -> Result<Json<Value>, ApiError> {
    {
        let _op = s.op_mu.lock().await;
        s.persist_want_running(false);
        s.clear_kill_switch();
        s.stop_android_tun_bridge();
        s.stop_core_and_cleanup_routes(true)
            .await
            .map_err(ApiError::internal)?;
    }
    Ok(Json(s.build_status_payload().await))
}

pub async fn handle_restart(State(s): State<Arc<ApiServer>>) -> Result<Json<Value>, ApiError> {
    let st = {
        let _op = s.op_mu.lock().await;
        s.stop_core_and_cleanup_routes(true)
            .await
            .map_err(ApiError::internal)?;
        let rs = s.runtime_state();
        match s
            .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
            .await
        {
            Ok(st) => {
                s.enable_wanted_system_proxy(&st);
                st
            }
            Err(err) => {
                s.cleanup_stale_tun_routes();
                return Err(err);
            }
        }
    };
    if st.running {
        s.maybe_auto_sync_rule_sets_async();
    }
    Ok(Json(s.build_status_payload().await))
}

#[derive(Deserialize, Default)]
pub struct ApplyNodeReq {
    #[serde(default)]
    node_id: String,
    #[serde(default)]
    group_id: String,
    #[serde(default)]
    node: Option<Node>,
}

pub async fn handle_connect_or_apply(
    State(s): State<Arc<ApiServer>>,
    body: axum::body::Bytes,
) -> Result<Json<Value>, ApiError> {
    let req: ApplyNodeReq = if body.iter().all(|b| b.is_ascii_whitespace()) {
        ApplyNodeReq::default()
    } else {
        serde_json::from_slice(&body).map_err(|e| ApiError::bad_request(e.to_string()))?
    };

    let st = {
        let _op = s.op_mu.lock().await;
        let mut target_node_id = req.node_id.trim().to_string();
        let mut target_group_id = req.group_id.trim().to_string();
        let had_inline_node = req.node.is_some();

        if let Some(mut node) = req.node {
            node.validate().map_err(ApiError::bad_request)?;
            if node.id.trim().is_empty() {
                node.id = new_random_id("node-");
            }
            if s.store.get_node(&node.id).is_some() {
                s.store
                    .update_node(&node)
                    .map_err(|e| ApiError::internal(e.to_string()))?;
            } else {
                s.store
                    .add_node(&node)
                    .map_err(|e| ApiError::internal(e.to_string()))?;
            }
            target_node_id = node.id;
            target_group_id.clear();
        }

        if !target_group_id.is_empty()
            && !target_node_id.is_empty()
            && !had_inline_node
            && s.runtime_state().active_group_id == target_group_id
        {
            target_node_id.clear();
        }

        if !target_node_id.is_empty() {
            if s.store.get_node(&target_node_id).is_none() {
                return Err(ApiError::bad_request("node not found"));
            }
            target_group_id.clear();
        } else if !target_group_id.is_empty() {
            let groups = s
                .store
                .list_groups()
                .map_err(|e| ApiError::internal(e.to_string()))?;
            if !groups.iter().any(|g| g.id == target_group_id) {
                return Err(ApiError::bad_request("group not found"));
            }
        } else {
            let rs = s.runtime_state();
            target_node_id = rs.active_node_id;
            target_group_id = rs.active_group_id;
            if target_node_id.is_empty() && target_group_id.is_empty() {
                if let Some(first) = s.store.list_nodes().first() {
                    target_node_id = first.id.clone();
                }
            }
        }

        let rs = s.runtime_state();
        let st = s
            .reconcile_runtime(&target_node_id, &target_group_id, rs.tun_enabled)
            .await?;
        s.enable_wanted_system_proxy(&st);
        st
    };

    if st.running {
        s.maybe_auto_sync_rule_sets_async();
    }
    Ok(Json(s.build_status_payload().await))
}

pub async fn handle_get_server_config(State(s): State<Arc<ApiServer>>) -> Json<Value> {
    let Some(cfg) = s.config_snapshot() else {
        return Json(json!({}));
    };
    Json(json!({
        "server": cfg.server,
        "sing_box": {
            "mixed_port": cfg.sing_box.mixed_port,
            "clash_api_port": cfg.sing_box.clash_api_port,
            "rule_set_dir": cfg.sing_box.rule_set_dir,
            "auto_update": cfg.sing_box.auto_update,
        },
        "xray": {
            "socks_port": cfg.xray.socks_port,
            "stats_port": cfg.xray.stats_port,
            "auto_update": cfg.xray.auto_update,
        },
        "storage": cfg.storage,
    }))
}

pub async fn handle_compiled_config(
    State(s): State<Arc<ApiServer>>,
) -> Result<Json<Value>, ApiError> {
    let nodes = s.store.list_nodes();
    let groups = s.store.list_groups().unwrap_or_default();
    let listeners = s.store.list_listeners();
    let routing = s.routing_profile().map_err(ApiError::internal)?;
    let rule_sets = s.effective_rule_sets().unwrap_or_default();
    let rs = s.runtime_state();
    let (android_mode, protect_path) = s.android_runtime_settings();

    let mut mixed_listen = String::new();
    let mut mixed_port = 10808;
    let mut default_interface = String::new();
    let mut tproxy_listen = String::new();
    let mut tproxy_port = 0;
    let mut router_tun_stack = String::new();
    let mut dns_listen = String::new();
    let mut dns_port = 0;
    let mut default_mark = 0;
    let mut clash_port = 9090;
    if let Some(cfg) = s.config_snapshot() {
        mixed_listen = cfg.sing_box.mixed_listen.trim().to_string();
        if cfg.sing_box.mixed_port > 0 {
            mixed_port = cfg.sing_box.mixed_port;
        }
        default_interface = cfg.sing_box.default_interface.trim().to_string();
        tproxy_listen = cfg.sing_box.tproxy_listen.trim().to_string();
        tproxy_port = cfg.sing_box.tproxy_port;
        router_tun_stack = cfg.sing_box.router_tun_stack.trim().to_string();
        dns_listen = cfg.sing_box.dns_listen.trim().to_string();
        dns_port = cfg.sing_box.dns_port;
        default_mark = cfg.sing_box.default_mark;
        if cfg.sing_box.clash_api_port > 0 {
            clash_port = cfg.sing_box.clash_api_port;
        }
    }
    let hs = self_health(&s);
    let mut xray_bridge_ports = HashMap::new();
    for n in &nodes {
        if !n.id.is_empty() && n.requires_xray() {
            let p = 41000 + xray_bridge_ports.len() as i32;
            xray_bridge_ports.insert(n.id.clone(), p);
        }
    }
    let mut ts_cfg_opt = None;
    let mut ts_state_dir = String::new();
    if let Ok(ts_cfg) = s.tailscale_config(false) {
        if ts_cfg.enabled {
            ts_state_dir = s.tailscale_state_dir().to_string_lossy().into_owned();
            ts_cfg_opt = Some(ts_cfg);
        }
    }
    let mut multi_nic = false;
    let mut effective_default_interface = default_interface.clone();
    let mut secondary_nic_subnets = Vec::new();
    if !android_mode && cfg!(any(target_os = "linux", target_os = "macos")) {
        let (ifaces, primary_default, phys_count) =
            tokio::task::spawn_blocking(inspect_network_interfaces)
                .await
                .unwrap_or_default();
        let resolved = resolve_effective_multi_nic_routing(
            &default_interface,
            &ifaces,
            &primary_default,
            phys_count,
        );
        multi_nic = resolved.multi_nic || !resolved.effective_default.is_empty();
        effective_default_interface = resolved.effective_default;
        secondary_nic_subnets = resolved.secondary_subnets;
    }
    let resolved_node_ips = if routing.bypass_proxy_nodes && routing.mode != "direct" {
        s.resolve_proxy_node_domain_ips(&nodes, &routing.local_dns, false)
            .await
    } else {
        HashMap::new()
    };

    let sb_meta = super::capabilities::detect_core_meta(&s.singbox_binary());
    let compiled = compile_singbox(CompileInput {
        nodes,
        groups,
        listeners,
        routing,
        rule_sets,
        active_node_id: rs.active_node_id,
        active_group_id: rs.active_group_id,
        mixed_listen,
        mixed_port: mixed_port as i32,
        default_interface: effective_default_interface,
        secondary_nic_subnets,
        tproxy_listen,
        tproxy_port: tproxy_port as i32,
        router_tun_stack,
        dns_listen,
        dns_port: dns_port as i32,
        default_mark,
        clash_api_port: clash_port as i32,
        clash_api_secret: "***REDACTED***".into(),
        enable_tun: rs.tun_enabled,
        tun_stack: rs.tun_stack,
        multi_nic,
        android_mode,
        protect_path,
        xray_bridge_ports,
        include_naive: cronet_available(&s.singbox_binary()),
        high_latency_ms: hs.high_latency_ms,
        health_priority_rule: hs.priority_rule,
        probe_url: hs.url,
        connect_timeout_seconds: hs.connect_timeout_seconds,
        resolved_node_ips,
        tailscale: ts_cfg_opt,
        tailscale_state_dir: ts_state_dir,
        supports_native_load_balance: sb_meta.has_load_balance,
        supports_native_load_balance_v2: sb_meta.has_load_balance_v2,
        ..Default::default()
    })
    .map_err(ApiError::bad_request)?;

    let parsed: Value =
        serde_json::from_slice(&compiled.raw).map_err(|e| ApiError::internal(e.to_string()))?;
    let redacted = redact_compiled_json_value(parsed);
    let formatted =
        serde_json::to_string_pretty(&redacted).map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(json!({
        "engine": "sing-box",
        "active_tag": compiled.active_tag,
        "redacted": true,
        "config": formatted,
    })))
}

fn self_health(s: &ApiServer) -> super::recovery::HealthSettings {
    s.health_settings().unwrap_or_default()
}

pub async fn handle_get_system_proxy(State(s): State<Arc<ApiServer>>) -> Json<Value> {
    let m = s.proxy_manager();
    let caps = s.runtime_capabilities().system_proxy;
    Json(json!({
        "enabled": m.active(),
        "remembered": s.runtime_state().system_proxy_wanted,
        "port": s.ensure_orchestrator().status().mixed_port,
        "supported": caps.supported,
        "unsupported_reason": caps.reason,
    }))
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct SystemProxyPutReq {
    enabled: bool,
}

pub async fn handle_put_system_proxy(
    State(s): State<Arc<ApiServer>>,
    Json(req): Json<SystemProxyPutReq>,
) -> Result<Json<Value>, ApiError> {
    let m = s.proxy_manager();
    let caps = s.runtime_capabilities().system_proxy;
    let _op = s.op_mu.lock().await;
    if req.enabled {
        s.check_runtime_available()?;
        if !caps.supported {
            let reason = if caps.reason.is_empty() {
                "当前运行环境不支持系统代理".to_string()
            } else {
                caps.reason
            };
            return Err(ApiError::bad_request(reason));
        }
        let st = {
            let cur = s.ensure_orchestrator().status();
            if !cur.running && s.store.count_nodes().unwrap_or(0) > 0 {
                let rs = s.runtime_state();
                s.reconcile_runtime(&rs.active_node_id, &rs.active_group_id, false)
                    .await?
            } else {
                cur
            }
        };
        let mut port = st.mixed_port;
        if port <= 0 {
            if let Some(cfg) = s.config_snapshot() {
                port = cfg.sing_box.mixed_port as i32;
            }
        }
        if !st.running || port <= 0 {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "请先启动代理连接再开启系统代理",
            ));
        }
        s.persist_system_proxy_wanted(true);
        if !m.active() {
            m.enable(port).map_err(ApiError::internal)?;
        }
    } else {
        s.persist_system_proxy_wanted(false);
        m.restore().map_err(ApiError::internal)?;
    }
    Ok(Json(json!({
        "enabled": m.active(),
        "remembered": s.runtime_state().system_proxy_wanted,
    })))
}

pub async fn handle_get_autostart(State(s): State<Arc<ApiServer>>) -> Json<AutostartStatus> {
    if s.mode() != MODE_DESKTOP {
        return Json(AutostartStatus {
            supported: false,
            reason: "仅桌面客户端支持开机自启动".into(),
            ..Default::default()
        });
    }
    Json(AutostartManager::default().status())
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct AutostartPutReq {
    enabled: bool,
    minimized: Option<bool>,
}

pub async fn handle_put_autostart(
    State(s): State<Arc<ApiServer>>,
    Json(req): Json<AutostartPutReq>,
) -> Result<Json<AutostartStatus>, ApiError> {
    if s.mode() != MODE_DESKTOP {
        return Err(ApiError::bad_request("仅桌面客户端支持开机自启动"));
    }
    let mgr = AutostartManager::default();
    let minimized = req.minimized.unwrap_or_else(|| mgr.status().minimized);
    let st = mgr
        .set(req.enabled, minimized)
        .map_err(ApiError::internal)?;
    Ok(Json(st))
}

pub async fn handle_tun_privilege(State(s): State<Arc<ApiServer>>) -> Json<Value> {
    let sb_bin = s.resolve_persistent_singbox_binary().unwrap_or_default();
    let info = tun::check_privilege(&sb_bin);
    Json(json!({
        "os": info.os,
        "singbox_path": info.sing_box_path,
        "has_cap_admin": info.has_cap_admin,
        "is_root": info.is_root,
        "ready_without_password": info.ready_without_password,
        "can_pkexec": info.can_pkexec,
        "detail": info.detail,
        "sudo_cached": s.effective_sudo_password().is_some(),
    }))
}

pub async fn handle_tun_authorize(
    State(s): State<Arc<ApiServer>>,
) -> Result<Json<Value>, ApiError> {
    let sb_bin = s.resolve_persistent_singbox_binary().map_err(|e| {
        ApiError::new(
            StatusCode::PRECONDITION_FAILED,
            format!("未找到 sing-box 核心：{e}"),
        )
    })?;
    if !s.is_managed_singbox_path(&sb_bin) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "拒绝为受管目录之外的可执行文件授予网络权限",
        ));
    }
    let sb_canon = std::fs::canonicalize(&sb_bin)
        .map_err(|e| ApiError::bad_request(format!("无法规范化 sing-box 路径：{e}")))?
        .to_string_lossy()
        .into_owned();
    if !s.is_managed_singbox_path(&sb_canon) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "拒绝为受管目录之外的可执行文件授予网络权限",
        ));
    }
    let xray_managed = s
        .ensure_orchestrator()
        .resolve_xray_binary()
        .ok()
        .and_then(|p| {
            let trimmed = p.trim();
            if trimmed.is_empty() {
                return None;
            }
            let canon = std::fs::canonicalize(trimmed)
                .ok()?
                .to_string_lossy()
                .into_owned();
            s.is_managed_core_path(&canon, "xray").then_some(canon)
        });
    let sb_clone = sb_canon.clone();
    tokio::task::spawn_blocking(move || {
        tun::authorize_binaries_with_pkexec(&sb_clone, xray_managed.as_deref().unwrap_or(""))
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(ApiError::bad_gateway)?;

    let info = tun::check_privilege(&sb_bin);
    let mut reconciled = false;
    if info.ready_without_password && s.mode() != MODE_ANDROID {
        let _op = s.op_mu.lock().await;
        let orch = s.ensure_orchestrator();
        let st = orch.status();
        let rs = s.runtime_state();
        let should_enable_tun =
            rs.tun_enabled && ((st.running && !st.tun_enabled) || (!st.running && rs.want_running));
        if should_enable_tun && s.store.count_nodes().unwrap_or(0) > 0 {
            match s
                .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, true)
                .await
            {
                Ok(next_st) => {
                    reconciled = next_st.running && next_st.tun_enabled;
                    s.enable_wanted_system_proxy(&next_st);
                }
                Err(e) => {
                    orch.append_log(
                        "tun",
                        "warn",
                        &format!("TUN 授权后自动重载失败: {}", e.message),
                    );
                }
            }
        }
    }
    Ok(Json(json!({
        "os": info.os,
        "singbox_path": info.sing_box_path,
        "has_cap_admin": info.has_cap_admin,
        "is_root": info.is_root,
        "ready_without_password": info.ready_without_password,
        "can_pkexec": info.can_pkexec,
        "detail": info.detail,
        "reconciled": reconciled,
        "sudo_cached": s.effective_sudo_password().is_some(),
    })))
}

pub async fn handle_get_tun(State(s): State<Arc<ApiServer>>) -> Json<Value> {
    let tun_cap = s.runtime_capabilities().tun;
    let sb_bin = s.resolve_persistent_singbox_binary().unwrap_or_default();
    let priv_info = tun::check_privilege(&sb_bin);
    let st = s.ensure_orchestrator().status();
    let rs = s.runtime_state();
    let stack = if rs.tun_stack.is_empty() {
        if cfg!(target_os = "linux") {
            "mixed".to_string()
        } else {
            "gvisor".to_string()
        }
    } else {
        rs.tun_stack
    };
    let tun_active = st.running && st.tun_enabled;
    Json(json!({
        "enabled": tun_active,
        "running": tun_active,
        "preferred": rs.tun_enabled,
        "stack": stack,
        "node_id": rs.active_node_id,
        "group_id": rs.active_group_id,
        "privilege": priv_info,
        "sudo_cached": s.effective_sudo_password().is_some(),
        "supported": tun_cap.supported,
        "unsupported_reason": tun_cap.reason,
    }))
}

#[derive(Deserialize)]
pub struct TunPutReq {
    enabled: bool,
    #[serde(default)]
    node_id: String,
    #[serde(default)]
    group_id: String,
    #[serde(default)]
    stack: String,
}

pub async fn handle_put_tun(
    State(s): State<Arc<ApiServer>>,
    Json(req): Json<TunPutReq>,
) -> Result<Json<Value>, ApiError> {
    let tun_cap = s.runtime_capabilities().tun;
    if !req.stack.trim().is_empty() {
        let stk = req.stack.trim().to_ascii_lowercase();
        if !matches!(stk.as_str(), "system" | "gvisor" | "mixed") {
            return Err(ApiError::bad_request(
                "TUN stack must be system, gvisor, or mixed",
            ));
        }
        s.set_tun_stack_state(&stk);
        let _ = s.store.put_setting("runtime.tun_stack", &stk);
    }

    if !req.enabled {
        s.stop_tun().await?;
        return Ok(Json(json!({"enabled": false})));
    }
    if !tun_cap.supported {
        let reason = if tun_cap.reason.is_empty() {
            "当前运行环境不支持 TUN 模式".to_string()
        } else {
            tun_cap.reason
        };
        return Err(ApiError::bad_request(reason));
    }

    let _op = s.op_mu.lock().await;
    if s.is_linux_desktop_tproxy_mode() {
        s.stop_desktop_tproxy_if_active().await;
        s.clear_transparent_singbox_fields();
        let mut dt_cfg = s.load_desktop_tproxy_config();
        dt_cfg.enabled = true;
        let cur_stk = s.runtime_state().tun_stack;
        let mode_stk = match cur_stk.as_str() {
            "system" | "gvisor" | "mixed" => cur_stk.as_str(),
            _ => "mixed",
        };
        dt_cfg.mode = format!("tun-{mode_stk}");
        dt_cfg.lan_relay_enabled = false;
        let _ = s.store.put_setting("desktop.tproxy.config", &dt_cfg);
    }

    if cfg!(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "windows"
    )) && s.mode() != MODE_ANDROID
    {
        let sb_bin = s.resolve_persistent_singbox_binary().unwrap_or_default();
        let priv_info = tun::check_privilege(&sb_bin);
        if !priv_info.ready_without_password && s.effective_sudo_password().is_none() {
            let msg = if cfg!(target_os = "macos") {
                "macOS 启用 TUN 前，请先验证并缓存管理员 sudo 密码"
            } else if cfg!(target_os = "windows") {
                "Windows 开启 TUN (Wintun) 需要管理员权限，请右键 PrismRay 选择「以管理员身份运行」"
            } else {
                "启用 TUN 前，请先授权 cap_net_admin 或缓存 sudo 密码"
            };
            return Err(ApiError::new(StatusCode::PRECONDITION_REQUIRED, msg));
        }
    }

    let rs = s.runtime_state();
    let mut target_node_id = req.node_id.trim().to_string();
    let mut target_group_id = req.group_id.trim().to_string();
    if target_node_id.is_empty() && target_group_id.is_empty() {
        target_node_id = rs.active_node_id;
        target_group_id = rs.active_group_id;
    } else if !target_group_id.is_empty() && !target_node_id.is_empty() {
        if rs.active_group_id == target_group_id {
            target_node_id.clear();
        } else {
            target_group_id.clear();
        }
    }

    let st = s
        .reconcile_runtime(&target_node_id, &target_group_id, true)
        .await?;
    let rs_after = s.runtime_state();
    s.enable_wanted_system_proxy(&st);
    Ok(Json(json!({
        "enabled": true,
        "node_id": rs_after.active_node_id,
        "group_id": rs_after.active_group_id,
    })))
}

#[allow(dead_code)]
fn _unused_dur_check() {
    let _ = Duration::from_secs(1);
}
