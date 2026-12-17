// SPDX-License-Identifier: MPL-2.0

use std::path::Path;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use prismray_core::androidvpn::{AndroidVpnConfig, AndroidVpnManager, TunBridge, TunEngine};
use prismray_core::autostart::{build_linux_desktop_file, build_macos_plist, AutostartManager};
use prismray_core::config::{Node, Protocol};
use prismray_core::installer::is_ephemeral_mount_path;
use prismray_core::orchestrator::{
    build_sudo_kill_script, free_port, parse_orphaned_core_pids, strip_ansi, ApplyInput,
    Orchestrator, OrchestratorOptions,
};
use prismray_core::ruleset::RoutingProfile;
use prismray_core::singbox::system_mesh::{SystemTailscaleInfo, SystemZeroTierInfo};
use prismray_core::systemproxy::{sanitize_self_loop_snapshot, ProxySetting};
use prismray_core::tun::{
    build_darwin_tun_dns_apply_script, build_darwin_tun_dns_cleanup_script,
    output_has_effective_cap, parse_darwin_upstream_dns_from_scutil,
    scutil_output_has_prismray_tun_dns,
};
use tempfile::TempDir;

#[test]
fn os_adapters_unit_behaviors() {
    // 1. autostart
    let desktop = build_linux_desktop_file("/opt/PrismRay.AppImage", true);
    assert!(desktop.contains("Exec=\"/opt/PrismRay.AppImage\" --minimized"));
    let plist = build_macos_plist("/Applications/PrismRay.app/Contents/MacOS/prismray", false);
    assert!(plist.contains("com.crackrammer.prismray"));
    assert!(!plist.contains("--minimized"));

    let tmp = TempDir::new().unwrap();
    let mgr = AutostartManager {
        config_home: Some(tmp.path().to_path_buf()),
        home_dir: Some(tmp.path().to_path_buf()),
    };
    let st = mgr.status();
    assert!(!st.enabled);

    // 2. systemproxy self-loop sanitizer
    let mut settings = vec![
        ProxySetting {
            read: vec![
                "gsettings".into(),
                "get".into(),
                "org.gnome.system.proxy.http".into(),
                "host".into(),
            ],
            value: "'127.0.0.1'".into(),
            ..Default::default()
        },
        ProxySetting {
            read: vec![
                "gsettings".into(),
                "get".into(),
                "org.gnome.system.proxy.http".into(),
                "port".into(),
            ],
            value: "10808".into(),
            ..Default::default()
        },
        ProxySetting {
            read: vec![
                "gsettings".into(),
                "get".into(),
                "org.gnome.system.proxy".into(),
                "mode".into(),
            ],
            value: "'manual'".into(),
            ..Default::default()
        },
    ];
    sanitize_self_loop_snapshot(&mut settings, 10808);
    assert_eq!(settings[2].value, "'none'");

    // 3. tun capability + darwin DNS parser + sudo kill script
    assert!(output_has_effective_cap(
        "/usr/bin/sing-box cap_net_admin,cap_net_raw=ep",
        "cap_net_admin"
    ));
    assert!(!output_has_effective_cap(
        "/usr/bin/sing-box cap_net_bind_service=ep",
        "cap_net_admin"
    ));

    let scutil = "\
resolver #1
  nameserver[0] : 172.19.0.2
  reach : 0x00000002 (Reachable)
resolver #2
  domain : tail123.ts.net
  nameserver[0] : 100.100.100.100
  reach : 0x00000002 (Reachable)
resolver #3
  nameserver[0] : 192.168.8.1
  reach : 0x00000002 (Reachable)
";
    assert_eq!(parse_darwin_upstream_dns_from_scutil(scutil), "192.168.8.1");
    assert!(build_darwin_tun_dns_apply_script("", "", "").contains("172.19.0.2"));
    assert!(build_darwin_tun_dns_cleanup_script("", "", "")
        .contains("remove State:/Network/Service/com.prismray.tun/DNS"));
    assert!(scutil_output_has_prismray_tun_dns(
        "ServerAddresses : 172.19.0.2"
    ));
    assert!(!scutil_output_has_prismray_tun_dns("No such key"));

    let kill_script = build_sudo_kill_script("TERM", 4242, "/tmp/my'cfg/sing-box.json");
    assert!(kill_script.contains("PRISMRAY_KILL_CFG="));
    assert!(kill_script.contains("kill -s TERM"));

    let ps =
        " 100 /usr/bin/sing-box run -D /tmp/work -c /tmp/work/sing-box.json\n 200 /usr/bin/other\n";
    assert_eq!(
        parse_orphaned_core_pids(ps, "/tmp/work/sing-box.json", 999, 1),
        vec![100]
    );
    assert!(is_ephemeral_mount_path(
        "/tmp/.mount_PrismRay123/usr/bin/sing-box"
    ));
    assert_eq!(
        strip_ansi("\x1b[31mERROR\x1b[0m [36mhello[0m"),
        "ERROR hello"
    );
}

#[cfg(unix)]
#[test]
fn android_vpn_manager_and_scm_rights_tun_bridge() {
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::UnixStream;

    let mgr = AndroidVpnManager::new();
    let st = mgr
        .start(AndroidVpnConfig {
            protect_path: "/tmp/protect.sock".into(),
            per_app_mode: "whitelist".into(),
            per_app_packages: vec!["com.example.app".into()],
            mixed_port: 10808,
            ..Default::default()
        })
        .unwrap();
    assert!(st.active);
    assert_eq!(st.per_app_mode, "whitelist");

    struct MockEngine(Arc<AtomicI32>);
    impl TunEngine for MockEngine {
        fn start(&self, tun_fd: i32, _mixed_port: i32, _mtu: i32) -> Result<(), String> {
            self.0.store(tun_fd, Ordering::SeqCst);
            Ok(())
        }
        fn stop(&self) {
            let fd = self.0.swap(-1, Ordering::SeqCst);
            if fd >= 0 {
                unsafe {
                    libc::close(fd);
                }
            }
        }
    }

    let got_fd = Arc::new(AtomicI32::new(-1));
    let bridge = TunBridge::new(Arc::new(MockEngine(Arc::clone(&got_fd))));
    let dir = TempDir::new().unwrap();
    let sock_path = dir.path().join("tun.sock");
    bridge
        .listen(sock_path.to_str().unwrap(), 10808, 8500)
        .unwrap();

    // Send a real pipe FD over SCM_RIGHTS
    let (r_fd, w_fd) = {
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        (fds[0], fds[1])
    };
    let stream = UnixStream::connect(&sock_path).unwrap();
    let mut byte = [1u8];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<i32>() as u32) as usize };
    let mut cmsg_buf = vec![0u8; cmsg_space];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_space as _;
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<i32>() as u32) as _;
        std::ptr::copy_nonoverlapping(
            &r_fd as *const i32 as *const u8,
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<i32>(),
        );
        assert!(libc::sendmsg(stream.as_raw_fd(), &msg, 0) > 0);
    }
    let mut ack = [9u8];
    let n = unsafe {
        libc::recv(
            stream.as_raw_fd(),
            ack.as_mut_ptr() as *mut libc::c_void,
            1,
            0,
        )
    };
    assert_eq!(n, 1);
    assert_eq!(ack[0], 0);
    assert!(bridge.active());
    assert!(got_fd.load(Ordering::SeqCst) >= 0);

    bridge.stop();
    unsafe {
        libc::close(r_fd);
        libc::close(w_fd);
    }
    let stopped = mgr.stop();
    assert!(!stopped.active);
}

#[tokio::test]
async fn orchestrator_live_singbox_apply_hotswitch_and_stop() {
    let sb_bin = "/tmp/prismray-singbox-check";
    if !Path::new(sb_bin).is_file() {
        return;
    }
    let tmp = TempDir::new().unwrap();
    let orch = Orchestrator::new(OrchestratorOptions {
        work_dir: tmp.path().to_path_buf(),
        singbox_binary: sb_bin.into(),
        xray_binary: String::new(),
        log_capacity: 128,
        ready_timeout: Duration::from_secs(6),
    });

    let n1 = Node {
        id: "n1".into(),
        name: "Node 1".into(),
        protocol: Protocol::Socks,
        address: "198.51.100.1".into(),
        port: 1080,
        password: "super-secret-password-999".into(),
        ..Default::default()
    };
    let n2 = Node {
        id: "n2".into(),
        name: "Node 2".into(),
        protocol: Protocol::Socks,
        address: "198.51.100.2".into(),
        port: 1081,
        ..Default::default()
    };
    let mixed_port = free_port().unwrap();
    let clash_port = free_port().unwrap();

    let mut input = ApplyInput {
        nodes: vec![n1, n2],
        routing: RoutingProfile::default_profile(),
        active_node_id: "n1".into(),
        mixed_listen: "127.0.0.1".into(),
        mixed_port,
        clash_api_port: clash_port,
        system_tailscale: Some(SystemTailscaleInfo::default()),
        system_zerotier: Some(SystemZeroTierInfo::default()),
        tun_exclude_interfaces: Some(vec![]),
        ..Default::default()
    };

    let st1 = orch.apply(input.clone()).await.unwrap();
    assert!(st1.running);
    assert!(st1.singbox_running);
    assert_eq!(st1.active_tag, "node-n1");
    let pid1 = st1.singbox_pid;
    assert!(pid1 > 0);
    #[cfg(target_os = "linux")]
    {
        if let Ok(cwd) = std::fs::read_link(format!("/proc/{pid1}/cwd")) {
            let expected =
                std::fs::canonicalize(tmp.path()).unwrap_or_else(|_| tmp.path().to_path_buf());
            assert_eq!(
                cwd, expected,
                "sing-box must run with work_dir as cwd (prevents /Taildrop on read-only root)"
            );
        }
    }

    // Hot-switch to n2 without restarting sing-box!
    input.active_node_id = "n2".into();
    let st2 = orch.apply(input).await.unwrap();
    assert!(st2.running);
    assert_eq!(st2.active_tag, "node-n2");
    assert_eq!(
        st2.singbox_pid, pid1,
        "hot-switch must keep same sing-box PID"
    );

    // Verify secret redaction in logs
    orch.append_log("system", "info", "leaked super-secret-password-999 here");
    let logs = orch.log_history(10);
    assert!(logs
        .iter()
        .any(|l| l.message.contains("[REDACTED]")
            && !l.message.contains("super-secret-password-999")));

    orch.stop().await;
    let st3 = orch.status();
    assert!(!st3.running);
}
