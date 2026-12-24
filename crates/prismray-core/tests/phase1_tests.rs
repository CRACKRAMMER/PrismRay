// SPDX-License-Identifier: MPL-2.0

use std::sync::Arc;

use prismray_core::appconfig::AppConfig;
use prismray_core::auth::{
    AuthManager, AuthOptions, SessionPolicy, MODE_ANDROID, MODE_DESKTOP, MODE_WEB,
};
use prismray_core::config::{
    parse_subscription, parse_subscription_resilient, parse_uri, parse_userinfo_header,
    ListenConfig, Node, Protocol,
};
use prismray_core::keyring::{KeyringOptions, KeyringStore};
use prismray_core::ruleset::{
    builtin_rule_sets, default_common_custom_rules, migrate_builtin_ruleset_url, mirror_urls,
    simulate_with_bypass_targets, ProxyNodeBypassTarget, RoutingProfile, RoutingRule,
    SimulationInput, TailscaleConfig,
};
use prismray_core::storage::{Group, Store, SubscriptionRecord, TrafficBucket};
use tempfile::TempDir;

#[test]
fn all_11_protocol_uris_parse_and_roundtrip() {
    let uris = vec![
        "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=reality&type=tcp&sni=www.example.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=0123abcd&flow=xtls-rprx-vision#VLESS-R",
        "trojan://secretpass@198.51.100.2:443?sni=edge.example&alpn=h2,http/1.1#Trojan-1",
        "ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206c2VjcmV0@203.0.113.14:8388?uot=1#SS-2022",
        "hysteria2://hy2pass@203.0.113.15:443?sni=hy2.example&obfs=salamander&obfs-password=obfspw&mport=20000-20050&upmbps=50&downmbps=200#Hy2",
        "tuic://33333333-2222-3333-4444-555555555555:tuicpass@203.0.113.16:443?sni=tuic.example&congestion_control=bbr&udp_relay_mode=native&zero_rtt=1#TUIC",
        "anytls://anypass@203.0.113.18:443?sni=any.example&fp=chrome#AnyTLS",
        "wireguard://privkeybase64=@203.0.113.17:51820?publickey=peerpkbase64=&presharedkey=pskbase64=&address=10.0.0.2/32,fd00::2/128&mtu=1280&reserved=1,2,3#WG",
        "naive+https://nuser:npass@203.0.113.21:443?sni=naive.example#Naive",
        "socks5://suser:spass@203.0.113.19:1080#Socks",
        "https://huser:hpass@203.0.113.20:8443?sni=http.example#HTTPS",
    ];
    for uri in uris {
        let n1 = parse_uri(uri).unwrap_or_else(|e| panic!("failed parsing {uri}: {e}"));
        let exported = n1.to_uri();
        let n2 = parse_uri(&exported)
            .unwrap_or_else(|e| panic!("failed reparsing exported {exported} from {uri}: {e}"));
        assert_eq!(n1.protocol, n2.protocol);
        assert_eq!(n1.address, n2.address);
        assert_eq!(n1.port, n2.port);
        assert_eq!(n1.name, n2.name);
    }

    // VMess round-trip
    let vmess = Node {
        id: "vm1".into(),
        name: "VMess WS".into(),
        protocol: Protocol::VMess,
        address: "203.0.113.13".into(),
        port: 443,
        uuid: "22222222-2222-3333-4444-555555555555".into(),
        cipher: "auto".into(),
        network: "ws".into(),
        security: "tls".into(),
        sni: "vm.example".into(),
        host: "vm.example".into(),
        path: "/ws".into(),
        fingerprint: "chrome".into(),
        ..Default::default()
    };
    let uri = vmess.to_uri();
    assert!(uri.starts_with("vmess://"));
    let parsed_vm = parse_uri(&uri).unwrap();
    assert_eq!(parsed_vm.protocol, Protocol::VMess);
    assert_eq!(parsed_vm.uuid, vmess.uuid);
    assert_eq!(parsed_vm.path, "/ws");
}

#[test]
fn subscription_formats_and_userinfo() {
    let meta = parse_userinfo_header("upload=100; download=200; total=1000; expire=1799999999");
    assert_eq!(meta.upload_bytes, 100);
    assert_eq!(meta.download_bytes, 200);
    assert_eq!(meta.total_bytes, 1000);
    assert_eq!(meta.expire_unix, 1799999999);

    // Clash YAML
    let clash = "proxies:\n  - {type: trojan, name: Test, server: example.invalid, port: 443, password: test-only}\n  - {type: ss, name: SS1, server: 198.51.100.5, port: 8388, cipher: aes-128-gcm, password: pw}\n";
    let nodes = parse_subscription(clash).unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].protocol, Protocol::Trojan);
    assert_eq!(nodes[1].protocol, Protocol::Shadowsocks);

    // Sing-box JSON with WireGuard endpoint + resilient skip
    let sb = r#"{
        "outbounds": [
            {"type":"direct","tag":"direct"},
            {"type":"trojan","tag":"T1","server":"198.51.100.1","server_port":443,"password":"p","tls":{"enabled":true,"insecure":true}},
            {"type":"unknown_proto","tag":"Bad","server":"198.51.100.2","server_port":443}
        ],
        "endpoints": [
            {"type":"wireguard","tag":"WG1","private_key":"pk","address":["10.0.0.2/32"],"peers":[{"address":"198.51.100.3","port":51820,"public_key":"peerpk"}]}
        ]
    }"#;
    let res = parse_subscription_resilient(sb).unwrap();
    assert_eq!(res.nodes.len(), 2);
    assert_eq!(res.skipped.len(), 1);
    assert_eq!(res.warnings.len(), 1);

    // SIP008 JSON
    let sip = r#"{"servers":[{"remarks":"S1","server":"198.51.100.9","server_port":8388,"method":"chacha20-ietf-poly1305","password":"pw"}]}"#;
    assert_eq!(parse_subscription(sip).unwrap().len(), 1);

    // WireGuard INI
    let wg = "[Interface]\nPrivateKey = priv1\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = pub1\nEndpoint = 198.51.100.7:51820\n";
    let wg_nodes = parse_subscription(wg).unwrap();
    assert_eq!(wg_nodes.len(), 1);
    assert_eq!(wg_nodes[0].protocol, Protocol::WireGuard);
}

#[test]
fn storage_v100_and_auth_full_lifecycle() {
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("settings.json");
    let cfg = AppConfig::load(&cfg_path).unwrap();
    assert_eq!(cfg.server.port, 2178);

    // Web mode with low-memory Argon2id (16 MiB)
    let db_path = dir.path().join("prismray.db");
    let store = Arc::new(Store::open(&db_path).unwrap());
    let auth = AuthManager::new(
        Arc::clone(&store),
        AuthOptions {
            mode: MODE_WEB.into(),
            bootstrap_override: "boot-tok-123".into(),
            appliance_key_path: Some(dir.path().join(".appliance.key")),
            low_memory: Some(true),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(auth.status(), (false, false));
    assert!(auth.initialize("short", "boot-tok-123", false).is_err());
    assert!(auth
        .initialize("validpassword123", "wrong-boot", false)
        .is_err());
    auth.initialize("validpassword123", "boot-tok-123", false)
        .unwrap();
    assert_eq!(auth.status(), (true, true));

    // Store CRUD while unlocked
    let n1 = Node {
        id: "n1".into(),
        name: "Edge 1".into(),
        protocol: Protocol::Trojan,
        address: "198.51.100.1".into(),
        port: 443,
        password: "secret".into(),
        security: "tls".into(),
        ..Default::default()
    };
    store.add_node(&n1).unwrap();
    assert_eq!(store.list_nodes().len(), 1);
    store
        .save_subscription(&SubscriptionRecord {
            id: "sub1".into(),
            name: "Provider".into(),
            url: "https://example.invalid/sub".into(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        store.get_subscription("sub1").unwrap().unwrap().url,
        "https://example.invalid/sub"
    );
    store
        .save_group(Group {
            id: "g1".into(),
            name: "Auto".into(),
            strategy: "urltest".into(),
            node_ids: vec!["n1".into()],
            ..Default::default()
        })
        .unwrap();
    assert_eq!(store.list_groups().unwrap().len(), 1);
    store
        .add_listener(&ListenConfig {
            id: "l1".into(),
            name: "Local".into(),
            protocol: "socks".into(),
            address: "127.0.0.1".into(),
            port: 10809,
            node_ids: vec!["n1".into()],
            enabled: true,
            ..Default::default()
        })
        .unwrap();
    assert!(store.delete_node("n1").is_err()); // referenced by listener
    store.put_secret("ts.auth", b"tskey-auth-123").unwrap();
    assert_eq!(
        &store.get_secret("ts.auth").unwrap().unwrap()[..],
        b"tskey-auth-123"
    );
    store
        .add_traffic_bucket_deltas(&[TrafficBucket {
            bucket_unix: 1700000000,
            granularity: "hour".into(),
            proxy_up: 10,
            proxy_down: 20,
            direct_up: 3,
            direct_down: 4,
        }])
        .unwrap();
    assert_eq!(store.list_traffic_buckets("hour", 0).unwrap().len(), 1);

    // Lock, verify sealed, then login again
    auth.try_lock().unwrap();
    assert_eq!(auth.status(), (true, false));
    assert!(store.list_nodes().is_empty());
    let sess = auth.login("validpassword123", "127.0.0.1").unwrap();
    assert!(auth.valid_with_activity(&sess, true));
    assert_eq!(store.list_nodes().len(), 1);

    // Desktop passwordless -> password lock -> disable
    let ddir = TempDir::new().unwrap();
    let dstore = Arc::new(Store::open(&ddir.path().join("prismray.db")).unwrap());
    let dkr = KeyringStore::new(KeyringOptions {
        service: "io.prismray.test".into(),
        account: "desktop".into(),
        fallback_path: Some(ddir.path().join(".device.key")),
        disable_os_keyring: true,
    });
    let dauth = AuthManager::new(
        Arc::clone(&dstore),
        AuthOptions {
            mode: MODE_DESKTOP.into(),
            keyring: Some(dkr.clone()),
            low_memory: Some(true),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(dauth.status(), (true, true));
    assert!(!dauth.password_locked());
    dauth.enable_password_lock("desktop-pass-1").unwrap();
    assert!(dauth.password_locked());
    dauth
        .set_biometric_unlock(true, "desktop-pass-1", "")
        .unwrap();
    assert!(dauth.biometric_enabled());
    dauth.try_lock().unwrap();
    let _bio_tok = dauth.unlock_with_biometric().unwrap();
    assert_eq!(dauth.status(), (true, true));
    dauth.disable_password_lock("desktop-pass-1", "").unwrap();
    assert!(!dauth.password_locked());

    // Android hardware KEK biometric flow
    let adir = TempDir::new().unwrap();
    let astore = Arc::new(Store::open(&adir.path().join("prismray.db")).unwrap());
    let akr = KeyringStore::new(KeyringOptions {
        service: "io.prismray.test".into(),
        account: "android".into(),
        fallback_path: Some(adir.path().join(".device.key")),
        disable_os_keyring: true,
    });
    let aauth = AuthManager::new(
        Arc::clone(&astore),
        AuthOptions {
            mode: MODE_ANDROID.into(),
            keyring: Some(akr),
            low_memory: Some(true),
            ..Default::default()
        },
    )
    .unwrap();
    aauth.set_session_policy(SessionPolicy::default()).unwrap();
    aauth.enable_password_lock("android-pass-1").unwrap();
    let kek = aauth
        .set_biometric_unlock_hardware(true, "android-pass-1", "")
        .unwrap();
    assert!(!kek.is_empty());
    aauth.try_lock().unwrap();
    let _atok = aauth.unlock_with_biometric_kek(&kek).unwrap();
    assert_eq!(aauth.status(), (true, true));
}

#[test]
fn ruleset_presets_migration_and_simulator() {
    assert_eq!(
        migrate_builtin_ruleset_url(
            "builtin-geosite-gfw",
            "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-gfw.srs"
        ),
        "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/gfw.srs"
    );
    assert_eq!(
        mirror_urls(
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/gfw.srs"
        ),
        vec!["https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geosite/gfw.srs"]
    );
    assert_eq!(builtin_rule_sets(None).len(), 5);
    assert_eq!(default_common_custom_rules().len(), 11);

    let mut ts = TailscaleConfig::default_config();
    ts.extra_domains = vec!["corp.internal".into()];
    ts.extra_subnets = vec!["10.88.1.5/16".into()];
    ts.validate().unwrap();
    assert!(ts
        .effective_domains()
        .contains(&".corp.internal".to_string()));
    assert!(ts.effective_subnets().contains(&"10.88.0.0/16".to_string()));

    let mut prof = RoutingProfile::default_profile();
    prof.bypass_proxy_nodes = true;
    prof.custom_rules = vec![RoutingRule {
        id: "r1".into(),
        name: "Firefox Direct".into(),
        enabled: true,
        package_name: vec!["org.mozilla.firefox".into()],
        outbound: "direct".into(),
        ..Default::default()
    }];

    // Google Play exempt from adblock
    let play = simulate_with_bypass_targets(
        &prof,
        &SimulationInput {
            domain: "play.googleapis.com".into(),
            ..Default::default()
        },
        &[],
    );
    assert_eq!(play.outbound, "proxy");

    // Ad domain blocked
    let ad = simulate_with_bypass_targets(
        &prof,
        &SimulationInput {
            domain: "ads.doubleclick.net".into(),
            ..Default::default()
        },
        &[],
    );
    assert_eq!(ad.action, "reject");

    // Proxy node bypass
    let bypass = simulate_with_bypass_targets(
        &prof,
        &SimulationInput {
            ip: "203.0.113.10".into(),
            port: 443,
            ..Default::default()
        },
        &[ProxyNodeBypassTarget {
            ips: vec!["203.0.113.10".into()],
            port: 443,
            ..Default::default()
        }],
    );
    assert_eq!(bypass.matched_rule, "builtin:bypass_proxy_nodes");
}

#[test]
fn go_v100_sqlite_bidirectional_interop() {
    use std::path::PathBuf;
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let golden_dir = workspace_root.join("tests/golden");

    let work = TempDir::new().unwrap();
    let db64 = work.path().join("v100_64m.db");
    let db16 = work.path().join("v100_16m.db");
    std::fs::copy(golden_dir.join("v100_64m.db"), &db64).unwrap();
    std::fs::copy(golden_dir.join("v100_16m.db"), &db16).unwrap();

    // 1) Open & unlock Go-created 64 MiB KDF v100 DB from Rust
    {
        let store64 = Arc::new(Store::open(&db64).unwrap());
        let auth64 = AuthManager::new(
            Arc::clone(&store64),
            AuthOptions {
                mode: MODE_WEB.into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(auth64.status(), (true, false));
        let _tok = auth64
            .login("CorrectHorseBatteryStaple!99", "127.0.0.1")
            .unwrap();
        assert_eq!(auth64.status(), (true, true));

        let go_node = store64.get_node("go-vless-1").expect("go-vless-1 missing");
        assert_eq!(go_node.name, "Go VLESS Node");
        assert_eq!(go_node.protocol, Protocol::VLESS);
        assert_eq!(go_node.address, "vless.example.com");
        assert_eq!(go_node.uuid, "11111111-2222-3333-4444-555555555555");
        assert_eq!(go_node.public_key, "pubKeyGo123");

        let go_lis = store64.get_listener("lis-go-1").expect("lis-go-1 missing");
        assert_eq!(go_lis.port, 10888);

        let groups = store64.list_groups().unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].selected_node_id, "go-vless-1");

        let sub = store64
            .get_subscription("sub-go-1")
            .unwrap()
            .expect("sub-go-1 missing");
        assert_eq!(sub.url, "https://sub.example.com/feed?token=go-secret");

        let sec = store64
            .get_secret("secret.ts_authkey")
            .unwrap()
            .expect("secret missing");
        assert_eq!(&sec[..], b"tskey-auth-go-12345");

        let marker: Option<serde_json::Value> = store64.get_setting("app.marker").unwrap();
        assert_eq!(marker.unwrap()["created_by"], "go-v1.2");

        let rs = store64.list_rule_sets().unwrap();
        assert_eq!(rs.len(), 1);
        assert_eq!(rs[0].tag, "geosite-cn");

        let rp = store64
            .get_routing_profile("default")
            .unwrap()
            .expect("routing profile missing");
        assert_eq!(rp.document["mode"], "rule");

        let tb = store64.list_traffic_buckets("hour", 0).unwrap();
        assert_eq!(tb.len(), 1);
        assert_eq!(tb[0].proxy_up, 111);
        assert_eq!(tb[0].direct_down, 444);

        // Mutate from Rust so Go can verify Rust's sealed blobs!
        store64
            .add_node(&Node {
                id: "rust-trojan-1".into(),
                name: "Rust Trojan".into(),
                protocol: Protocol::Trojan,
                address: "trojan.rust.example".into(),
                port: 443,
                password: "rust-trojan-secret".into(),
                security: "tls".into(),
                ..Default::default()
            })
            .unwrap();
        store64
            .put_secret("secret.ts_authkey", b"tskey-updated-by-rust")
            .unwrap();
        store64
            .save_subscription(&SubscriptionRecord {
                id: "sub-rust-1".into(),
                name: "Rust Sub".into(),
                url: "https://rust.example.com/sub?k=999".into(),
                ..Default::default()
            })
            .unwrap();
    }

    // 2) Open & unlock Go-created 16 MiB low-RAM KDF v100 DB from Rust, then rotate password
    {
        let store16 = Arc::new(Store::open(&db16).unwrap());
        let auth16 = AuthManager::new(
            Arc::clone(&store16),
            AuthOptions {
                mode: MODE_WEB.into(),
                low_memory: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
        let _tok = auth16.login("RouterPass!2026", "127.0.0.1").unwrap();
        let go_anytls = store16
            .get_node("go-anytls-1")
            .expect("go-anytls-1 missing");
        assert_eq!(go_anytls.password, "go-anytls-password");
        assert_eq!(
            &store16.get_secret("secret.router").unwrap().unwrap()[..],
            b"router-secret-go"
        );
        auth16
            .change_password("RouterPass!2026", "RotatedByRust!2026", "127.0.0.1")
            .unwrap();
    }

    // 3) While legacy Go backend exists (Phases 1-4), verify Go decrypts Rust's writes & rotated password!
    let go_tool = workspace_root.join("backend/cmd/v100-interop/main.go");
    if go_tool.exists() {
        let out = std::process::Command::new("go")
            .args([
                "-C",
                workspace_root.join("backend").to_str().unwrap(),
                "run",
                "./cmd/v100-interop",
                "verify",
                work.path().to_str().unwrap(),
            ])
            .output()
            .expect("failed to execute go interop verifier");
        assert!(
            out.status.success(),
            "Go interop verification failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("GO_VERIFY_OK"));
    }
}
