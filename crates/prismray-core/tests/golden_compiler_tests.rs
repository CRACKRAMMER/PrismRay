// SPDX-License-Identifier: MPL-2.0

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;
use serde_json::Value;

use prismray_core::config::Node;
use prismray_core::singbox::{self, CompileInput};
use prismray_core::xray::{self, BridgeSpec};

#[derive(Deserialize)]
struct SingBoxGoldenCase {
    name: String,
    input: CompileInput,
    active_tag: String,
    included_tags: Vec<String>,
    #[serde(default)]
    skipped_naive: Vec<String>,
    #[serde(default)]
    lb_shard_targets: HashMap<String, Vec<String>>,
    expected: Value,
    #[serde(default)]
    skip_singbox_check: bool,
}

#[derive(Deserialize)]
struct XrayGoldenCase {
    name: String,
    kind: String,
    input: Value,
    expected: Value,
}

fn golden_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests/golden/cases")
}

/// Recursive structural diff reporting the exact JSON path of the first mismatch.
fn first_json_diff(path: &str, got: &Value, want: &Value) -> Option<String> {
    if got == want {
        return None;
    }
    match (got, want) {
        (Value::Object(gm), Value::Object(wm)) => {
            for (k, wv) in wm {
                match gm.get(k) {
                    None => return Some(format!("{path}.{k}: missing in got (want {wv})")),
                    Some(gv) => {
                        if let Some(d) = first_json_diff(&format!("{path}.{k}"), gv, wv) {
                            return Some(d);
                        }
                    }
                }
            }
            for (k, gv) in gm {
                if !wm.contains_key(k) {
                    return Some(format!("{path}.{k}: extra in got ({gv})"));
                }
            }
            None
        }
        (Value::Array(ga), Value::Array(wa)) => {
            if ga.len() != wa.len() {
                return Some(format!(
                    "{path}: array len mismatch got {} vs want {}\ngot:  {}\nwant: {}",
                    ga.len(),
                    wa.len(),
                    serde_json::to_string_pretty(got).unwrap(),
                    serde_json::to_string_pretty(want).unwrap(),
                ));
            }
            for (i, (gv, wv)) in ga.iter().zip(wa.iter()).enumerate() {
                if let Some(d) = first_json_diff(&format!("{path}[{i}]"), gv, wv) {
                    return Some(d);
                }
            }
            None
        }
        _ => Some(format!("{path}: got {got} != want {want}")),
    }
}

#[test]
fn singbox_golden_31_cases_exact_parity() {
    let dir = golden_dir().join("singbox");
    let mut entries: Vec<PathBuf> = std::fs::read_dir(&dir)
        .expect("missing tests/golden/cases/singbox")
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.extension().is_some_and(|ext| ext == "json"))
        .collect();
    entries.sort();
    assert_eq!(
        entries.len(),
        31,
        "expected exactly 31 sing-box golden cases"
    );

    let singbox_bin = std::env::var("SINGBOX_TEST_BINARY")
        .ok()
        .filter(|s| !s.is_empty() && Path::new(s).is_file())
        .or_else(|| {
            let p = "/tmp/prismray-singbox-check";
            Path::new(p).is_file().then(|| p.to_string())
        });

    let update_golden = std::env::var("PRISMRAY_UPDATE_GOLDEN").as_deref() == Ok("1");
    let tmp_dir = tempfile::TempDir::new().unwrap();

    for path in entries {
        let raw = std::fs::read_to_string(&path).unwrap();
        let case: SingBoxGoldenCase = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("failed to parse golden case {}: {e}", path.display()));

        let res = singbox::compile(case.input)
            .unwrap_or_else(|e| panic!("singbox::compile failed for {}: {e}", case.name));

        let got_json: Value = serde_json::from_slice(&res.raw).unwrap();

        if let Some(ref sb) = singbox_bin {
            if !case.skip_singbox_check {
                let cfg_path = tmp_dir.path().join(format!("{}.json", case.name));
                std::fs::write(&cfg_path, &res.raw).unwrap();
                let out = Command::new(sb)
                    .args(["check", "-c", cfg_path.to_str().unwrap()])
                    .output()
                    .expect("failed to execute sing-box check");
                assert!(
                    out.status.success(),
                    "sing-box check failed for {}:\n{}",
                    case.name,
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }

        if update_golden {
            let mut doc: Value = serde_json::from_str(&raw).unwrap();
            if let Some(obj) = doc.as_object_mut() {
                obj.insert("expected".into(), got_json.clone());
                let mut got_tags: Vec<String> = res.included_tags.iter().cloned().collect();
                got_tags.sort();
                obj.insert(
                    "included_tags".into(),
                    serde_json::to_value(got_tags).unwrap(),
                );
                obj.insert("active_tag".into(), Value::String(res.active_tag.clone()));
                if !res.lb_shard_targets.is_empty() {
                    let ordered_lb: BTreeMap<String, Vec<String>> = res
                        .lb_shard_targets
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    obj.insert(
                        "lb_shard_targets".into(),
                        serde_json::to_value(ordered_lb).unwrap(),
                    );
                }
            }
            let mut formatted = serde_json::to_string_pretty(&doc).unwrap();
            formatted.push('\n');
            std::fs::write(&path, formatted).unwrap();
            continue;
        }

        assert_eq!(
            res.active_tag, case.active_tag,
            "active_tag mismatch for {}",
            case.name
        );

        let mut got_tags: Vec<String> = res.included_tags.into_iter().collect();
        got_tags.sort();
        let mut want_tags = case.included_tags;
        want_tags.sort();
        assert_eq!(
            got_tags, want_tags,
            "included_tags mismatch for {}",
            case.name
        );

        assert_eq!(
            res.skipped_naive, case.skipped_naive,
            "skipped_naive mismatch for {}",
            case.name
        );

        let got_lb: BTreeMap<String, Vec<String>> = res.lb_shard_targets.into_iter().collect();
        let want_lb: BTreeMap<String, Vec<String>> = case.lb_shard_targets.into_iter().collect();
        assert_eq!(
            got_lb, want_lb,
            "lb_shard_targets mismatch for {}",
            case.name
        );

        if let Some(diff) = first_json_diff("$", &got_json, &case.expected) {
            panic!("JSON mismatch for {}:\n{diff}", case.name);
        }
    }
}

#[test]
fn xray_golden_cases_exact_parity() {
    let dir = golden_dir().join("xray");
    let mut entries: Vec<PathBuf> = std::fs::read_dir(&dir)
        .expect("missing tests/golden/cases/xray")
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.extension().is_some_and(|ext| ext == "json"))
        .collect();
    entries.sort();
    assert_eq!(entries.len(), 2, "expected 2 xray golden cases");

    for path in entries {
        let raw = std::fs::read_to_string(&path).unwrap();
        let case: XrayGoldenCase = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("failed to parse xray golden {}: {e}", path.display()));

        let cfg = match case.kind.as_str() {
            "sidecar" => {
                let specs: Vec<BridgeSpec> =
                    serde_json::from_value(case.input["specs"].clone()).unwrap();
                let log_level = case.input["log_level"].as_str().unwrap_or("warning");
                let mark = case.input["default_mark"].as_u64().unwrap_or(0) as u32;
                let iface = case.input["interface"].as_str().unwrap_or("");
                xray::generate_sidecar_config_with_interface(&specs, log_level, mark, iface)
                    .unwrap()
            }
            "single" => {
                let node: Node = serde_json::from_value(case.input["node"].clone()).unwrap();
                let inbound_port = case.input["inbound_port"].as_i64().unwrap_or(10808) as i32;
                let stats_port = case.input["stats_port"].as_i64().unwrap_or(10085) as i32;
                xray::generate_config(&node, inbound_port, stats_port).unwrap()
            }
            other => panic!("unexpected xray golden kind {other:?}"),
        };

        let got_json: Value = serde_json::to_value(&cfg).unwrap();
        if let Some(diff) = first_json_diff("$", &got_json, &case.expected) {
            panic!("Xray JSON mismatch for {}:\n{diff}", case.name);
        }
    }
}

#[test]
fn singbox_native_load_balance_v2_modes_pass_singbox_check() {
    let singbox_bin = std::env::var("SINGBOX_TEST_BINARY")
        .ok()
        .filter(|s| !s.is_empty() && Path::new(s).is_file())
        .or_else(|| {
            let p = "/tmp/prismray-singbox-check";
            Path::new(p).is_file().then(|| p.to_string())
        });
    let Some(sb) = singbox_bin else {
        return;
    };
    let tmp_dir = tempfile::TempDir::new().unwrap();
    let base_raw =
        std::fs::read_to_string(golden_dir().join("singbox/29_group_loadbalance_affinity.json"))
            .unwrap();
    let base_case: SingBoxGoldenCase = serde_json::from_str(&base_raw).unwrap();

    for (mode, max_nodes) in [
        ("round_robin", 0),
        ("random", 2),
        ("domain_hash", 3),
        ("domain_hash", 0),
    ] {
        let mut input = base_case.input.clone();
        input.supports_native_load_balance = true;
        input.supports_native_load_balance_v2 = true;
        input.groups[0].load_balance_mode = mode.to_string();
        input.groups[0].load_balance_shards = max_nodes;
        let out = singbox::compile(input)
            .unwrap_or_else(|e| panic!("compile v2 ({mode}, {max_nodes}) failed: {e}"));
        assert_eq!(
            out.lb_native_selectors.get("g-lb").map(String::as_str),
            Some("prismray-lb-g-lb"),
            "v2 native LB must wrap inner load-balance behind outer Kill-Switch selector"
        );
        let parsed: Value = serde_json::from_slice(&out.raw).unwrap();
        let lb_obj = parsed["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "prismray-lb-g-lb")
            .expect("missing inner native load-balance outbound");
        assert_eq!(lb_obj["type"], "load-balance");
        assert_eq!(lb_obj["strategy"], mode);
        if max_nodes > 0 {
            assert_eq!(lb_obj["max_nodes"], max_nodes);
        } else {
            assert!(
                lb_obj.get("max_nodes").is_none(),
                "max_nodes=0 should be omitted from compiled JSON"
            );
        }
        assert!(lb_obj["affinity_domains"]
            .as_array()
            .is_some_and(|a| !a.is_empty()));

        let cfg_path = tmp_dir
            .path()
            .join(format!("lb_v2_{mode}_{max_nodes}.json"));
        std::fs::write(&cfg_path, &out.raw).unwrap();
        let check = Command::new(&sb)
            .args(["check", "-c", cfg_path.to_str().unwrap()])
            .output()
            .expect("execute sing-box check");
        assert!(
            check.status.success(),
            "sing-box check failed for v2 ({mode}, {max_nodes}):\n{}",
            String::from_utf8_lossy(&check.stderr)
        );
    }

    // R1 regression + LB upstream detour: conflicting group IDs (`team` + `team-lb`, `pool` + `pool-auto`)
    // plus an exit group detouring through a native LB group must compile with zero duplicate tags
    // and pass real `sing-box check`.
    let mut r1_input = base_case.input.clone();
    r1_input.supports_native_load_balance = true;
    r1_input.supports_native_load_balance_v2 = true;
    r1_input.active_group_id = "team".into();
    r1_input.groups = vec![
        prismray_core::storage::Group {
            id: "team".into(),
            name: "Team LB".into(),
            strategy: "loadbalance".into(),
            load_balance_mode: "round_robin".into(),
            node_ids: vec!["lb1".into(), "lb2".into()],
            ..Default::default()
        },
        prismray_core::storage::Group {
            id: "team-lb".into(),
            name: "Team LB Suffix Selector".into(),
            strategy: "selector".into(),
            selected_node_id: "lb3".into(),
            node_ids: vec!["lb3".into()],
            ..Default::default()
        },
        prismray_core::storage::Group {
            id: "pool".into(),
            name: "Pool Auto".into(),
            strategy: "urltest".into(),
            detour_id: "team".into(),
            node_ids: vec!["lb4".into()],
            ..Default::default()
        },
        prismray_core::storage::Group {
            id: "pool-auto".into(),
            name: "Pool Auto Suffix Selector".into(),
            strategy: "selector".into(),
            selected_node_id: "lb5".into(),
            node_ids: vec!["lb5".into()],
            ..Default::default()
        },
    ];
    let r1_out = singbox::compile(r1_input).expect("R1 + LB detour compile failed");
    let r1_path = tmp_dir.path().join("r1_collision_and_lb_detour.json");
    std::fs::write(&r1_path, &r1_out.raw).unwrap();
    let r1_check = Command::new(&sb)
        .args(["check", "-c", r1_path.to_str().unwrap()])
        .output()
        .expect("execute sing-box check for R1");
    assert!(
        r1_check.status.success(),
        "sing-box check failed for R1 + LB detour:\n{}",
        String::from_utf8_lossy(&r1_check.stderr)
    );
}
