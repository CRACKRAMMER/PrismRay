// SPDX-License-Identifier: MPL-2.0

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { translations, t, normalizeLocale } from "./i18n.ts";
import {
  DEFAULT_APPEARANCE,
  hsvToRgb,
  normalizeAppearance,
  normalizeHexColor,
  pickAccessibleForeground,
  rgbToHex,
  rgbToHsv,
} from "./appearance.ts";
import {
  formatGoDuration,
  joinToHours,
  joinToMilliseconds,
  joinToSeconds,
  parseGoDuration,
  splitHours,
  splitMilliseconds,
  splitSeconds,
} from "./duration.ts";
import { clampColumnWidth } from "./useResizableColumns.ts";
import { classifyQrPayload } from "./qrImport.ts";
import {
  MAX_DECOMPRESSED_SHARE_BYTES,
  ROUTING_SHARE_GZIP_PREFIX,
  decodeRoutingShareInput,
  encodeRoutingShareString,
} from "./routingShare.ts";
import { normalizeThemeMode, resolveColorScheme } from "./theme.ts";
import { isPointOutsideRect, swallowNextClickAfterDismiss } from "./overlayDismiss.ts";
import {
  ALL_PROTOCOLS,
  buildApiUrl,
  buildDisableIpv6Patch,
  buildNodeFilterTabs,
  buildWsUrl,
  computeIPv4RangeCIDRs,
  computeLoadBalancePool,
  formatBytes,
  formatDurationShort,
  formatExpiryDays,
  formatHostPort,
  formatLatency,
  formatListenerPolicySummary,
  formatRate,
  formatSpeedMbps,
  getNodeHealthState,
  getNodeHealthStyles,
  isRoutingProfileEqual,
  isRuleSetReady,
  mergeLogBatch,
  nodeHasInsecureTLS,
  nodeMatchesFilterTab,
  nodeMatchesFilterTabs,
  nodeNeedsXray,
  normalizeLoadBalanceMode,
  resolveConnectionRoute,
  resolveDisableIpv6,
  serializeLoadBalanceShards,
  sortNodesByMetric,
  splitInputLayoutClasses,
} from "./helpers.ts";

describe("v1.0.0 frontend modules", () => {
  it("keeps full i18n key parity between zh-CN and en-US", () => {
    const zhKeys = Object.keys(translations["zh-CN"]).sort();
    const enKeys = Object.keys(translations["en-US"]).sort();
    assert.deepEqual(enKeys, zhKeys);
    assert.equal(normalizeLocale("en"), "en-US");
    assert.equal(normalizeLocale("en-US"), "en-US");
    assert.equal(normalizeLocale("ja-JP"), "en-US");
    assert.equal(normalizeLocale("ko-KR"), "en-US");
    assert.equal(normalizeLocale("fr-FR"), "en-US");
    assert.equal(normalizeLocale(""), "en-US");
    assert.equal(normalizeLocale(undefined), "en-US");
    assert.equal(normalizeLocale("zh"), "zh-CN");
    assert.equal(normalizeLocale("zh-CN"), "zh-CN");
    assert.equal(normalizeLocale("zh-TW"), "zh-CN");
    assert.equal(normalizeLocale("zh-HK"), "zh-CN");
    assert.equal(normalizeLocale("zh-Hans"), "zh-CN");
    assert.equal(normalizeLocale("zh-Hant"), "zh-CN");
    assert.equal(normalizeLocale("zh_TW"), "zh-CN");
    assert.equal(t("en-US", "subs.daysLeft", { days: 7 }), "7d left");
    assert.equal(t("zh-CN", "subs.daysLeft", { days: 7 }), "剩余 7 天");
  });

  it("resolves Light / Dark / System theme overrides accurately", () => {
    assert.equal(normalizeThemeMode("light"), "light");
    assert.equal(normalizeThemeMode("dark"), "dark");
    assert.equal(normalizeThemeMode("system"), "system");
    assert.equal(normalizeThemeMode("other"), "system");
    assert.equal(normalizeThemeMode(null), "system");
    assert.equal(resolveColorScheme("system", true), "dark");
    assert.equal(resolveColorScheme("system", false), "light");
    assert.equal(resolveColorScheme("light", true), "light");
    assert.equal(resolveColorScheme("dark", false), "dark");
  });

  it("identifies all 11 protocols, Xray coprocessor triggers, and Insecure TLS badges", () => {
    assert.equal(ALL_PROTOCOLS.length, 11);
    assert.equal(nodeNeedsXray({ protocol: "vless", network: "xhttp" }), true);
    assert.equal(nodeNeedsXray({ protocol: "vless", network: "splithttp" }), true);
    assert.equal(nodeNeedsXray({ protocol: "vless", mldsa65_verify: "pqv-key" }), true);
    assert.equal(nodeNeedsXray({ protocol: "vless", vless_encryption: "mlkem768x25519plus" }), true);
    assert.equal(nodeNeedsXray({ protocol: "vless", network: "tcp", vless_encryption: "none" }), false);
    assert.equal(nodeNeedsXray({ protocol: "trojan", network: " HTTPUpgrade " }), true);
    for (const protocol of ALL_PROTOCOLS) {
      const supported = ["vmess", "vless", "trojan", "shadowsocks", "socks", "http"].includes(protocol);
      assert.equal(nodeNeedsXray({ protocol, engine_pref: "xray" }), supported);
      assert.equal(nodeNeedsXray({ protocol, network: "splithttp" }), supported);
    }
    assert.equal(nodeNeedsXray({ protocol: "vless", network: "xhttp", engine_pref: "sing-box" }), false);
    assert.equal(nodeNeedsXray({ protocol: "hysteria2", network: "udp" }), false);
    assert.equal(nodeHasInsecureTLS({ allow_insecure: true }), true);
    assert.equal(nodeHasInsecureTLS({ allow_insecure: false }), false);
  });

  it("formats throughput, bytes, expiry countdowns, and API/WS URLs", () => {
    assert.equal(formatBytes(512), "512 B");
    assert.equal(formatBytes(2048), "2.0 KB");
    assert.equal(formatRate(1048576), "1.00 MB/s");
    assert.equal(formatLatency(0), "--");
    assert.equal(formatLatency(-1), "Timeout");
    assert.equal(formatLatency(42), "42 ms");
    assert.equal(formatExpiryDays(0, 1000), null);
    assert.equal(formatExpiryDays(500, 1000), 0);
    assert.equal(formatExpiryDays(1000 + 86400 * 3, 1000), 3);

    assert.equal(buildApiUrl("http://127.0.0.1:2178/api/", "/process/status"), "http://127.0.0.1:2178/api/process/status");
    assert.equal(
      buildWsUrl("http://127.0.0.1:2178/api", "traffic", "abc123"),
      "ws://127.0.0.1:2178/api/traffic?token=abc123",
    );
    assert.equal(
      buildWsUrl("https://proxy.example.com/api", "/logs", ""),
      "wss://proxy.example.com/api/logs",
    );
    assert.equal(formatSpeedMbps(0), "--");
    assert.equal(formatSpeedMbps(5.432), "5.43 Mbps");
    assert.equal(formatSpeedMbps(128.46), "128.5 Mbps");
    const baseMs = Date.parse("2026-11-18T12:00:00Z");
    assert.equal(formatDurationShort("2026-11-18T11:58:15Z", baseMs), "1m 45s");
    assert.equal(formatDurationShort("2026-11-18T10:30:00Z", baseMs), "1h 30m");
  });

  it("resolves connection node, group, and engine and sorts nodes across metrics", () => {
    const sampleNodes = [
      { id: "n1", name: "Tokyo", user_alias: "Tokyo-01", protocol: "vless", network: "tcp", latency: 85, ping_ms: 42, down_speed_mbps: 180, up_speed_mbps: 45 },
      { id: "n2", name: "Singapore", protocol: "vless", network: "xhttp", latency: 40, ping_ms: 28, down_speed_mbps: 95, up_speed_mbps: 60 },
      { id: "n3", name: "Unreachable", protocol: "trojan", latency: -1, ping_ms: 0, down_speed_mbps: 0, up_speed_mbps: 0 },
    ];
    const sampleGroups = [{ id: "g-auto", name: "Auto Fastest" }];

    assert.deepEqual(resolveConnectionRoute(["node-n1", "group-g-auto"], sampleNodes, sampleGroups), {
      outboundKind: "node",
      nodeId: "n1",
      nodeName: "Tokyo-01",
      groupId: "g-auto",
      groupName: "Auto Fastest",
      engine: "sing-box",
    });
    assert.equal(resolveConnectionRoute(["node-n2"], sampleNodes, sampleGroups).engine, "xray");
    assert.equal(resolveConnectionRoute(["direct"], sampleNodes, sampleGroups).engine, "direct");
    assert.equal(resolveConnectionRoute(["block-out"], sampleNodes, sampleGroups).engine, "block");

    assert.deepEqual(
      sortNodesByMetric(sampleNodes, "latency", "asc").map((n) => n.id),
      ["n2", "n1", "n3"],
    );
    assert.deepEqual(
      sortNodesByMetric(sampleNodes, "down", "desc").map((n) => n.id),
      ["n1", "n2", "n3"],
    );
    assert.deepEqual(
      sortNodesByMetric(sampleNodes, "ping", "asc").map((n) => n.id),
      ["n2", "n1", "n3"],
    );
  });

  it("builds shared node filter tabs and detects routing profile dirty state accurately", () => {
    const sampleNodes = [
      { id: "n1", name: "JP", sub_id: "sub1", favorite: true, tags: ["Streaming", "AI"] },
      { id: "n2", name: "Manual", favorite: false, group: "Gaming" },
    ];
    const tabs = buildNodeFilterTabs(sampleNodes, [{ id: "sub1", name: "Provider A" }], ["Streaming", "Work"], {
      all: "All",
      manual: "Manual",
      favorites: "Fav",
    });
    assert.deepEqual(
      tabs.map((t) => [t.id, t.count]),
      [
        ["all", 2],
        ["manual", 1],
        ["favorites", 1],
        ["sub:sub1", 1],
        ["utag:Streaming", 1],
        ["utag:Work", 0],
        ["utag:AI", 1],
        ["utag:Gaming", 1],
      ],
    );
    assert.equal(nodeMatchesFilterTab(sampleNodes[0], "utag:Streaming"), true);
    assert.equal(nodeMatchesFilterTab(sampleNodes[1], "utag:Gaming"), true);
    assert.equal(nodeMatchesFilterTab(sampleNodes[1], "sub:sub1"), false);

    const baseProfile = {
      mode: "rule",
      block_ads: true,
      bypass_lan: true,
      bypass_cn: true,
      local_dns: "223.5.5.5",
      remote_dns: "https://dns.google/dns-query",
      domain_strategy: "prefer_ipv4",
      hijack_dns: true,
      fake_ip: false,
      fake_ip_filter: [],
      kill_switch: true,
      webrtc_mode: "block" as const,
      per_app_mode: "all",
      per_app_packages: [],
      custom_rules: [
        { id: "r1", name: "Rule 1", enabled: true, domain_suffix: ["a.com"], outbound: "direct" },
        { id: "r2", name: "Rule 2", enabled: true, domain_suffix: ["b.com"], outbound: "proxy" },
      ],
    };
    // Whitespace / omitted defaults keep profiles equal
    assert.equal(
      isRoutingProfileEqual(baseProfile, {
        ...baseProfile,
        hijack_dns: undefined,
        kill_switch: undefined,
        local_dns: " 223.5.5.5 ",
      }),
      true,
    );
    // Toggling field, custom rules master switch, or reordering rules marks dirty
    assert.equal(isRoutingProfileEqual(baseProfile, { ...baseProfile, bypass_cn: false }), false);
    assert.equal(isRoutingProfileEqual(baseProfile, { ...baseProfile, custom_rules_enabled: false }), false);
    assert.equal(isRoutingProfileEqual(baseProfile, { ...baseProfile, custom_rules_enabled: true }), true);
    assert.equal(
      isRoutingProfileEqual(baseProfile, {
        ...baseProfile,
        custom_rules: [baseProfile.custom_rules[1], baseProfile.custom_rules[0]],
      }),
      false,
    );
    // New rule strategy, blacklist, anti-nesting, outage policy, pre-resolve IPv4, and WebRTC P2P fields
    assert.equal(isRoutingProfileEqual(baseProfile, { ...baseProfile, rule_strategy: "whitelist", outage_policy: "kill_switch" }), true);
    assert.equal(isRoutingProfileEqual(baseProfile, { ...baseProfile, rule_strategy: "blacklist" }), false);
    assert.equal(
      isRoutingProfileEqual(
        { ...baseProfile, rule_strategy: "blacklist", blacklist_rule_set: "not_cn" },
        { ...baseProfile, rule_strategy: "blacklist", blacklist_rule_set: "gfw" },
      ),
      false,
    );
    assert.equal(isRoutingProfileEqual(baseProfile, { ...baseProfile, bypass_proxy_nodes: true }), false);
    assert.equal(
      isRoutingProfileEqual(
        { ...baseProfile, bypass_proxy_nodes: true, bypass_proxy_nodes_auto_reload: false },
        { ...baseProfile, bypass_proxy_nodes: true, bypass_proxy_nodes_auto_reload: true },
      ),
      false,
    );
    assert.equal(
      isRoutingProfileEqual(
        { ...baseProfile, bypass_proxy_nodes: false, bypass_proxy_nodes_auto_reload: true },
        { ...baseProfile, bypass_proxy_nodes: false, bypass_proxy_nodes_auto_reload: false },
      ),
      true,
    );
    assert.equal(isRoutingProfileEqual(baseProfile, { ...baseProfile, pre_resolve_ipv4: true }), false);
    assert.equal(isRoutingProfileEqual(baseProfile, { ...baseProfile, outage_policy: "direct_fallback" }), false);
    assert.equal(isRoutingProfileEqual(baseProfile, { ...baseProfile, webrtc_exempt_p2p: true }), false);
    // Disabling hijack_dns forces fake_ip=false in equality normalization
    assert.equal(
      isRoutingProfileEqual(
        { ...baseProfile, hijack_dns: false, fake_ip: true },
        { ...baseProfile, hijack_dns: false, fake_ip: false },
      ),
      true,
    );
  });

  it("encodes and decodes RoutingProfile QR share strings (gzip + raw JSON)", async () => {
    const sample = {
      mode: "rule" as const,
      block_ads: true,
      bypass_lan: true,
      bypass_cn: true,
      local_dns: "223.5.5.5",
      remote_dns: "https://dns.google/dns-query",
      custom_rules_enabled: false,
      custom_rules: [
        {
          id: "r-google",
          name: "Google",
          enabled: true,
          domain_suffix: ["google.com", "youtube.com", "googleapis.com"],
          outbound: "proxy",
        },
      ],
    };
    const encoded = await encodeRoutingShareString(sample);
    assert.ok(encoded.startsWith(ROUTING_SHARE_GZIP_PREFIX) || encoded.startsWith("prismray-route://v1-plain/"));
    const decoded = await decodeRoutingShareInput(encoded);
    assert.equal(decoded.mode, "rule");
    assert.equal(decoded.local_dns, "223.5.5.5");
    assert.equal(decoded.custom_rules_enabled, false);
    assert.equal(decoded.custom_rules.length, 1);
    assert.deepEqual(decoded.custom_rules[0].domain_suffix, ["google.com", "youtube.com", "googleapis.com"]);

    // Also accepts standalone JSON and v4 backup wrapper containing routing_profile
    const fromWrapped = await decodeRoutingShareInput(JSON.stringify({ version: 4, routing_profile: sample }));
    assert.equal(fromWrapped.custom_rules.length, 1);
  });

  it("appearance hex normalization, WCAG foreground picking & clamping", () => {
    assert.equal(normalizeHexColor("#ABC"), "#aabbcc");
    assert.equal(normalizeHexColor("#10B981"), "#10b981");
    assert.equal(normalizeHexColor("not-a-hex"), "");

    // Dark indigo prefers white text; bright yellow prefers dark slate text
    assert.equal(pickAccessibleForeground("#4f46e5"), "#ffffff");
    assert.equal(pickAccessibleForeground("#facc15"), "#0f172a");

    const norm = normalizeAppearance({
      accentHex: "#0ea5e9",
      bgPreset: "aurora",
      bgBlur: 99,
      glassBlur: 50,
      bgDim: -5,
      cardOpacity: 10,
    });
    assert.equal(norm.bgBlur, 24);
    assert.equal(norm.glassBlur, 32);
    assert.equal(norm.bgDim, 0);
    assert.equal(norm.cardOpacity, 20);

    const fallback = normalizeAppearance({ bgPreset: "unknown" as typeof DEFAULT_APPEARANCE.bgPreset });
    assert.equal(fallback.bgPreset, "none");

    // HSV <-> RGB round-trip accuracy for circular color wheel
    const hsv = rgbToHsv(5, 150, 105);
    const back = hsvToRgb(hsv.h, hsv.s, hsv.v);
    assert.equal(rgbToHex(back.r, back.g, back.b), "#059669");
  });

  it("duration parsing, formatting & lossless unit conversions", () => {
    assert.deepEqual(parseGoDuration("5m"), { value: 5, unit: "m" });
    assert.deepEqual(parseGoDuration("500ms"), { value: 500, unit: "ms" });
    assert.deepEqual(parseGoDuration("24h"), { value: 1, unit: "d" });
    assert.equal(formatGoDuration(1, "d"), "24h");
    assert.equal(formatGoDuration(30, "s"), "30s");

    assert.deepEqual(splitMilliseconds(1000, ["ms", "s", "m"]), { value: 1, unit: "s" });
    assert.equal(joinToMilliseconds(2, "s"), 2000);
    assert.deepEqual(splitSeconds(180, ["s", "m", "h", "d"]), { value: 3, unit: "m" });
    assert.equal(joinToSeconds(2, "h"), 7200);
    assert.deepEqual(splitHours(48, ["h", "d"]), { value: 2, unit: "d" });
    assert.equal(joinToHours(3, "d"), 72);
  });

  it("resizable column width clamping respects bounds", () => {
    const spec = { defaultWidth: 160, minWidth: 80, maxWidth: 400 };
    assert.equal(clampColumnWidth(40, spec), 80);
    assert.equal(clampColumnWidth(245.6, spec), 246);
    assert.equal(clampColumnWidth(900, spec), 400);
  });

  it("classifies QR payloads between node links and subscription URLs", () => {
    const vless = classifyQrPayload("vless://uuid@example.com:443?security=reality#Node1");
    assert.equal(vless.kind, "nodes");
    assert.equal(vless.allowSwitch, false);

    const sub = classifyQrPayload("https://sub.example.com/api/v1/client/subscribe?token=abc#My%20Airport");
    assert.equal(sub.kind, "subscription");
    assert.equal(sub.suggestedName, "My Airport");
    assert.equal(sub.allowSwitch, true);

    const httpProxy = classifyQrPayload("http://user:pass@proxy.example.com:8080");
    assert.equal(httpProxy.kind, "nodes");
    assert.equal(httpProxy.allowSwitch, true);

    const multiLine = classifyQrPayload("vmess://abc\nss://def");
    assert.equal(multiLine.kind, "nodes");
  });

  it("classifies 4-state node health with default 800ms and custom thresholds", () => {
    assert.equal(getNodeHealthState(undefined), "untested");
    assert.equal(getNodeHealthState(null), "untested");
    assert.equal(getNodeHealthState(0), "untested");
    assert.equal(getNodeHealthState(-1), "unavailable");
    assert.equal(getNodeHealthState(120), "ok");
    assert.equal(getNodeHealthState(799), "ok");
    assert.equal(getNodeHealthState(800), "high");
    assert.equal(getNodeHealthState(1450), "high");

    // Custom threshold (e.g. 500ms)
    assert.equal(getNodeHealthState(499, 500), "ok");
    assert.equal(getNodeHealthState(500, 500), "high");

    // Color mappings for all 4 states
    assert.match(getNodeHealthStyles("unavailable").dotClass, /red/);
    assert.match(getNodeHealthStyles("high").dotClass, /amber/);
    assert.match(getNodeHealthStyles("ok").dotClass, /emerald/);
    assert.match(getNodeHealthStyles("untested").dotClass, /muted/);
  });

  it("matches built-in .srs rule sets by tag even when id uses builtin-* prefix", () => {
    const specs = [
      { id: "builtin-geosite-ads", tag: "geosite-category-ads-all", synced: true, enabled: true },
      { id: "builtin-geosite-cn", tag: "geosite-cn", synced: true, enabled: true },
      { id: "builtin-geoip-cn", tag: "geoip-cn", synced: false, enabled: true },
    ];
    assert.equal(isRuleSetReady(specs, "geosite-category-ads-all"), true);
    assert.equal(isRuleSetReady(specs, "geosite-cn"), true);
    assert.equal(isRuleSetReady(specs, "geoip-cn"), false);
    assert.equal(
      isRuleSetReady(
        [{ id: "builtin-geosite-ads", tag: "geosite-category-ads-all", synced: true, enabled: false }],
        "geosite-category-ads-all",
      ),
      false,
    );
  });

  it("supports multi-select node tab filtering and protects builtin & subscription tabs from deletion", () => {
    const nodes = [
      { id: "n1", name: "SubA-1", sub_id: "sub-a", tags: ["Game"] },
      { id: "n2", name: "Manual-1", favorite: true, tags: ["AI"] },
      { id: "n3", name: "SubB-1", sub_id: "sub-b" },
    ];
    const subs = [
      { id: "sub-a", name: "Airport A" },
      { id: "sub-b", name: "Airport B" },
    ];
    const tabs = buildNodeFilterTabs(nodes, subs, ["Game", "AI"], {
      all: "All",
      manual: "Manual",
      favorites: "Favorites",
    });

    const byId = new Map(tabs.map((tab) => [tab.id, tab]));
    assert.equal(byId.get("all")?.deletable, false);
    assert.equal(byId.get("manual")?.deletable, false);
    assert.equal(byId.get("favorites")?.deletable, false);
    assert.equal(byId.get("sub:sub-a")?.kind, "subscription");
    assert.equal(byId.get("sub:sub-a")?.deletable, false);
    assert.equal(byId.get("utag:Game")?.kind, "custom");
    assert.equal(byId.get("utag:Game")?.deletable, true);

    // Multi-select union filtering
    assert.equal(nodeMatchesFilterTabs(nodes[0], []), true);
    assert.equal(nodeMatchesFilterTabs(nodes[0], ["sub:sub-a", "utag:AI"]), true);
    assert.equal(nodeMatchesFilterTabs(nodes[1], ["sub:sub-a", "utag:AI"]), true);
    assert.equal(nodeMatchesFilterTabs(nodes[2], ["sub:sub-a", "utag:AI"]), false);
  });

  it("resolves connection routes identically with O(1) lookup Maps", () => {
    const sampleNodes = [
      { id: "n-sb", name: "Tokyo", protocol: "vless", network: "tcp" },
      { id: "n-xr", name: "US XHTTP", user_alias: "US Fast", protocol: "vless", network: "xhttp" },
    ];
    const sampleGroups = [{ id: "g-auto", name: "Auto Pool" }];
    const nodeMap = new Map(sampleNodes.map((n) => [n.id, n]));
    const groupMap = new Map(sampleGroups.map((g) => [g.id, g]));

    const viaScan = resolveConnectionRoute(["node-n-xr", "group-g-auto"], sampleNodes, sampleGroups);
    const viaMap = resolveConnectionRoute(["node-n-xr", "group-g-auto"], sampleNodes, sampleGroups, nodeMap, groupMap);
    assert.deepEqual(viaMap, viaScan);
    assert.equal(viaMap.nodeName, "US Fast");
    assert.equal(viaMap.groupName, "Auto Pool");
    assert.equal(viaMap.engine, "xray");

    assert.equal(resolveConnectionRoute(["direct"], sampleNodes, sampleGroups, nodeMap, groupMap).outboundKind, "direct");
    assert.equal(resolveConnectionRoute(["block-out"], sampleNodes, sampleGroups, nodeMap, groupMap).outboundKind, "block");
  });

  it("rejects oversized routing share gzip payloads exceeding 2 MiB limit", async () => {
    const oversized = new Uint8Array(MAX_DECOMPRESSED_SHARE_BYTES + 4096);
    oversized.fill(0x20);
    const cs = new CompressionStream("gzip");
    const writer = cs.writable.getWriter();
    const writePromise = (async () => {
      await writer.write(oversized);
      await writer.close();
    })();
    const compressedBuf = await new Response(cs.readable).arrayBuffer();
    await writePromise;
    const bytes = new Uint8Array(compressedBuf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    const b64url = btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    await assert.rejects(
      decodeRoutingShareInput(ROUTING_SHARE_GZIP_PREFIX + b64url),
      /safety limit/i,
    );
  });

  it("formats IPv4/IPv6 host:port cleanly and decomposes .1-.99 bypass range into exact CIDRs", () => {
    assert.equal(formatHostPort("192.168.8.1", 10808), "192.168.8.1:10808");
    assert.equal(formatHostPort("::1", 10808), "[::1]:10808");
    assert.equal(formatHostPort("[fd00::1]", 2178), "[fd00::1]:2178");
    assert.equal(formatHostPort("", 0), "127.0.0.1:10808");

    assert.deepEqual(computeIPv4RangeCIDRs("192.168.8.1", "192.168.8.99", "192.168.8.0/24"), [
      "192.168.8.0/26",
      "192.168.8.64/27",
      "192.168.8.96/30",
    ]);
    assert.deepEqual(computeIPv4RangeCIDRs("192.168.8.10", "192.168.8.10", "192.168.8.0/24"), ["192.168.8.10/32"]);
    assert.deepEqual(computeIPv4RangeCIDRs("192.168.8.100", "192.168.8.50", "192.168.8.0/24"), []);
  });

  it("formats per-listener independent routing policy summaries in zh-CN and en-US", () => {
    assert.equal(formatListenerPolicySummary({}, "zh-CN"), null);
    assert.equal(formatListenerPolicySummary({ routing_policy: { mode: "" } }, "en-US"), null);
    assert.equal(formatListenerPolicySummary({ routing_policy: { mode: "inherit" } }, "zh-CN"), "继承全局策略");
    assert.equal(formatListenerPolicySummary({ routing_policy: { mode: "global" } }, "en-US"), "Global Proxy");
    assert.equal(formatListenerPolicySummary({ routing_policy: { mode: "direct" } }, "zh-CN"), "独立全直连");
    assert.equal(
      formatListenerPolicySummary(
        {
          routing_policy: {
            mode: "rule",
            rule_strategy: "blacklist",
            blacklist_rule_set: "gfw",
            block_ads: true,
            custom_rules_mode: "override",
            custom_rules: [{ enabled: true }, { enabled: false }, { enabled: true }],
          },
        },
        "zh-CN",
      ),
      "黑名单(GFW) · 去广告 · 2条规则",
    );
    assert.equal(
      formatListenerPolicySummary(
        {
          routing_policy: {
            mode: "rule",
            rule_strategy: "whitelist",
            custom_rules_mode: "off",
          },
        },
        "en-US",
      ),
      "Bypass CN · No Custom",
    );
  });

  it("detects outside-rect coordinates and swallows only the single trailing click after overlay dismiss", () => {
    const rect = { left: 100, right: 300, top: 200, bottom: 500 };
    assert.equal(isPointOutsideRect(200, 350, rect), false);
    assert.equal(isPointOutsideRect(100, 200, rect), false);
    assert.equal(isPointOutsideRect(99, 350, rect), true);
    assert.equal(isPointOutsideRect(200, 150, rect), true);
    assert.equal(isPointOutsideRect(320, 400, rect), true);

    // Mock window event target for swallowNextClickAfterDismiss
    const listeners = new Set<EventListener>();
    let clearedTimer = false;
    const fakeWin = {
      addEventListener: (_type: string, fn: EventListener) => {
        listeners.add(fn);
      },
      removeEventListener: (_type: string, fn: EventListener) => {
        listeners.delete(fn);
      },
      setTimeout: (() => 42) as unknown as Window["setTimeout"],
      clearTimeout: () => {
        clearedTimer = true;
      },
    };

    swallowNextClickAfterDismiss(120, 80, 450, fakeWin);
    assert.equal(listeners.size, 1);

    // Far-away click does NOT get swallowed prematurely
    let farPrevented = false;
    const farEv = {
      clientX: 400,
      clientY: 400,
      preventDefault: () => {
        farPrevented = true;
      },
      stopPropagation: () => {},
      stopImmediatePropagation: () => {},
    } as unknown as Event;
    for (const fn of [...listeners]) fn(farEv);
    assert.equal(farPrevented, false);
    assert.equal(listeners.size, 1);

    // Trailing ghost click near backdrop tap IS swallowed and immediately self-cleans
    let prevented = false;
    let stopped = false;
    let immediateStopped = false;
    const ghostEv = {
      clientX: 124,
      clientY: 78,
      preventDefault: () => {
        prevented = true;
      },
      stopPropagation: () => {
        stopped = true;
      },
      stopImmediatePropagation: () => {
        immediateStopped = true;
      },
    } as unknown as Event;
    for (const fn of [...listeners]) fn(ghostEv);
    assert.equal(prevented, true);
    assert.equal(stopped, true);
    assert.equal(immediateStopped, true);
    assert.equal(listeners.size, 0);
    assert.equal(clearedTimer, true);
  });

  it("splits Input wrapper layout classes from inner input classes cleanly", () => {
    assert.deepEqual(splitInputLayoutClasses(undefined), {
      wrapperClass: "w-full",
      inputClass: "",
    });
    assert.deepEqual(splitInputLayoutClasses("pl-8"), {
      wrapperClass: "w-full",
      inputClass: "pl-8",
    });
    assert.deepEqual(splitInputLayoutClasses("h-8 flex-1 text-xs"), {
      wrapperClass: "flex-1",
      inputClass: "h-8 text-xs",
    });
    assert.deepEqual(splitInputLayoutClasses("h-8 min-h-0 min-w-0 flex-1 sm:max-w-52 text-xs"), {
      wrapperClass: "min-w-0 flex-1 sm:max-w-52",
      inputClass: "h-8 min-h-0 text-xs",
    });
    assert.deepEqual(splitInputLayoutClasses("w-36 font-mono text-xs"), {
      wrapperClass: "w-36",
      inputClass: "font-mono text-xs",
    });
    assert.deepEqual(splitInputLayoutClasses("font-mono text-xs sm:flex-1"), {
      wrapperClass: "w-full sm:flex-1",
      inputClass: "font-mono text-xs",
    });
  });

  it("serializes unified LB node counts, computes Top-N pools, and flags legacy fallback", () => {
    assert.equal(normalizeLoadBalanceMode("", "round_robin"), "round_robin");
    assert.equal(normalizeLoadBalanceMode("RANDOM"), "random");
    assert.equal(normalizeLoadBalanceMode("domain_hash"), "domain_hash");

    // Empty / 0 / negative serialize to 0 (all healthy nodes) across all 3 modes
    for (const mode of ["round_robin", "random", "domain_hash"] as const) {
      assert.equal(serializeLoadBalanceShards("", mode, true), 0);
      assert.equal(serializeLoadBalanceShards("0", mode, true), 0);
      assert.equal(serializeLoadBalanceShards("-3", mode, true), 0);
      assert.equal(serializeLoadBalanceShards("300", mode, true), 256);
      assert.equal(serializeLoadBalanceShards("5", mode, true), 5);
    }
    // Legacy core caps domain_hash at 36 shards
    assert.equal(serializeLoadBalanceShards("64", "domain_hash", false), 36);
    assert.equal(serializeLoadBalanceShards("64", "round_robin", false), 64);

    const nodeMap = new Map([
      ["n-slow", { id: "n-slow", name: "Slow", latency: 210 }],
      ["n-dead", { id: "n-dead", name: "Dead", latency: -1 }],
      ["n-fast", { id: "n-fast", name: "Fast", latency: 45 }],
      ["n-mid", { id: "n-mid", name: "Mid", latency: 110 }],
      ["n-new", { id: "n-new", name: "Untested", latency: 0 }],
    ]);
    const memberIds = ["n-slow", "n-dead", "n-fast", "n-mid", "n-new"];

    // 0 -> all healthy nodes ordered by positive latency ascending, untested last, dead excluded
    const allPool = computeLoadBalancePool(memberIds, nodeMap, 0, "round_robin", true, true);
    assert.deepEqual(allPool.activeIds, ["n-fast", "n-mid", "n-slow", "n-new"]);
    assert.deepEqual(allPool.reserveIds, []);
    assert.equal(allPool.limitedTopN, false);
    assert.equal(allPool.degradedLegacy, false);

    // Top-2 -> fastest 2 active, remaining 2 healthy in reserve
    const top2 = computeLoadBalancePool(memberIds, nodeMap, 2, "domain_hash", true, true);
    assert.deepEqual(top2.activeIds, ["n-fast", "n-mid"]);
    assert.deepEqual(top2.reserveIds, ["n-slow", "n-new"]);
    assert.equal(top2.activeRankMap.get("n-fast"), 1);
    assert.equal(top2.activeRankMap.get("n-mid"), 2);
    assert.equal(top2.reserveRankMap.get("n-slow"), 3);
    assert.equal(top2.reserveRankMap.get("n-new"), 4);
    assert.equal(top2.limitedTopN, true);
    assert.equal(top2.degradedLegacy, false);

    // Legacy v1 kernel (no load-balance-v2) marks domain_hash degraded
    const legacyHash = computeLoadBalancePool(memberIds, nodeMap, 0, "domain_hash", true, false);
    assert.equal(legacyHash.degradedLegacy, true);
  });

  it("aligns IPv6 disable resolution and toggle patch semantics across views", () => {
    assert.equal(resolveDisableIpv6({ domain_strategy: "prefer_ipv4" }), true);
    assert.equal(resolveDisableIpv6({ domain_strategy: "prefer_ipv6" }), false);
    assert.equal(resolveDisableIpv6({ disable_ipv6: false, domain_strategy: "prefer_ipv4" }), false);
    assert.deepEqual(buildDisableIpv6Patch(true, "prefer_ipv6"), {
      disable_ipv6: true,
      domain_strategy: "prefer_ipv4",
    });
    assert.deepEqual(buildDisableIpv6Patch(true, "ipv4_only"), {
      disable_ipv6: true,
      domain_strategy: "ipv4_only",
    });
    assert.deepEqual(buildDisableIpv6Patch(false, "ipv4_only"), {
      disable_ipv6: false,
      domain_strategy: "prefer_ipv6",
    });
    assert.deepEqual(buildDisableIpv6Patch(false, "as_is"), {
      disable_ipv6: false,
      domain_strategy: "as_is",
    });
  });

  it("resets log ring buffer cleanly when backend restarts and seq rolls back", () => {
    const before = [
      { seq: 1, timestamp: "10:00:01", message: "old boot 1" },
      { seq: 2, timestamp: "10:00:02", message: "old boot 2" },
    ];
    // Replaying identical entries from the same process does not duplicate or reset
    const sameReplay = mergeLogBatch(before, [
      { seq: 1, timestamp: "10:00:01", message: "old boot 1" },
      { seq: 3, timestamp: "10:00:03", message: "old boot 3" },
    ]);
    assert.deepEqual(
      sameReplay.map((e) => e.seq),
      [1, 2, 3],
    );

    // Restarted backend emits seq=1 with a new timestamp/message -> buffer resets cleanly
    const afterRestart = mergeLogBatch(sameReplay, [
      { seq: 1, timestamp: "10:05:00", message: "new boot 1" },
      { seq: 2, timestamp: "10:05:01", message: "new boot 2" },
    ]);
    assert.deepEqual(afterRestart, [
      { seq: 1, timestamp: "10:05:00", message: "new boot 1" },
      { seq: 2, timestamp: "10:05:01", message: "new boot 2" },
    ]);

    // Rollback below oldest retained seq (after previous buffer truncated to 500..999)
    const truncatedPrev = [
      { seq: 500, timestamp: "10:01:00", message: "msg 500" },
      { seq: 501, timestamp: "10:01:01", message: "msg 501" },
    ];
    const rolledBack = mergeLogBatch(truncatedPrev, [{ seq: 1, timestamp: "10:10:00", message: "fresh 1" }]);
    assert.deepEqual(rolledBack, [{ seq: 1, timestamp: "10:10:00", message: "fresh 1" }]);
  });

  it("distinguishes live native LB pool snapshots from latency estimates and resolves prismray internal chains", () => {
    const nodeMap = new Map([
      ["n1", { id: "n1", name: "N1", latency: 30 }],
      ["n2", { id: "n2", name: "N2", latency: 40 }],
      ["n3", { id: "n3", name: "N3", latency: 20 }],
    ]);
    const estimated = computeLoadBalancePool(["n1", "n2", "n3"], nodeMap, 2, "round_robin", true, true, undefined);
    assert.equal(estimated.source, "estimated");
    assert.deepEqual(estimated.activeIds, ["n3", "n1"]);
    assert.deepEqual(estimated.reserveIds, ["n2"]);

    const live = computeLoadBalancePool(["n1", "n2", "n3"], nodeMap, 2, "round_robin", true, true, {
      strategy: "round_robin",
      max_nodes: 1,
      active: ["n2"],
      reserve: ["n1", "n2", "n3"],
      cooled: [],
      failed: ["n3"],
    });
    assert.equal(live.source, "live");
    assert.deepEqual(live.activeIds, ["n2"]);
    assert.deepEqual(live.reserveIds, ["n1"]);
    assert.equal(live.healthyCount, 2);
    assert.equal(live.failedSet.has("n3"), true);

    // Partial/stale live snapshot falls back cleanly to estimated pool instead of showing "All 0"
    const staleLive = computeLoadBalancePool(["n1", "n2"], nodeMap, 0, "round_robin", true, true, {
      strategy: "unknown_mode",
      active: ["deleted-node"],
    });
    assert.equal(staleLive.source, "estimated");
    assert.equal(staleLive.mode, "round_robin");
    assert.deepEqual(staleLive.activeIds, ["n1", "n2"]);

    // All-failed live snapshot stays "live" with 0 active and failedSet populated
    const allFailedLive = computeLoadBalancePool(["n1", "n2"], nodeMap, 0, "round_robin", true, true, {
      strategy: " ",
      active: [],
      reserve: [],
      failed: ["n1", "n2"],
    });
    assert.equal(allFailedLive.source, "live");
    assert.equal(allFailedLive.mode, "round_robin");
    assert.equal(allFailedLive.activeCount, 0);
    assert.equal(allFailedLive.failedSet.size, 2);

    // Legacy !nativeV2 domain_hash ignores stale live snapshot
    const legacyFallback = computeLoadBalancePool(["n1", "n2"], nodeMap, 2, "domain_hash", true, false, {
      strategy: "round_robin",
      active: ["n2"],
    });
    assert.equal(legacyFallback.degradedLegacy, true);
    assert.equal(legacyFallback.source, "estimated");

    const groups = [
      { id: "team", name: "Team LB" },
      { id: "team-lb", name: "Team Selector" },
      { id: "g-lb", name: "Legacy LB" },
    ];
    const nodes = [{ id: "n1", name: "Node One", protocol: "trojan" }];

    // Real sing-box native LB connection has no node-* tag in chains
    const nativeLbRoute = resolveConnectionRoute(["prismray-lb-team", "group-team", "proxy"], nodes, groups);
    assert.equal(nativeLbRoute.outboundKind, "proxy");
    assert.equal(nativeLbRoute.groupId, "team");
    assert.equal(nativeLbRoute.groupName, "Team LB");
    assert.equal(nativeLbRoute.nodeName, "Team LB");

    // Legacy shard chain recovers groupId from prismray-shard-<idx>-<id>
    const shardRoute = resolveConnectionRoute(["node-n1", "prismray-shard-0-g-lb"], nodes, groups);
    assert.equal(shardRoute.outboundKind, "node");
    assert.equal(shardRoute.nodeId, "n1");
    assert.equal(shardRoute.groupId, "g-lb");
    assert.equal(shardRoute.groupName, "Legacy LB");

    // Relayed node & colliding group ID ending in -lb resolve without ambiguity
    const relayedRoute = resolveConnectionRoute(["node-n1--via-team", "group-team-lb--via-team", "proxy"], nodes, groups);
    assert.equal(relayedRoute.nodeId, "n1");
    assert.equal(relayedRoute.nodeName, "Node One");
    assert.equal(relayedRoute.groupId, "team-lb");
    assert.equal(relayedRoute.groupName, "Team Selector");

    const customNodes = [...nodes, { id: "n1--via-city", name: "City", protocol: "trojan" }];
    const customGroups = [...groups, { id: "team--via-city", name: "City LB" }];
    const custom = resolveConnectionRoute(
      ["node-n1--via-city", "prismray-lb-team--via-city"], customNodes, customGroups,
    );
    assert.equal(custom.nodeName, "City");
    assert.equal(custom.groupName, "City LB");
    const scoped = resolveConnectionRoute(
      ["node-n1--via-city--via-team--via-city", "group-team--via-city"],
      customNodes, customGroups,
      new Map(customNodes.map((n) => [n.id, n])),
      new Map(customGroups.map((g) => [g.id, g])),
    );
    assert.equal(scoped.nodeId, "n1--via-city");
    assert.equal(scoped.groupId, "team--via-city");

    const compoundGroups = [...groups, { id: "city--via-team", name: "Compound" }];
    for (const suffix of ["", "-a9e8d7c6", "-a9e8d7c6-1"]) {
      const route = resolveConnectionRoute(
        [`node-n1--via-city--via-team${suffix}`, "group-city--via-team", "proxy"],
        customNodes, compoundGroups,
      );
      assert.equal(route.nodeId, "n1");
      assert.equal(route.groupId, "city--via-team");
    }

    // Deleted relayed node falls back to clean nodeId rather than raw node-x--via-team
    const deletedNodeRoute = resolveConnectionRoute(["node-gone--via-team", "prismray-auto-team"], nodes, groups);
    assert.equal(deletedNodeRoute.nodeId, "gone");
    assert.equal(deletedNodeRoute.nodeName, "gone");
    assert.equal(deletedNodeRoute.groupId, "team");
  });
});
