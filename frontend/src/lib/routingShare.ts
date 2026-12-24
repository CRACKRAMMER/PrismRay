// SPDX-License-Identifier: MPL-2.0

import type { RoutingProfile } from "./api.ts";

export const ROUTING_SHARE_GZIP_PREFIX = "prismray-route://v1/";
export const ROUTING_SHARE_PLAIN_PREFIX = "prismray-route://v1-plain/";
export const QR_MAX_SAFE_CHARS = 2900;
export const MAX_DECOMPRESSED_SHARE_BYTES = 2 * 1024 * 1024;

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlToBytes(input: string): Uint8Array {
  const b64 = input.replace(/-/g, "+").replace(/_/g, "/");
  const pad = b64.length % 4 === 0 ? "" : "=".repeat(4 - (b64.length % 4));
  const binary = atob(b64 + pad);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

async function gzipBytes(data: Uint8Array): Promise<Uint8Array | null> {
  if (typeof CompressionStream === "undefined") return null;
  try {
    const cs = new CompressionStream("gzip");
    const outPromise = new Response(cs.readable).arrayBuffer();
    const writer = cs.writable.getWriter();
    await writer.write(new Uint8Array(data));
    await writer.close();
    const buf = await outPromise;
    return new Uint8Array(buf);
  } catch {
    return null;
  }
}

async function gunzipBytes(data: Uint8Array, maxBytes = MAX_DECOMPRESSED_SHARE_BYTES): Promise<Uint8Array> {
  if (typeof DecompressionStream === "undefined") {
    throw new Error("DecompressionStream is unavailable in this runtime");
  }
  const ds = new DecompressionStream("gzip");
  const writer = ds.writable.getWriter();
  const writePromise = (async () => {
    await writer.write(new Uint8Array(data));
    await writer.close();
  })();

  const reader = ds.readable.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new Error(`Routing share payload exceeds ${maxBytes} byte safety limit`);
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
    await writePromise.catch(() => {});
  }

  const out = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

/**
 * Compactly encodes a RoutingProfile into a QR-friendly share string using gzip + base64url.
 */
export async function encodeRoutingShareString(profile: RoutingProfile): Promise<string> {
  const jsonText = JSON.stringify(profile);
  const rawBytes = new TextEncoder().encode(jsonText);
  const compressed = await gzipBytes(rawBytes);
  if (compressed && compressed.length < rawBytes.length) {
    return ROUTING_SHARE_GZIP_PREFIX + bytesToBase64Url(compressed);
  }
  return ROUTING_SHARE_PLAIN_PREFIX + bytesToBase64Url(rawBytes);
}

function sanitizeStringList(val: unknown): string[] {
  if (!Array.isArray(val)) return [];
  return val.filter((item): item is string => typeof item === "string").map((s) => s.trim()).filter(Boolean);
}

function sanitizeNumberList(val: unknown): number[] {
  if (!Array.isArray(val)) return [];
  return val
    .map((item) => (typeof item === "number" ? item : typeof item === "string" ? Number.parseInt(item, 10) : NaN))
    .filter((n) => Number.isFinite(n) && n > 0 && n <= 65535);
}

function sanitizeRoutingRule(raw: unknown, idx: number): RoutingProfile["custom_rules"][number] | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  const rule: RoutingProfile["custom_rules"][number] = {
    id: typeof r.id === "string" && r.id.trim() ? r.id.trim() : `imported-rule-${idx + 1}`,
    name: typeof r.name === "string" ? r.name.trim() : "",
    enabled: typeof r.enabled === "boolean" ? r.enabled : true,
    outbound: typeof r.outbound === "string" && r.outbound.trim() ? r.outbound.trim() : "proxy",
  };
  const strFields = [
    "domains",
    "domain_suffix",
    "domain_keyword",
    "domain_regex",
    "ip_cidr",
    "source_ip_cidr",
    "rule_set",
    "network",
    "port_range",
    "process_name",
    "process_path",
    "package_name",
    "protocol",
    "inbound",
  ] as const;
  for (const field of strFields) {
    const cleaned = sanitizeStringList(r[field]);
    if (cleaned.length > 0) {
      rule[field] = cleaned;
    }
  }
  const ports = sanitizeNumberList(r.port);
  if (ports.length > 0) rule.port = ports;
  const sourcePorts = sanitizeNumberList(r.source_port);
  if (sourcePorts.length > 0) rule.source_port = sourcePorts;
  if (typeof r.ip_is_private === "boolean" && r.ip_is_private) rule.ip_is_private = true;
  if (typeof r.invert === "boolean" && r.invert) rule.invert = true;
  return rule;
}

function extractRoutingProfile(parsed: unknown): RoutingProfile {
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Invalid routing profile JSON object");
  }
  const obj = parsed as Record<string, unknown>;
  const candidate =
    obj.routing_profile && typeof obj.routing_profile === "object" && !Array.isArray(obj.routing_profile)
      ? (obj.routing_profile as Record<string, unknown>)
      : obj;

  const hasKnownKey =
    "mode" in candidate ||
    "custom_rules" in candidate ||
    "local_dns" in candidate ||
    "remote_dns" in candidate ||
    "bypass_cn" in candidate ||
    "block_ads" in candidate;
  if (!hasKnownKey) {
    throw new Error("No valid routing or DNS policy fields detected");
  }

  const modeRaw = typeof candidate.mode === "string" ? candidate.mode.trim() : "rule";
  const mode = modeRaw === "global" || modeRaw === "direct" ? modeRaw : "rule";
  const customRules = Array.isArray(candidate.custom_rules)
    ? candidate.custom_rules
        .map((r, i) => sanitizeRoutingRule(r, i))
        .filter((r): r is NonNullable<typeof r> => r !== null)
    : [];

  const bypassLan = typeof candidate.bypass_lan === "boolean" ? candidate.bypass_lan : true;
  const ruleStrategyRaw = typeof candidate.rule_strategy === "string" ? candidate.rule_strategy.trim() : "";
  const rule_strategy =
    ruleStrategyRaw === "whitelist" || ruleStrategyRaw === "blacklist" || ruleStrategyRaw === "custom"
      ? ruleStrategyRaw
      : undefined;
  const blacklistRaw = typeof candidate.blacklist_rule_set === "string" ? candidate.blacklist_rule_set.trim() : "";
  const blacklist_rule_set = blacklistRaw === "gfw" || blacklistRaw === "not_cn" ? blacklistRaw : undefined;
  const customFinalRaw = typeof candidate.custom_final_outbound === "string" ? candidate.custom_final_outbound.trim() : "";
  const custom_final_outbound = customFinalRaw === "direct" || customFinalRaw === "proxy" ? customFinalRaw : undefined;
  const outageRaw = typeof candidate.outage_policy === "string" ? candidate.outage_policy.trim() : "";
  const outage_policy =
    outageRaw === "kill_switch" || outageRaw === "keep_retrying" || outageRaw === "direct_fallback"
      ? outageRaw
      : undefined;
  const perAppRaw = typeof candidate.per_app_mode === "string" ? candidate.per_app_mode.trim() : "";
  const per_app_mode =
    perAppRaw === "all" || perAppRaw === "whitelist" || perAppRaw === "blacklist" ? perAppRaw : undefined;
  const webrtcRaw = typeof candidate.webrtc_mode === "string" ? candidate.webrtc_mode.trim() : "";
  const webrtc_mode =
    webrtcRaw === "direct" || webrtcRaw === "block" || webrtcRaw === "proxy" ? webrtcRaw : undefined;

  return {
    mode,
    ...(rule_strategy ? { rule_strategy } : {}),
    ...(blacklist_rule_set ? { blacklist_rule_set } : {}),
    ...(custom_final_outbound ? { custom_final_outbound } : {}),
    block_ads: typeof candidate.block_ads === "boolean" ? candidate.block_ads : true,
    bypass_lan: bypassLan,
    allow_lan_broadcast:
      bypassLan && typeof candidate.allow_lan_broadcast === "boolean" ? candidate.allow_lan_broadcast : false,
    bypass_cn: typeof candidate.bypass_cn === "boolean" ? candidate.bypass_cn : true,
    ...(typeof candidate.bypass_proxy_nodes === "boolean" ? { bypass_proxy_nodes: candidate.bypass_proxy_nodes } : {}),
    ...(typeof candidate.bypass_proxy_nodes_auto_reload === "boolean"
      ? { bypass_proxy_nodes_auto_reload: candidate.bypass_proxy_nodes_auto_reload }
      : {}),
    ...(typeof candidate.bypass_system_tailscale === "boolean"
      ? { bypass_system_tailscale: candidate.bypass_system_tailscale }
      : {}),
    ...(typeof candidate.disable_ipv6 === "boolean" ? { disable_ipv6: candidate.disable_ipv6 } : {}),
    ...(typeof candidate.pre_resolve_ipv4 === "boolean" ? { pre_resolve_ipv4: candidate.pre_resolve_ipv4 } : {}),
    local_dns: typeof candidate.local_dns === "string" && candidate.local_dns.trim() ? candidate.local_dns.trim() : "223.5.5.5",
    remote_dns:
      typeof candidate.remote_dns === "string" && candidate.remote_dns.trim()
        ? candidate.remote_dns.trim()
        : "https://1.1.1.1/dns-query",
    ...(typeof candidate.domain_strategy === "string" && candidate.domain_strategy.trim()
      ? { domain_strategy: candidate.domain_strategy.trim() }
      : {}),
    ...(typeof candidate.hijack_dns === "boolean" ? { hijack_dns: candidate.hijack_dns } : {}),
    ...(typeof candidate.fake_ip === "boolean" ? { fake_ip: candidate.fake_ip } : {}),
    ...(typeof candidate.fake_ip_v4_range === "string" && candidate.fake_ip_v4_range.trim()
      ? { fake_ip_v4_range: candidate.fake_ip_v4_range.trim() }
      : {}),
    ...(typeof candidate.fake_ip_v6_range === "string" && candidate.fake_ip_v6_range.trim()
      ? { fake_ip_v6_range: candidate.fake_ip_v6_range.trim() }
      : {}),
    ...(Array.isArray(candidate.fake_ip_filter) ? { fake_ip_filter: sanitizeStringList(candidate.fake_ip_filter) } : {}),
    ...(typeof candidate.kill_switch === "boolean" ? { kill_switch: candidate.kill_switch } : {}),
    ...(outage_policy ? { outage_policy } : {}),
    ...(webrtc_mode ? { webrtc_mode } : {}),
    ...(typeof candidate.webrtc_exempt_p2p === "boolean" ? { webrtc_exempt_p2p: candidate.webrtc_exempt_p2p } : {}),
    ...(typeof candidate.log_level === "string" && candidate.log_level.trim()
      ? { log_level: candidate.log_level.trim() }
      : {}),
    ...(per_app_mode ? { per_app_mode } : {}),
    ...(Array.isArray(candidate.per_app_packages)
      ? { per_app_packages: sanitizeStringList(candidate.per_app_packages) }
      : {}),
    custom_rules_enabled:
      typeof candidate.custom_rules_enabled === "boolean" ? candidate.custom_rules_enabled : true,
    custom_rules: customRules,
  };
}

/**
 * Decodes either a compressed `prismray-route://v1/...` share string, a plain share string,
 * a standalone RoutingProfile JSON, or a full v4 backup JSON containing `routing_profile`.
 */
export async function decodeRoutingShareInput(rawInput: string): Promise<RoutingProfile> {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error("Please enter or scan valid routing configuration content");
  }
  let jsonText = trimmed;
  if (trimmed.startsWith(ROUTING_SHARE_GZIP_PREFIX)) {
    const payload = trimmed.slice(ROUTING_SHARE_GZIP_PREFIX.length).trim();
    const inflated = await gunzipBytes(base64UrlToBytes(payload));
    jsonText = new TextDecoder().decode(inflated);
  } else if (trimmed.startsWith(ROUTING_SHARE_PLAIN_PREFIX)) {
    const payload = trimmed.slice(ROUTING_SHARE_PLAIN_PREFIX.length).trim();
    const rawBytes = base64UrlToBytes(payload);
    if (rawBytes.byteLength > MAX_DECOMPRESSED_SHARE_BYTES) {
      throw new Error(`Routing share payload exceeds ${MAX_DECOMPRESSED_SHARE_BYTES} byte safety limit`);
    }
    jsonText = new TextDecoder().decode(rawBytes);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText);
  } catch {
    throw new Error("Unable to parse as valid JSON or PrismRay routing share string");
  }
  return extractRoutingProfile(parsed);
}
