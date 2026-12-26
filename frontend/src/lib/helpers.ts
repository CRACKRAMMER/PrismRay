// SPDX-License-Identifier: MPL-2.0

export const ALL_PROTOCOLS = [
  "vless",
  "vmess",
  "trojan",
  "shadowsocks",
  "hysteria2",
  "tuic",
  "anytls",
  "wireguard",
  "naive",
  "socks",
  "http",
] as const;

export type ProtocolType = (typeof ALL_PROTOCOLS)[number];

export interface NodeLike {
  id?: string;
  name?: string;
  user_alias?: string;
  protocol?: string;
  address?: string;
  sub_id?: string;
  favorite?: boolean;
  group?: string;
  tags?: string[];
  engine_pref?: string;
  network?: string;
  vless_encryption?: string;
  mldsa65_verify?: string;
  allow_insecure?: boolean;
  latency?: number;
  ping_ms?: number;
  down_speed_mbps?: number;
  up_speed_mbps?: number;
}

export interface GroupLike {
  id: string;
  name: string;
}

// Mirrors Node::supports_xray and ::requires_xray in config/models.rs.
export function nodeSupportsXray(protocol?: string): boolean {
  return ["vmess", "vless", "trojan", "shadowsocks", "socks", "http"].includes(protocol?.toLowerCase() ?? "");
}

export function nodeNeedsXray(node: NodeLike): boolean {
  if (!nodeSupportsXray(node.protocol)) return false;
  if (node.engine_pref?.toLowerCase() === "xray") return true;
  if (node.engine_pref?.toLowerCase() === "sing-box") return false;
  const net = node.network?.trim().toLowerCase();
  if (net === "xhttp" || net === "splithttp" || net === "httpupgrade") return true;
  const enc = node.vless_encryption?.trim();
  if (enc && enc !== "none") return true;
  if (node.mldsa65_verify?.trim()) return true;
  return false;
}

export function nodeHasInsecureTLS(node: NodeLike): boolean {
  return Boolean(node.allow_insecure);
}

export function formatBytes(bytes: number): string {
  const n = Number.isFinite(bytes) ? Math.max(0, bytes) : 0;
  if (n < 1024) return `${Math.round(n)} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatRate(bytesPerSec: number): string {
  return `${formatBytes(bytesPerSec)}/s`;
}

export function formatLatency(ms?: number): string {
  if (ms === undefined || ms === 0) return "--";
  if (ms < 0) return "Timeout";
  return `${ms} ms`;
}

export const DEFAULT_HIGH_LATENCY_MS = 800;

export type NodeHealthState = "untested" | "ok" | "high" | "unavailable";

export function getNodeHealthState(
  latency: number | undefined | null,
  highThresholdMs = DEFAULT_HIGH_LATENCY_MS,
): NodeHealthState {
  if (latency === undefined || latency === null || latency === 0) return "untested";
  if (latency < 0) return "unavailable";
  const threshold = Number.isFinite(highThresholdMs) && highThresholdMs > 0 ? highThresholdMs : DEFAULT_HIGH_LATENCY_MS;
  if (latency >= threshold) return "high";
  return "ok";
}

export interface NodeHealthStyles {
  dotClass: string;
  textClass: string;
  badgeClass: string;
}

export function getNodeHealthStyles(state: NodeHealthState): NodeHealthStyles {
  switch (state) {
    case "unavailable":
      return {
        dotClass: "bg-red-500",
        textClass: "text-red-500",
        badgeClass: "border-red-500/40 bg-red-500/10 text-red-500",
      };
    case "high":
      return {
        dotClass: "bg-amber-500",
        textClass: "text-amber-600 dark:text-amber-400",
        badgeClass: "border-amber-500/40 bg-amber-500/10 text-amber-600 dark:text-amber-400",
      };
    case "ok":
      return {
        dotClass: "bg-emerald-500",
        textClass: "text-emerald-600 dark:text-emerald-400",
        badgeClass: "border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400",
      };
    default:
      return {
        dotClass: "bg-muted-foreground/40",
        textClass: "text-muted-foreground",
        badgeClass: "border-border bg-muted/40 text-muted-foreground",
      };
  }
}

export function isRuleSetReady(
  ruleSets: ReadonlyArray<{ id?: string; tag?: string; synced?: boolean; enabled?: boolean }>,
  tag: string,
): boolean {
  return ruleSets.some((rs) => Boolean(rs.synced) && rs.enabled !== false && (rs.tag === tag || rs.id === tag));
}

export function formatSpeedMbps(mbps?: number): string {
  if (mbps === undefined || mbps <= 0) return "--";
  return mbps >= 10 ? `${mbps.toFixed(1)} Mbps` : `${mbps.toFixed(2)} Mbps`;
}

export function formatDurationShort(startISO: string, nowMs = Date.now()): string {
  const started = Date.parse(startISO);
  if (!Number.isFinite(started)) return "--";
  const sec = Math.max(0, Math.floor((nowMs - started) / 1000));
  if (sec < 60) return `${sec}s`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m ${sec % 60}s`;
  const hr = Math.floor(min / 60);
  return `${hr}h ${min % 60}m`;
}

export function formatExpiryDays(expireUnix: number, nowUnix = Math.floor(Date.now() / 1000)): number | null {
  if (!expireUnix || expireUnix <= 0) return null;
  const diff = expireUnix - nowUnix;
  if (diff <= 0) return 0;
  return Math.ceil(diff / 86400);
}

export function buildApiUrl(baseApiUrl: string, path: string): string {
  const cleanBase = baseApiUrl.replace(/\/+$/, "");
  const cleanPath = path.replace(/^\/+/, "");
  return `${cleanBase}/${cleanPath}`;
}

export function buildWsUrl(baseApiUrl: string, path: string, token = "", baseOrigin = "http://127.0.0.1"): string {
  const httpUrl = buildApiUrl(baseApiUrl, path);
  const url = new URL(httpUrl, baseOrigin);
  if (token) {
    url.searchParams.set("token", token);
  }
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  return url.toString();
}

export interface ResolvedConnectionRoute {
  outboundKind: "node" | "direct" | "block" | "proxy";
  nodeId: string;
  nodeName: string;
  groupId: string;
  groupName: string;
  engine: "sing-box" | "xray" | "direct" | "block";
}

// Prefer a stored ID, then the actual group in the chain. The compiler
// adds a short hash (and sometimes a numeric suffix) to avoid tag collisions.
function connectionBaseId(
  raw: string,
  items: readonly { id?: string }[],
  index?: ReadonlyMap<string, unknown>,
  scope?: string,
): string {
  const first = raw.indexOf("--via-");
  if (first < 0) return raw;
  const known = (id: string) => index ? index.has(id) : items.some((item) => item.id === id);
  if (known(raw)) return raw;
  if (scope) {
    const suffix = "--via-" + scope;
    const start = raw.lastIndexOf(suffix);
    if (start > 0) {
      const tail = raw.slice(start + suffix.length);
      if (!tail || /^-[0-9a-f]{8}(-[0-9]+)?$/.test(tail)) {
        const id = raw.slice(0, start);
        if (known(id)) return id;
      }
    }
  }
  for (let end = raw.lastIndexOf("--via-"); end > 0; end = raw.lastIndexOf("--via-", end - 1)) {
    const id = raw.slice(0, end);
    if (known(id)) return id;
  }
  return raw.slice(0, first) || raw;
}

export function resolveConnectionRoute(
  chains: string[] | undefined,
  nodes: NodeLike[],
  groups: GroupLike[],
  nodeMap?: ReadonlyMap<string, NodeLike>,
  groupMap?: ReadonlyMap<string, GroupLike>,
): ResolvedConnectionRoute {
  const list = chains || [];
  let nodeId = "";
  let groupId = "";
  let internalGroupId = "";
  let rawLeaf = "";

  const extractInternalGroupId = (tag: string): string => {
    if (tag.startsWith("prismray-lb-")) {
      const rest = tag.slice("prismray-lb-".length);
      return connectionBaseId(rest, groups, groupMap);
    }
    if (tag.startsWith("prismray-auto-")) {
      const rest = tag.slice("prismray-auto-".length);
      return connectionBaseId(rest, groups, groupMap);
    }
    if (tag.startsWith("prismray-shard-")) {
      const rest = tag.slice("prismray-shard-".length);
      const sep = rest.indexOf("-");
      if (sep > 0 && /^\d+$/.test(rest.slice(0, sep))) {
        const gid = rest.slice(sep + 1);
        return connectionBaseId(gid, groups, groupMap);
      }
    }
    return "";
  };

  for (const tag of list) {
    const t = (tag || "").trim();
    if (!t) continue;
    const isInternal = t.startsWith("prismray-");
    if (!rawLeaf && !isInternal) rawLeaf = t;
    if (!nodeId && t.startsWith("node-")) {
      nodeId = t.slice(5);
    } else if (!groupId && t.startsWith("group-")) {
      const stripped = t.slice(6);
      groupId = connectionBaseId(stripped, groups, groupMap);
    } else if (!internalGroupId && isInternal) {
      internalGroupId = extractInternalGroupId(t);
    }
  }
  if (!groupId && internalGroupId) {
    groupId = internalGroupId;
  }

  if (nodeId) nodeId = connectionBaseId(nodeId, nodes, nodeMap, groupId);
  const groupObj = groupId ? (groupMap ? groupMap.get(groupId) : groups.find((g) => g.id === groupId)) : undefined;
  const groupName = groupObj?.name || (groupId ? groupId : "");

  if (list.some((c) => c === "block-out" || c === "REJECT" || c === "reject")) {
    return {
      outboundKind: "block",
      nodeId: "",
      nodeName: "BLOCK",
      groupId,
      groupName,
      engine: "block",
    };
  }
  if (list.some((c) => c === "direct" || c === "DIRECT")) {
    return {
      outboundKind: "direct",
      nodeId: "",
      nodeName: "DIRECT",
      groupId,
      groupName,
      engine: "direct",
    };
  }

  if (nodeId) {
    const found = nodeMap ? nodeMap.get(nodeId) : nodes.find((n) => n.id === nodeId);
    const engine: "sing-box" | "xray" = found && nodeNeedsXray(found) ? "xray" : "sing-box";
    return {
      outboundKind: "node",
      nodeId,
      nodeName: found?.user_alias || found?.name || nodeId,
      groupId,
      groupName,
      engine,
    };
  }

  return {
    outboundKind: "proxy",
    nodeId: "",
    nodeName: (rawLeaf && !rawLeaf.startsWith("group-") ? rawLeaf : "") || groupName || rawLeaf || "proxy",
    groupId,
    groupName,
    engine: "sing-box",
  };
}

export type NodeSortField = "default" | "latency" | "ping" | "down" | "up" | "name" | "protocol";
export type SortDirection = "asc" | "desc";

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

export function sortNodesByMetric<T extends NodeLike>(
  nodes: T[],
  field: NodeSortField,
  direction: SortDirection = field === "down" || field === "up" ? "desc" : "asc",
): T[] {
  if (field === "default") return nodes;
  const copy = [...nodes];
  const factor = direction === "asc" ? 1 : -1;

  const cmpPositiveMetric = (va: number, vb: number): number => {
    const aValid = Number.isFinite(va) && va > 0;
    const bValid = Number.isFinite(vb) && vb > 0;
    if (aValid && bValid) return (va - vb) * factor;
    if (aValid !== bValid) return aValid ? -1 : 1;
    // Timeout (-1) before completely untested (0) when both invalid
    if (va !== vb) return va < vb ? -1 : 1;
    return 0;
  };

  copy.sort((a, b) => {
    switch (field) {
      case "latency":
        return cmpPositiveMetric(a.latency || 0, b.latency || 0);
      case "ping":
        return cmpPositiveMetric(a.ping_ms || 0, b.ping_ms || 0);
      case "down":
        return cmpPositiveMetric(a.down_speed_mbps || 0, b.down_speed_mbps || 0);
      case "up":
        return cmpPositiveMetric(a.up_speed_mbps || 0, b.up_speed_mbps || 0);
      case "protocol":
        return factor * collator.compare(a.protocol || "", b.protocol || "");
      case "name":
        return factor * collator.compare(a.user_alias || a.name || "", b.user_alias || b.name || "");
      default:
        return 0;
    }
  });
  return copy;
}

export type NodeFilterTabKind = "builtin" | "subscription" | "custom";

export interface NodeFilterTab {
  id: string;
  label: string;
  count: number;
  kind?: NodeFilterTabKind;
  deletable?: boolean;
  tagName?: string;
}

export interface SubscriptionLike {
  id: string;
  name: string;
}

export function nodeHasTag(node: NodeLike, tag: string): boolean {
  const clean = tag.trim();
  if (!clean) return false;
  if ((node.tags || []).some((t) => t.trim() === clean)) return true;
  return (node.group || "").trim() === clean;
}

export function nodeMatchesFilterTab(node: NodeLike, tabId: string): boolean {
  if (!tabId || tabId === "all") return true;
  if (tabId === "manual") return !node.sub_id?.trim();
  if (tabId === "favorites") return Boolean(node.favorite);
  if (tabId.startsWith("sub:")) return (node.sub_id || "").trim() === tabId.slice(4);
  if (tabId.startsWith("utag:")) return nodeHasTag(node, tabId.slice(5));
  return true;
}

export function nodeMatchesFilterTabs(node: NodeLike, tabIds: ReadonlyArray<string>): boolean {
  if (!tabIds || tabIds.length === 0 || tabIds.includes("all")) return true;
  return tabIds.some((id) => nodeMatchesFilterTab(node, id));
}

export function buildNodeFilterTabs(
  nodes: NodeLike[],
  subscriptions: SubscriptionLike[],
  customNodeTabs: string[],
  labels: { all: string; manual: string; favorites: string },
): NodeFilterTab[] {
  const manualCount = nodes.filter((n) => !n.sub_id?.trim()).length;
  const favCount = nodes.filter((n) => Boolean(n.favorite)).length;

  const tabs: NodeFilterTab[] = [
    { id: "all", label: labels.all, count: nodes.length, kind: "builtin", deletable: false },
    { id: "manual", label: labels.manual, count: manualCount, kind: "builtin", deletable: false },
    { id: "favorites", label: labels.favorites, count: favCount, kind: "builtin", deletable: false },
  ];

  const seenSubIds = new Set<string>();
  for (const s of subscriptions) {
    seenSubIds.add(s.id);
    const count = nodes.filter((n) => (n.sub_id || "").trim() === s.id).length;
    tabs.push({ id: `sub:${s.id}`, label: s.name, count, kind: "subscription", deletable: false });
  }
  for (const n of nodes) {
    const sid = n.sub_id?.trim();
    if (sid && !seenSubIds.has(sid)) {
      seenSubIds.add(sid);
      const count = nodes.filter((item) => (item.sub_id || "").trim() === sid).length;
      tabs.push({ id: `sub:${sid}`, label: sid, count, kind: "subscription", deletable: false });
    }
  }

  const orderedTags: string[] = [];
  const seenTags = new Set<string>();
  const pushTag = (raw: string) => {
    const clean = raw.trim();
    if (!clean || seenTags.has(clean)) return;
    seenTags.add(clean);
    orderedTags.push(clean);
  };
  for (const t of customNodeTabs) pushTag(t);
  for (const n of nodes) {
    for (const t of n.tags || []) pushTag(t);
    if (n.group) pushTag(n.group);
  }
  for (const tag of orderedTags) {
    const count = nodes.filter((n) => nodeHasTag(n, tag)).length;
    tabs.push({ id: `utag:${tag}`, label: tag, count, kind: "custom", deletable: true, tagName: tag });
  }
  return tabs;
}

export interface RoutingRuleLike {
  id?: string;
  name?: string;
  enabled: boolean;
  domains?: string[];
  domain_suffix?: string[];
  domain_keyword?: string[];
  domain_regex?: string[];
  ip_cidr?: string[];
  source_ip_cidr?: string[];
  ip_is_private?: boolean;
  rule_set?: string[];
  network?: string[];
  port?: number[];
  port_range?: string[];
  source_port?: number[];
  process_name?: string[];
  process_path?: string[];
  package_name?: string[];
  protocol?: string[];
  inbound?: string[];
  invert?: boolean;
  outbound: string;
}

export interface RoutingProfileLike {
  mode: string;
  rule_strategy?: string;
  blacklist_rule_set?: string;
  custom_final_outbound?: string;
  block_ads: boolean;
  bypass_lan: boolean;
  allow_lan_broadcast?: boolean;
  bypass_cn: boolean;
  bypass_proxy_nodes?: boolean;
  bypass_proxy_nodes_auto_reload?: boolean;
  bypass_system_tailscale?: boolean;
  disable_ipv6?: boolean;
  local_dns: string;
  remote_dns: string;
  domain_strategy?: string;
  pre_resolve_ipv4?: boolean;
  hijack_dns?: boolean;
  fake_ip?: boolean;
  fake_ip_v4_range?: string;
  fake_ip_v6_range?: string;
  fake_ip_filter?: string[];
  kill_switch?: boolean;
  outage_policy?: string;
  webrtc_mode?: string;
  webrtc_exempt_p2p?: boolean;
  log_level?: string;
  per_app_mode?: string;
  per_app_packages?: string[];
  custom_rules_enabled?: boolean;
  custom_rules: RoutingRuleLike[];
}

function normStrList(arr?: string[]): string[] {
  return (arr || []).map((v) => v.trim()).filter(Boolean);
}

function normNumList(arr?: number[]): number[] {
  return (arr || []).filter((n) => Number.isFinite(n));
}

function normRule(rule: RoutingRuleLike) {
  return {
    id: (rule.id || "").trim(),
    name: (rule.name || "").trim(),
    enabled: Boolean(rule.enabled),
    domains: normStrList(rule.domains),
    domain_suffix: normStrList(rule.domain_suffix),
    domain_keyword: normStrList(rule.domain_keyword),
    domain_regex: normStrList(rule.domain_regex),
    ip_cidr: normStrList(rule.ip_cidr),
    source_ip_cidr: normStrList(rule.source_ip_cidr),
    ip_is_private: Boolean(rule.ip_is_private),
    rule_set: normStrList(rule.rule_set),
    network: normStrList(rule.network),
    port: normNumList(rule.port),
    port_range: normStrList(rule.port_range),
    source_port: normNumList(rule.source_port),
    process_name: normStrList(rule.process_name),
    process_path: normStrList(rule.process_path),
    package_name: normStrList(rule.package_name),
    protocol: normStrList(rule.protocol),
    inbound: normStrList(rule.inbound),
    invert: Boolean(rule.invert),
    outbound: (rule.outbound || "proxy").trim() || "proxy",
  };
}

export interface LogEntryLike {
  seq: number;
  timestamp: string;
  message: string;
}

/**
 * Merges incoming log WebSocket entries into the bounded UI ring buffer.
 * Detects backend restarts (sequence rollback or same-seq content mismatch) and resets
 * stale history so post-restart logs are never silently dropped.
 */
export function mergeLogBatch<T extends LogEntryLike>(
  prev: ReadonlyArray<T>,
  batch: ReadonlyArray<T>,
  maxEntries = 500,
): T[] {
  if (batch.length === 0) return prev as T[];

  const bySeq = new Map<number, T>();
  for (const item of prev) {
    bySeq.set(item.seq, item);
  }
  const minPrevSeq = prev.length > 0 ? prev[0].seq : Number.POSITIVE_INFINITY;

  let seqReset = false;
  if (prev.length > 0) {
    for (const entry of batch) {
      const existing = bySeq.get(entry.seq);
      if (existing) {
        if (existing.timestamp !== entry.timestamp || existing.message !== entry.message) {
          seqReset = true;
          break;
        }
      } else if (entry.seq < minPrevSeq) {
        seqReset = true;
        break;
      }
    }
  }

  const base = seqReset ? [] : [...prev];
  const seen = seqReset ? new Set<number>() : new Set<number>(bySeq.keys());
  let changed = seqReset;
  for (const entry of batch) {
    if (!seen.has(entry.seq)) {
      seen.add(entry.seq);
      base.push(entry);
      changed = true;
    }
  }
  if (!changed) return prev as T[];
  return base.length > maxEntries ? base.slice(base.length - maxEntries) : base;
}

export function resolveDisableIpv6(
  p?: { disable_ipv6?: boolean; domain_strategy?: string } | null,
): boolean {
  if (p?.disable_ipv6 !== undefined) return Boolean(p.disable_ipv6);
  const strategy = (p?.domain_strategy || "").trim().toLowerCase();
  return !(strategy === "prefer_ipv6" || strategy === "ipv6_only" || strategy === "as_is");
}

export function buildDisableIpv6Patch(
  checked: boolean,
  currentStrategy?: string,
): { disable_ipv6: boolean; domain_strategy: string } {
  const cur = (currentStrategy || "").trim().toLowerCase();
  if (checked) {
    return {
      disable_ipv6: true,
      domain_strategy: cur === "ipv4_only" ? "ipv4_only" : "prefer_ipv4",
    };
  }
  return {
    disable_ipv6: false,
    domain_strategy:
      cur === "ipv4_only" || cur === "prefer_ipv4" || !cur
        ? "prefer_ipv6"
        : (currentStrategy || "prefer_ipv6").trim(),
  };
}

export type LoadBalanceMode = "round_robin" | "random" | "domain_hash";

export function normalizeLoadBalanceMode(
  raw?: string | null,
  fallback: LoadBalanceMode = "round_robin",
): LoadBalanceMode {
  const s = (raw || "").trim().toLowerCase();
  if (s === "round_robin" || s === "random" || s === "domain_hash") return s;
  return fallback;
}

export function serializeLoadBalanceShards(
  rawInput: string,
  mode: LoadBalanceMode,
  nativeV2: boolean,
): number {
  const trimmed = rawInput.trim();
  if (!trimmed) return 0;
  const parsed = Math.round(Number(trimmed));
  if (!Number.isFinite(parsed) || parsed <= 0) return 0;
  const maxLimit = !nativeV2 && mode === "domain_hash" ? 36 : 256;
  return Math.min(maxLimit, Math.max(1, parsed));
}

export interface LiveLbPoolStatusLike {
  strategy?: string;
  max_nodes?: number;
  active?: string[];
  reserve?: string[];
  cooled?: string[];
  failed?: string[];
}

export interface LoadBalancePoolSummary {
  mode: LoadBalanceMode;
  source: "live" | "estimated";
  activeIds: string[];
  reserveIds: string[];
  activeRankMap: Map<string, number>;
  reserveRankMap: Map<string, number>;
  cooledSet: Set<string>;
  failedSet: Set<string>;
  activeCount: number;
  healthyCount: number;
  totalCount: number;
  limitedTopN: boolean;
  degradedLegacy: boolean;
}

export function computeLoadBalancePool(
  memberIds: ReadonlyArray<string>,
  nodeMap: ReadonlyMap<string, NodeLike>,
  rawMaxNodes: number | undefined,
  rawMode: string | undefined,
  nativeV1 = true,
  nativeV2 = true,
  livePool?: LiveLbPoolStatusLike | null,
): LoadBalancePoolSummary {
  const configuredMode = normalizeLoadBalanceMode(rawMode, "domain_hash");
  const degradedLegacy = !nativeV1 || (configuredMode === "domain_hash" && !nativeV2);
  const existingIds = Array.from(new Set(memberIds)).filter((id) => nodeMap.has(id));
  const existingSet = new Set(existingIds);

  if (livePool && !degradedLegacy) {
    const filterKnown = (arr?: string[]) =>
      Array.from(new Set((arr || []).filter((id) => existingSet.has(id))));
    const activeIds = filterKnown(livePool.active);
    const activeSet = new Set(activeIds);
    const cooledSet = new Set(filterKnown(livePool.cooled).filter((id) => !activeSet.has(id)));
    const failedSet = new Set(
      filterKnown(livePool.failed).filter((id) => !activeSet.has(id) && !cooledSet.has(id)),
    );
    const reserveIds = filterKnown(livePool.reserve).filter(
      (id) => !activeSet.has(id) && !cooledSet.has(id) && !failedSet.has(id),
    );
    const matchedCount = activeIds.length + reserveIds.length + cooledSet.size + failedSet.size;
    if (existingIds.length === 0 || matchedCount > 0) {
      const liveMode = livePool.strategy?.trim()
        ? normalizeLoadBalanceMode(livePool.strategy, configuredMode)
        : configuredMode;
      const activeRankMap = new Map<string, number>();
      activeIds.forEach((id, idx) => activeRankMap.set(id, idx + 1));
      const reserveRankMap = new Map<string, number>();
      reserveIds.forEach((id, idx) => reserveRankMap.set(id, activeIds.length + idx + 1));
      const healthyCount = activeIds.length + reserveIds.length;
      const requested = livePool.max_nodes && livePool.max_nodes > 0 ? livePool.max_nodes : 0;
      return {
        mode: liveMode,
        source: "live",
        activeIds,
        reserveIds,
        activeRankMap,
        reserveRankMap,
        cooledSet,
        failedSet,
        activeCount: activeIds.length,
        healthyCount,
        totalCount: existingIds.length,
        limitedTopN: requested > 0 && activeIds.length < healthyCount,
        degradedLegacy: false,
      };
    }
  }

  const mode = configuredMode;

  const healthy = existingIds.filter((id) => ((nodeMap.get(id)?.latency ?? 0) >= 0));
  const candidates = healthy.length > 0 ? [...healthy] : [...existingIds];

  // Mirror compiler/loadbalance.go cold-start latency pre-sort (positive latency asc, then untested 0).
  candidates.sort((a, b) => {
    const la = nodeMap.get(a)?.latency ?? 0;
    const lb = nodeMap.get(b)?.latency ?? 0;
    const aPos = la > 0;
    const bPos = lb > 0;
    if (aPos && bPos) return la - lb;
    if (aPos !== bPos) return aPos ? -1 : 1;
    return 0;
  });

  // Legacy v1 custom cores (nativeV1 && !nativeV2) ignore max_nodes on round_robin/random.
  const supportsMaxNodes = nativeV2 || degradedLegacy;
  const requested = supportsMaxNodes && rawMaxNodes && rawMaxNodes > 0 ? Math.round(rawMaxNodes) : 0;
  const maxCap = degradedLegacy ? 36 : 256;
  const effectiveLimit =
    requested > 0 ? Math.min(maxCap, requested) : degradedLegacy ? Math.min(36, candidates.length) : candidates.length;

  const activeIds = candidates.slice(0, effectiveLimit);
  const reserveIds = candidates.slice(effectiveLimit);
  const activeRankMap = new Map<string, number>();
  activeIds.forEach((id, idx) => activeRankMap.set(id, idx + 1));
  const reserveRankMap = new Map<string, number>();
  reserveIds.forEach((id, idx) => reserveRankMap.set(id, activeIds.length + idx + 1));

  return {
    mode,
    source: "estimated",
    activeIds,
    reserveIds,
    activeRankMap,
    reserveRankMap,
    cooledSet: new Set<string>(),
    failedSet: new Set<string>(),
    activeCount: activeIds.length,
    healthyCount: healthy.length,
    totalCount: existingIds.length,
    limitedTopN: requested > 0 && activeIds.length < candidates.length,
    degradedLegacy,
  };
}

export function isRoutingProfileEqual(a: RoutingProfileLike, b: RoutingProfileLike): boolean {
  const norm = (p: RoutingProfileLike) => {
    const strategy = (p.rule_strategy || (p.bypass_cn ? "whitelist" : "custom")).trim().toLowerCase();
    const outagePolicy = (p.outage_policy || (p.kill_switch === false ? "keep_retrying" : "kill_switch"))
      .trim()
      .toLowerCase();
    const hijackDns = p.hijack_dns ?? true;
    return {
      mode: (p.mode || "rule").trim().toLowerCase(),
      rule_strategy: strategy,
      blacklist_rule_set: (p.blacklist_rule_set || "not_cn").trim().toLowerCase(),
      custom_final_outbound: (p.custom_final_outbound || (p.bypass_cn ? "direct" : "proxy")).trim().toLowerCase(),
      block_ads: Boolean(p.block_ads),
      bypass_lan: Boolean(p.bypass_lan),
      allow_lan_broadcast: Boolean(p.bypass_lan && p.allow_lan_broadcast),
      bypass_cn: strategy === "whitelist",
      bypass_proxy_nodes: Boolean(p.bypass_proxy_nodes),
      bypass_proxy_nodes_auto_reload: Boolean(p.bypass_proxy_nodes && p.bypass_proxy_nodes_auto_reload),
      bypass_system_tailscale: p.bypass_system_tailscale ?? true,
      disable_ipv6: resolveDisableIpv6(p),
      local_dns: (p.local_dns || "").trim(),
      remote_dns: (p.remote_dns || "").trim(),
      domain_strategy: (p.domain_strategy || "prefer_ipv4").trim(),
      pre_resolve_ipv4: Boolean(p.pre_resolve_ipv4),
      hijack_dns: hijackDns,
      fake_ip: hijackDns ? Boolean(p.fake_ip) : false,
      fake_ip_v4_range: (p.fake_ip_v4_range || "198.18.0.0/15").trim(),
      fake_ip_v6_range: (p.fake_ip_v6_range || "fc00::/18").trim(),
      fake_ip_filter: normStrList(p.fake_ip_filter),
      kill_switch: outagePolicy === "kill_switch",
      outage_policy: outagePolicy,
      webrtc_mode: (p.webrtc_mode || "block").trim(),
      webrtc_exempt_p2p: Boolean(p.webrtc_exempt_p2p),
      log_level: (p.log_level || "info").trim().toLowerCase(),
      per_app_mode: (p.per_app_mode || "all").trim(),
      per_app_packages: normStrList(p.per_app_packages),
      custom_rules_enabled: p.custom_rules_enabled ?? true,
      custom_rules: (p.custom_rules || []).map(normRule),
    };
  };
  return JSON.stringify(norm(a)) === JSON.stringify(norm(b));
}

export function formatHostPort(
  host: string | undefined | null,
  port: number | undefined | null,
  fallbackHost = "127.0.0.1",
  fallbackPort = 10808,
): string {
  const cleanHost = (host || "").trim().replace(/^\[+|\]+$/g, "") || fallbackHost;
  const effectivePort = port && port > 0 ? port : fallbackPort;
  const formattedHost = cleanHost.includes(":") ? `[${cleanHost}]` : cleanHost;
  return `${formattedHost}:${effectivePort}`;
}

function parseIPv4ToUint32(raw: string): number | null {
  const parts = raw.trim().split(".");
  if (parts.length !== 4) return null;
  let acc = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    acc = (acc * 256 + n) >>> 0;
  }
  return acc >>> 0;
}

function uint32ToIPv4(n: number): string {
  return `${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`;
}

export function computeIPv4RangeCIDRs(startRaw: string, endRaw: string, lanSubnet = ""): string[] {
  const sTrim = startRaw.trim();
  const eTrim = endRaw.trim();
  if (!sTrim && !eTrim) return [];
  let sVal = parseIPv4ToUint32(sTrim);
  const eVal = parseIPv4ToUint32(eTrim);
  if (sVal === null || eVal === null || sVal > eVal) return [];

  const subTrim = lanSubnet.trim();
  if (subTrim) {
    const [netStr, maskStr] = subTrim.split("/");
    const netIP = netStr ? parseIPv4ToUint32(netStr) : null;
    const maskLen = maskStr !== undefined ? Number(maskStr) : NaN;
    if (netIP !== null && Number.isInteger(maskLen) && maskLen >= 0 && maskLen <= 32) {
      const mask = maskLen === 0 ? 0 : (0xffffffff << (32 - maskLen)) >>> 0;
      const netBase = (netIP & mask) >>> 0;
      if (sVal === ((netBase + 1) >>> 0)) {
        sVal = netBase;
      }
    }
  }

  const out: string[] = [];
  let cur = sVal;
  while (cur <= eVal) {
    let tz = 0;
    if (cur === 0) {
      tz = 32;
    } else {
      let x = cur;
      while ((x & 1) === 0 && tz < 32) {
        x >>>= 1;
        tz += 1;
      }
    }
    let block = Math.pow(2, tz);
    const remaining = eVal - cur + 1;
    while (block > remaining) {
      block /= 2;
      tz -= 1;
    }
    const prefix = 32 - tz;
    out.push(`${uint32ToIPv4(cur)}/${prefix}`);
    if (cur + block > 0xffffffff) break;
    cur = (cur + block) >>> 0;
  }
  return out;
}

export interface ListenerPolicyLike {
  routing_policy?: {
    mode?: string;
    rule_strategy?: string;
    blacklist_rule_set?: string;
    block_ads?: boolean;
    custom_rules_mode?: string;
    custom_rules?: Array<{ enabled?: boolean }>;
  };
}

export function formatListenerPolicySummary(l: ListenerPolicyLike, locale: string): string | null {
  const pol = l.routing_policy;
  const zh = locale === "zh-CN";
  if (!pol || !pol.mode) {
    return null;
  }
  switch (pol.mode) {
    case "inherit":
      return zh ? "继承全局策略" : "Inherit Global";
    case "global":
      return zh ? "独立全局代理" : "Global Proxy";
    case "direct":
      return zh ? "独立全直连" : "Direct";
    case "rule": {
      const parts: string[] = [];
      const strat = pol.rule_strategy || "whitelist";
      if (strat === "blacklist") {
        const bl = pol.blacklist_rule_set === "gfw" ? "GFW" : "!CN";
        parts.push(zh ? `黑名单(${bl})` : `Blacklist(${bl})`);
      } else if (strat === "custom") {
        parts.push(zh ? "仅自定义" : "Custom");
      } else {
        parts.push(zh ? "绕过大陆" : "Bypass CN");
      }
      if (pol.block_ads) {
        parts.push(zh ? "去广告" : "AdBlock");
      }
      const crMode = pol.custom_rules_mode || "inherit";
      const crCount = (pol.custom_rules || []).filter((r) => r.enabled).length;
      if ((crMode === "override" || crMode === "append") && crCount > 0) {
        parts.push(zh ? `${crCount}条规则` : `${crCount} rules`);
      } else if (crMode === "off") {
        parts.push(zh ? "无自定义" : "No Custom");
      }
      return parts.join(" · ");
    }
    default:
      return null;
  }
}

const RESPONSIVE_PREFIX_RE = /^(?:(?:sm|md|lg|xl|2xl|max-sm|max-md|max-lg|max-xl|max-2xl):)+$/;
const WRAPPER_LAYOUT_BASE_RE =
  /^(?:flex-(?:1|auto|initial|none|\[.+\])|grow(?:-\S+)?|shrink(?:-\S+)?|basis-\S+|(?:min-|max-)?w-\S+|m[xytrblse]?-\S+|(?:self|justify-self|place-self)-\S+|col-(?:span|start|end)-\S+|order-\S+)$/;
const UNPREFIXED_WIDTH_OR_FLEX_RE =
  /^(?:flex-(?:1|auto|initial|none|\[.+\])|grow(?:-\S+)?|basis-\S+|w-\S+)$/;

/**
 * Splits caller-supplied <Input className="..."> tokens into outer wrapper layout classes
 * (flex/width/margin/grid placement) vs inner <input> styling classes (height/padding/font/colors),
 * preserving flex-1, w-*, and responsive width layouts when wrapping <input> with an inline clear button.
 */
export function splitInputLayoutClasses(className?: string): {
  wrapperClass: string;
  inputClass: string;
} {
  const tokens = (className || "").trim().split(/\s+/).filter(Boolean);
  const wrapperTokens: string[] = [];
  const inputTokens: string[] = [];
  let hasUnprefixedSizing = false;

  for (const tok of tokens) {
    const lastColon = tok.lastIndexOf(":");
    const prefix = lastColon >= 0 ? tok.slice(0, lastColon + 1) : "";
    const rawBase = lastColon >= 0 ? tok.slice(lastColon + 1) : tok;
    const base = rawBase.startsWith("-") ? rawBase.slice(1) : rawBase;
    const isWrapperScope = prefix === "" || RESPONSIVE_PREFIX_RE.test(prefix);

    if (isWrapperScope && WRAPPER_LAYOUT_BASE_RE.test(base)) {
      wrapperTokens.push(tok);
      if (prefix === "" && UNPREFIXED_WIDTH_OR_FLEX_RE.test(base)) {
        hasUnprefixedSizing = true;
      }
    } else {
      inputTokens.push(tok);
    }
  }

  if (!hasUnprefixedSizing) {
    wrapperTokens.unshift("w-full");
  }
  return {
    wrapperClass: wrapperTokens.join(" "),
    inputClass: inputTokens.join(" "),
  };
}
