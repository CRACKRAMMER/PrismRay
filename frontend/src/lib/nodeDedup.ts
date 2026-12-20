// SPDX-License-Identifier: MPL-2.0

import type {
  GroupConfig,
  ListenConfig,
  NodeConfig,
  ProcessStatus,
  RoutingProfile,
  RoutingProfileSummary,
} from "./api.ts";

interface NodeReferences {
  nodes: NodeConfig[];
  groups: GroupConfig[];
  listeners: ListenConfig[];
  status: ProcessStatus | null;
  routing: RoutingProfile | null;
  profiles: RoutingProfileSummary[];
  activeProfileId: string;
  tailscaleDetourId?: string;
}

// Compare all connection options. Source, display names and probe results can
// vary between records representing the same endpoint.
function connectionKey(n: NodeConfig): string {
  const {
    id: _id,
    sub_id: _sub,
    group: _group,
    tags: _tags,
    name: _name,
    user_alias: _alias,
    favorite: _favorite,
    latency: _latency,
    ping_ms: _ping,
    down_speed_mbps: _down,
    up_speed_mbps: _up,
    ...connection
  } = n;
  connection.protocol = (connection.protocol || "").trim().toLowerCase();
  connection.address = (connection.address || "").trim().toLowerCase();
  return JSON.stringify(Object.entries(connection).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
}

// Limit removal candidates to the displayed rows, but collect references from
// the full configuration. null means we cannot establish a safe set of IDs.
export function duplicateNodeIds(visible: NodeConfig[], refs: NodeReferences): string[] | null {
  const { nodes, groups, listeners, status, routing, profiles, activeProfileId, tailscaleDetourId } = refs;
  if (
    !status ||
    !routing ||
    tailscaleDetourId === undefined ||
    !profiles.some((p) => p.id === activeProfileId && p.active)
  )
    return null;
  const protectedNames = new Set<string>();
  const protect = (raw?: string) => {
    const name = raw?.trim().toLowerCase();
    if (name) protectedNames.add(name);
  };
  protect(status.active_node_id);
  protect(status.active_tag);
  Object.values(status.live_group_nodes || {}).forEach(protect);
  protect(tailscaleDetourId);
  nodes.forEach((node) => protect(node.detour_id));
  for (const group of groups) {
    protect(group.detour_id);
    protect(group.selected_node_id);
    group.node_ids?.forEach(protect);
  }
  for (const listener of listeners) {
    protect(listener.target_outbound);
    listener.node_ids?.forEach(protect);
    protect(listener.routing_policy?.custom_final_outbound);
    listener.routing_policy?.custom_rules?.forEach((rule) => protect(rule.outbound));
  }
  protect(routing.custom_final_outbound);
  routing.custom_rules?.forEach((rule) => protect(rule.outbound));
  for (const profile of profiles) {
    protect(profile.preferred_node_id);
    if (profile.id !== activeProfileId && !Array.isArray(profile.referenced_outbounds)) return null;
    profile.referenced_outbounds?.forEach(protect);
  }

  const buckets = new Map<string, NodeConfig[]>();
  for (const node of visible) {
    const key = connectionKey(node);
    const bucket = buckets.get(key);
    if (bucket) bucket.push(node);
    else buckets.set(key, [node]);
  }
  const drop: string[] = [];
  for (const bucket of buckets.values()) {
    if (bucket.length <= 1) continue;
    bucket.sort((a, b) => {
      const active = Number(b.id === status.active_node_id) - Number(a.id === status.active_node_id);
      if (active) return active;
      const favorite = Number(Boolean(b.favorite)) - Number(Boolean(a.favorite));
      if (favorite) return favorite;
      const latency = (node: NodeConfig) =>
        node.latency && node.latency > 0 ? node.latency : Number.MAX_SAFE_INTEGER;
      return latency(a) - latency(b);
    });
    // Never trade away a preferred survivor just because a second copy is referenced.
    for (const node of bucket.slice(1)) {
      // The compiler resolves both node.name and Node::display_name(), whose
      // fallback for a nameless node is the protocol and address joined by "-".
      const displayName = node.user_alias?.trim() || node.name?.trim() || `${node.protocol}-${node.address}`;
      const keys = [node.id, `node-${node.id}`, node.name, displayName];
      if (!keys.some((key) => key && protectedNames.has(key.trim().toLowerCase()))) drop.push(node.id);
    }
  }
  return drop;
}
