// SPDX-License-Identifier: MPL-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { duplicateNodeIds } from "../src/lib/nodeDedup.ts";

const survivor = {
  id: "A",
  name: "Preferred",
  favorite: true,
  protocol: "wireguard",
  address: "example.invalid",
  port: 443,
};
const copy = { ...survivor, id: "B", name: "Standby", user_alias: "Spare", favorite: false };
const visible = [survivor, copy];
const active = { id: "current", active: true };
const refs = {
  nodes: visible,
  groups: [],
  listeners: [],
  status: {},
  routing: {},
  profiles: [active],
  activeProfileId: "current",
  tailscaleDetourId: "",
};

test("deduplication preserves connection options and prefers active, favourite and then lower latency", () => {
  assert.deepEqual(duplicateNodeIds(visible, refs), ["B"]);
  assert.deepEqual(duplicateNodeIds(visible, { ...refs, status: { active_node_id: "B" } }), ["A"]);
  assert.deepEqual(
    duplicateNodeIds(
      [
        { ...survivor, favorite: false, latency: 100 },
        { ...copy, latency: 10 },
      ],
      refs,
    ),
    ["A"],
  );
  for (const option of [
    { reserved: [1, 2, 3] },
    { detour_id: "X" },
    { mtu: 1400 },
    { engine_pref: "other" },
  ]) {
    assert.deepEqual(duplicateNodeIds([survivor, { ...copy, ...option }], refs), []);
  }
});

test("duplicates referenced anywhere in the configuration are protected, including outside the current filter", () => {
  const cases = [
    { nodes: [...visible, { ...survivor, id: "C", detour_id: "B" }] },
    { groups: [{ node_ids: ["B"] }] },
    { groups: [{ selected_node_id: "B" }] },
    { groups: [{ detour_id: "B" }] },
    { listeners: [{ node_ids: ["B"] }] },
    { listeners: [{ target_outbound: "node-B" }] },
    { listeners: [{ routing_policy: { custom_rules: [{ outbound: "Spare" }] } }] },
    { routing: { custom_rules: [{ outbound: "standby" }] } },
    { status: { live_group_nodes: { pool: "B" } } },
    { status: { active_tag: "node-B" } },
    { profiles: [active, { id: "unused", preferred_node_id: "B", referenced_outbounds: [] }] },
    { profiles: [active, { id: "unused", referenced_outbounds: ["B"] }] },
    { tailscaleDetourId: "B" },
  ];
  for (const patch of cases) {
    assert.deepEqual(duplicateNodeIds(visible, { ...refs, ...patch }), [], JSON.stringify(patch));
  }
});

test("a profile can refer to the generated display name of a nameless node", () => {
  const nodes = [
    { ...survivor, protocol: "socks" },
    { ...copy, protocol: "socks", name: "", user_alias: "" },
  ];
  const profiles = [active, { id: "unused", referenced_outbounds: ["socks-example.invalid"] }];
  assert.deepEqual(duplicateNodeIds(nodes, { ...refs, nodes, profiles }), []);
});

test("unavailable references cannot be treated as empty", () => {
  for (const patch of [
    { routing: null },
    { profiles: [] },
    { profiles: [active, { id: "unknown" }] },
    { status: null },
    { tailscaleDetourId: undefined },
  ]) {
    assert.equal(duplicateNodeIds(visible, { ...refs, ...patch }), null);
  }
});
