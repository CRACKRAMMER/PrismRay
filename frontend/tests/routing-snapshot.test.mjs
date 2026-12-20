// SPDX-License-Identifier: MPL-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { pairRoutingSnapshot } from "../src/lib/routingSnapshot.ts";

const current = {
  routing: { mode: "rule", local_dns: "before" },
  profiles: [{ id: "a" }, { id: "b" }],
  activeProfileId: "a",
  loadingRoutingProfile: false,
};
const list = (active_id) => ({ active_id, profiles: current.profiles });
const next = { mode: "global", local_dns: "after" };

test("a partial refresh never combines an active profile and another profile's rules", () => {
  assert.equal(pairRoutingSnapshot(current, list("a"), undefined).routing, current.routing);
  assert.equal(pairRoutingSnapshot(current, undefined, next), current);
  assert.equal(pairRoutingSnapshot(current, list("b"), undefined).routing, null);
  assert.equal(pairRoutingSnapshot(current, list("b"), next).routing, next);
});

test("after activation or deletion, only a successful refresh for the expected profile unlocks editing", () => {
  const switching = { ...current, routing: null, expectedProfileId: "b", loadingRoutingProfile: true };
  for (const [profiles, routing] of [[list("a"), current.routing], [list("b"), undefined], [undefined, next]]) {
    const failed = pairRoutingSnapshot(switching, profiles, routing);
    assert.equal(failed.routing, null);
    assert.equal(failed.loadingRoutingProfile, false);
    assert.equal(failed.expectedProfileId, "b");
    const recovered = pairRoutingSnapshot(failed, list("b"), next);
    assert.equal(recovered.activeProfileId, "b");
    assert.equal(recovered.routing, next);
    assert.equal(recovered.expectedProfileId, undefined);
  }
});
