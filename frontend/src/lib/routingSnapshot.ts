// SPDX-License-Identifier: MPL-2.0

import type { ProfilesListResponse, RoutingProfile, RoutingProfileSummary } from "./api.ts";

export interface RoutingSnapshot {
  routing: RoutingProfile | null;
  profiles: RoutingProfileSummary[];
  activeProfileId: string;
  expectedProfileId?: string;
  loadingRoutingProfile: boolean;
}

// GET /routing has no profile ID. Publish it only with the active profile
// returned by the matching refresh. A partial refresh may keep the old pair
// only while no profile change is known.
export function pairRoutingSnapshot(
  current: RoutingSnapshot,
  profileList: ProfilesListResponse | undefined,
  routing: RoutingProfile | undefined,
): RoutingSnapshot {
  const id = profileList?.active_id;
  if (!id || (current.expectedProfileId && current.expectedProfileId !== id)) {
    return current.loadingRoutingProfile ? { ...current, loadingRoutingProfile: false } : current;
  }
  return {
    activeProfileId: id,
    profiles: profileList.profiles || [],
    routing: routing || (id === current.activeProfileId ? current.routing : null),
    expectedProfileId: routing ? undefined : current.expectedProfileId,
    loadingRoutingProfile: false,
  };
}
