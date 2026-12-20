// SPDX-License-Identifier: MPL-2.0
import React, { useState } from "react";
import { createRoot } from "react-dom/client";
import { PrismProvider } from "@crackrammer/prism-design-react";
import { api } from "/src/lib/api.ts";
import { RoutingView } from "/src/views/RoutingView.tsx";
import { ProxiesView } from "/src/views/ProxiesView.tsx";
import { SubscriptionsView } from "/src/views/SubscriptionsView.tsx";
import "/src/index.css";

const views = { routing: RoutingView, proxies: ProxiesView, subscriptions: SubscriptionsView };
const root = createRoot(document.getElementById("root"));
window.openEditorTab = (tab) => {
  window.saved = window.deleted = window.notice = window.copied = undefined;
  window.guard = null;
  window.scrollTo(0, 0);
  const View = views[tab];
  const node = {
    id: "a",
    name: "Example",
    address: "example.invalid",
    port: 443,
    protocol: "wireguard",
    security: "none",
  };
  const profile = {
    mode: "rule",
    rule_strategy: "whitelist",
    bypass_lan: true,
    bypass_cn: true,
    block_ads: true,
    local_dns: "local",
    remote_dns: "remote",
    fake_ip: true,
    hijack_dns: true,
    fake_ip_filter: [],
    custom_rules: [
      { id: "one", name: "Rule1", enabled: true, outbound: "direct", domain_regex: ["^a{1,3}$", "^b[,c]$"] },
    ],
  };
  const subscription = {
    id: "feed",
    name: "Feed",
    url: "https://example.invalid/feed",
    imported_count: 1,
    warnings: ["Feed warning"],
    auto_update_hours: 0,
    expire_unix: 0,
  };
  const store = (window.store = {
    tr: (key) => key,
    locale: "en-US",
    activeTab: tab,
    activeProfileId: "default",
    groups: [],
    nodes: [node],
    subscriptions: [subscription],
    routing: tab === "routing" ? null : profile,
    storeRevision: 1,
    routingWritePending: false,
    withRoutingWrite: (write) => write(),
    ruleSets: [],
    listeners: [],
    customNodeTabs: [],
    highLatencyMs: 150,
    nodeViewMode: "list",
    profiles: [
      { id: "default", name: "Default", mode: "rule", active: true, referenced_outbounds: ["direct"] },
      { id: "next", name: "Next", mode: "rule", active: false, referenced_outbounds: [] },
    ],
    tailscaleDetourId: "",
    status: {},
    lastImportDiagnostic: {
      warnings: ["Import warning"],
      skipped: [{ index: 1, reason: "Unrelated entry" }],
    },
    registerUnsavedGuard: (_, guard) => {
      window.guard = guard;
    },
    consumePendingAction: (action) => {
      if (store.pendingAction !== action) return null;
      store.pendingAction = null;
      window.rerender();
      return action;
    },
    notify: (msg) => {
      window.notice = msg;
    },
    refreshAll: async () => {
      store.routing = structuredClone(store.routing ?? (store.retryRouting ? profile : null));
      store.nodes = structuredClone(store.nodes);
      window.rerender();
    },
    refreshAfterProfileChange: async (id) => {
      store.activeProfileId = id;
      store.routing = null;
      store.retryRouting = false;
      window.rerender();
    },
  });
  Object.assign(api, {
    async listNodes() {
      return store.nodes;
    },
    async listGroups() {
      return store.groups;
    },
    async listListeners() {
      return store.listeners;
    },
    async getRouting() {
      return store.routing;
    },
    async getStatus() {
      return store.status;
    },
    async listProfiles() {
      return { active_id: store.activeProfileId, profiles: store.profiles };
    },
    async getTailscale() {
      return { config: { detour_id: store.tailscaleDetourId } };
    },
    async deleteProfile(id) {
      window.deleted = [id];
      store.profiles = store.profiles.filter((p) => p.id !== id);
      return { active_id: store.activeProfileId === id ? store.profiles[0].id : store.activeProfileId };
    },
    async updateNode(_, payload) {
      store.nodes = [payload];
      window.saved = payload;
    },
    async getNodeUri() {
      if (store.holdQr)
        await new Promise((resolve, reject) => {
          window.finishQr = () => (store.rejectQr ? reject(new Error("Stale QR error")) : resolve());
        });
      return { uri: "example" };
    },
    async createGroup() {
      await new Promise((resolve) => {
        window.finishGroup = resolve;
      });
    },
    async batchNodes({ ids }) {
      window.deleted = ids;
      store.nodes = store.nodes.filter((n) => !ids.includes(n.id));
      return { deleted: ids.length };
    },
    async deleteSubscription(id) {
      window.deleted = [id];
      store.subscriptions = [];
    },
    async saveRouting(payload) {
      window.saved = payload;
      await new Promise((resolve) => {
        window.finishRouting = resolve;
      });
      store.routing = payload;
    },
    async updateSubscription(_, payload) {
      window.saved = payload;
      await new Promise((resolve) => {
        window.finishSave = resolve;
      });
    },
    async refreshSubscription() {
      await new Promise((resolve) => {
        window.finishRefresh = resolve;
      });
      return {};
    },
  });
  function Fixture() {
    const [active, setActive] = useState(true);
    const [revision, setRevision] = useState(0);
    window.rerender = () => setRevision((n) => n + 1);
    window.setActive = setActive;
    return (
      <PrismProvider className="prismray-ui" locale="en-US" mode="dark">
        <main data-tab={tab} data-revision={revision} data-active={active}>
          <View isActive={active} />
        </main>
      </PrismProvider>
    );
  }
  root.render(
    <React.StrictMode>
      <Fixture />
    </React.StrictMode>,
  );
};
