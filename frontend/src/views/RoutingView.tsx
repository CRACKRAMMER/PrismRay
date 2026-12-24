// SPDX-License-Identifier: MPL-2.0

import { InlineButton } from "@/components/ui/inline.tsx";
import React, { useEffect, useId, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ChevronDown,
  GripVertical,
  Pencil,
  Plus,
  QrCode,
  RefreshCw,
  RotateCcw,
  Route,
  Save,
  Sparkles,
  Trash2,
} from "lucide-react";
import {
  type RoutingProfile,
  type RoutingRule,
  androidBridge,
  api,
  formatApiError,
  isAndroidClient,
} from "../lib/api.ts";
import { isRoutingProfileEqual, isRuleSetReady } from "../lib/helpers.ts";
import { useLayer } from "@crackrammer/prism-design-react";
import { useAppStore } from "../store/appStore.ts";
import { BottomSheetDialog, ContextInspector, useIsMobile } from "../components/ContextInspector.tsx";
import { DnsDiagnosticsCard } from "../components/DnsDiagnosticsCard.tsx";
import { HelpTip } from "../components/HelpTip.tsx";
import { PerAppProxyCard } from "../components/PerAppProxyCard.tsx";
import { ProfileSwitcher } from "../components/ProfileSwitcher.tsx";
import { RoutingQrModal } from "../components/RoutingQrModal.tsx";
import { RuleEditorForm } from "../components/RuleEditorModal.tsx";
import { SectionAnchorBar, scrollToAnchorElement } from "../components/SectionAnchorBar.tsx";
import { SwipeActionRow } from "../components/SwipeActionRow.tsx";
import { TailscaleCard } from "../components/TailscaleCard.tsx";
import { Button } from "../components/ui/button.tsx";
import { Card, CardContent, CardHeader, CardTitle } from "../components/ui/card.tsx";
import { Input } from "../components/ui/input.tsx";
import { Select } from "../components/ui/select.tsx";
import { Switch } from "../components/ui/switch.tsx";

const DEFAULT_PROFILE: RoutingProfile = {
  mode: "rule",
  rule_strategy: "whitelist",
  blacklist_rule_set: "not_cn",
  custom_final_outbound: "direct",
  block_ads: true,
  bypass_lan: true,
  allow_lan_broadcast: false,
  bypass_cn: true,
  bypass_proxy_nodes: false,
  bypass_proxy_nodes_auto_reload: false,
  webrtc_mode: "block",
  webrtc_exempt_p2p: false,
  local_dns: "223.5.5.5",
  remote_dns: "https://1.1.1.1/dns-query",
  domain_strategy: "prefer_ipv4",
  pre_resolve_ipv4: false,
  hijack_dns: true,
  fake_ip: false,
  fake_ip_filter: [],
  kill_switch: true,
  outage_policy: "kill_switch",
  per_app_mode: "all",
  per_app_packages: [],
  custom_rules_enabled: true,
  custom_rules: [],
};

function splitCSV(text: string): string[] {
  return text
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function summarizeRuleConditions(rule: RoutingRule): string[] {
  const badges: string[] = [];
  if (rule.domains?.length) badges.push(`domain:${rule.domains.slice(0, 2).join(",")}`);
  if (rule.domain_suffix?.length) badges.push(`suffix:${rule.domain_suffix.slice(0, 2).join(",")}`);
  if (rule.domain_keyword?.length) badges.push(`kw:${rule.domain_keyword.slice(0, 2).join(",")}`);
  if (rule.domain_regex?.length) badges.push(`regex:${rule.domain_regex.length}`);
  if (rule.ip_cidr?.length) badges.push(`ip:${rule.ip_cidr.slice(0, 2).join(",")}`);
  if (rule.source_ip_cidr?.length) badges.push(`src:${rule.source_ip_cidr.slice(0, 2).join(",")}`);
  if (rule.ip_is_private) badges.push("private-ip");
  if (rule.network?.length) badges.push(`net:${rule.network.join("/")}`);
  if (rule.port?.length) badges.push(`port:${rule.port.join(",")}`);
  if (rule.port_range?.length) badges.push(`range:${rule.port_range.join(",")}`);
  if (rule.source_port?.length) badges.push(`sport:${rule.source_port.join(",")}`);
  if (rule.protocol?.length) badges.push(`proto:${rule.protocol.join(",")}`);
  if (rule.process_name?.length) badges.push(`proc:${rule.process_name.slice(0, 2).join(",")}`);
  if (rule.process_path?.length) badges.push(`path:${rule.process_path.length}`);
  if (rule.inbound?.length) badges.push(`in:${rule.inbound.join(",")}`);
  if (rule.rule_set?.length) badges.push(`set:${rule.rule_set.join(",")}`);
  if (rule.package_name?.length) badges.push(`pkg:${rule.package_name.slice(0, 2).join(",")}`);
  return badges;
}

export function RoutingView({ isActive = true }: { isActive?: boolean } = {}) {
  const { routing, refreshAll, storeRevision, loadingRoutingProfile, tr } = useAppStore();
  const [retrying, setRetrying] = useState(false);
  if (routing) return <RoutingEditor isActive={isActive} routing={routing} />;

  // A failed first fetch must never let the default template overwrite a real profile.
  const loading = retrying || loadingRoutingProfile || storeRevision === 0;
  return (
    <Card>
      <CardContent className="flex flex-wrap items-center gap-3 p-4">
        <p role="status">{tr(loading ? "common.loadingView" : "routing.awaitingProfile")}</p>
        <Button
          type="button"
          variant="outline"
          disabled={loading}
          onClick={() => {
            setRetrying(true);
            void refreshAll().finally(() => setRetrying(false));
          }}
        >
          <RefreshCw className="mr-1.5 h-4 w-4" aria-hidden="true" />
          {tr("action.refresh")}
        </Button>
      </CardContent>
    </Card>
  );
}

// Keep local edits across background refreshes, including the rule objects
// used by the open inspector when only unrelated fields (e.g. mode) changed.
function mergeRoutingRefresh(draft: RoutingProfile, before: RoutingProfile, incoming: RoutingProfile) {
  const merged = { ...draft };
  const keys = new Set([...Object.keys(before), ...Object.keys(incoming)] as (keyof RoutingProfile)[]);
  for (const key of keys) {
    const oldValue = JSON.stringify(before[key]);
    if (JSON.stringify(incoming[key]) !== oldValue && JSON.stringify(draft[key]) === oldValue) {
      Object.assign(merged, { [key]: incoming[key] });
    }
  }
  return merged;
}

function RoutingEditor({ isActive, routing }: { isActive: boolean; routing: RoutingProfile }) {
  const {
    activeTab,
    activeProfileId,
    navigateTo,
    pendingAnchor,
    consumePendingAnchor,
    pendingAction,
    consumePendingAction,
    tr,
    locale,
    routingWritePending,
    ruleSets,
    status,
    isTunActive,
    tailscaleEnabled,
    nodes,
    groups,
    listeners,
    refreshAll,
    notify,
    registerUnsavedGuard,
  } = useAppStore();
  const idPrefix = useId();
  const [draft, setDraft] = useState<RoutingProfile>(routing);
  const [editingFilter, setEditingFilter] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [profileChanging, setProfileChanging] = useState(false);
  const [syncingRuleSets, setSyncingRuleSets] = useState(false);
  const [qrModalOpen, setQrModalOpen] = useState(false);
  const [tailscaleExpandSignal, setTailscaleExpandSignal] = useState(0);

  // Consume cross-tab anchor jumps (e.g. Overview "Configure Tailscale" -> #routing-tailscale)
  useEffect(() => {
    if (!isActive || !pendingAnchor || !pendingAnchor.startsWith("routing-")) return;
    let cancelled = false;
    let attempts = 0;
    let retryTimer: number | undefined;
    const tryJump = () => {
      if (cancelled) return;
      if (document.getElementById(pendingAnchor)) {
        const anchor = consumePendingAnchor(pendingAnchor);
        if (!anchor) return;
        if (anchor === "routing-tailscale") {
          setTailscaleExpandSignal((n) => n + 1);
        }
        window.requestAnimationFrame(() => scrollToAnchorElement(anchor, true));
        return;
      }
      if (++attempts < 25) {
        retryTimer = window.setTimeout(tryJump, 60);
      } else {
        consumePendingAnchor(pendingAnchor);
      }
    };
    retryTimer = window.setTimeout(tryJump, 30);
    return () => {
      cancelled = true;
      if (retryTimer !== undefined) window.clearTimeout(retryTimer);
    };
  }, [isActive, pendingAnchor, consumePendingAnchor]);

  const adsRuleReady = useMemo(() => isRuleSetReady(ruleSets, "geosite-category-ads-all"), [ruleSets]);
  const cnRuleReady = useMemo(
    () => isRuleSetReady(ruleSets, "geosite-cn") && isRuleSetReady(ruleSets, "geoip-cn"),
    [ruleSets],
  );
  const notCnRuleReady = useMemo(() => isRuleSetReady(ruleSets, "geosite-geolocation-!cn"), [ruleSets]);
  const gfwRuleReady = useMemo(() => isRuleSetReady(ruleSets, "geosite-gfw"), [ruleSets]);
  const effectiveRuleStrategy: "whitelist" | "blacklist" | "custom" =
    draft.rule_strategy === "blacklist" || draft.rule_strategy === "custom"
      ? draft.rule_strategy
      : draft.rule_strategy === "whitelist"
        ? "whitelist"
        : draft.bypass_cn === false
          ? "custom"
          : "whitelist";
  const selectedBlacklistKey: "not_cn" | "gfw" = draft.blacklist_rule_set === "gfw" ? "gfw" : "not_cn";
  const selectedBlacklistTag = selectedBlacklistKey === "gfw" ? "geosite-gfw" : "geosite-geolocation-!cn";
  const blacklistRuleReady = selectedBlacklistKey === "gfw" ? gfwRuleReady : notCnRuleReady;
  const effectiveOutagePolicy: "kill_switch" | "keep_retrying" | "direct_fallback" =
    draft.outage_policy === "keep_retrying" || draft.outage_policy === "direct_fallback"
      ? draft.outage_policy
      : draft.outage_policy === "kill_switch"
        ? "kill_switch"
        : draft.kill_switch === false
          ? "keep_retrying"
          : "kill_switch";

  const needsRuleSetRefreshRef = useRef(false);
  needsRuleSetRefreshRef.current =
    !adsRuleReady ||
    !cnRuleReady ||
    (draft.mode === "rule" && effectiveRuleStrategy === "blacklist" && !blacklistRuleReady);

  // When visiting Routing tab while built-in .srs files are still marked unsynced (e.g. background
  // auto-sync just finished after connecting), refresh once so switches unlock immediately.
  useEffect(() => {
    if (activeTab === "routing" && needsRuleSetRefreshRef.current) {
      void refreshAll();
    }
  }, [activeTab, refreshAll]);

  const handleQuickSyncRuleSets = async () => {
    setSyncingRuleSets(true);
    try {
      const res = await api.syncRuleSets();
      await refreshAll();
      const errEntries = Object.entries(res.errors || {});
      const syncedCount = res.synced_count ?? res.rule_sets.filter((r) => r.synced).length;
      if (errEntries.length > 0) {
        notify(
          `${tr("settings.rulesetsSyncPartial", { count: syncedCount, failed: errEntries.length })} (${errEntries[0][0]}: ${errEntries[0][1]})`,
          "warning",
        );
      } else {
        notify(tr("settings.rulesetsSyncedReloaded", { count: syncedCount }));
      }
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setSyncingRuleSets(false);
    }
  };

  const [ruleModalOpen, setRuleModalOpen] = useState(false);
  const [editingRuleIdx, setEditingRuleIdx] = useState<number | null>(null);
  const [reorderStatus, setReorderStatus] = useState("");
  const [dragIndex, setDragIndex] = useState<number | null>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const holdTimerRef = useRef<number | null>(null);
  const activeDragRef = useRef<number | null>(null);
  const dragStartedAtRef = useRef<number>(0);

  useEffect(() => {
    if (isActive && pendingAction === "quick-create:rule" && consumePendingAction("quick-create:rule")) {
      setEditingRuleIdx(null);
      setRuleModalOpen(true);
    }
  }, [isActive, pendingAction, consumePendingAction]);

  useEffect(() => {
    const onQuickCreate = (e: Event) => {
      if ((e as CustomEvent<string>).detail === "rule") {
        setEditingRuleIdx(null);
        setRuleModalOpen(true);
      }
    };
    window.addEventListener("prismray-quick-create", onQuickCreate);
    return () => window.removeEventListener("prismray-quick-create", onQuickCreate);
  }, []);

  const isAndroid = androidBridge.available() || Boolean(status?.android_mode);
  const isMobile = useIsMobile();
  const [presetsOpen, setPresetsOpen] = useState(false);
  const presetsMenuRef = useRef<HTMLDivElement>(null);
  const holdOriginRef = useRef<{ x: number; y: number } | null>(null);

  const baselineProfile = useMemo<RoutingProfile>(() => {
    const strategy: "whitelist" | "blacklist" | "custom" =
      routing.rule_strategy === "blacklist" || routing.rule_strategy === "custom" || routing.rule_strategy === "whitelist"
        ? routing.rule_strategy
        : routing.bypass_cn === false
          ? "custom"
          : "whitelist";
    const outagePolicy: "kill_switch" | "keep_retrying" | "direct_fallback" =
      routing.outage_policy === "kill_switch" ||
      routing.outage_policy === "keep_retrying" ||
      routing.outage_policy === "direct_fallback"
        ? routing.outage_policy
        : routing.kill_switch === false
          ? "keep_retrying"
          : "kill_switch";
    const hijackDns = routing.hijack_dns !== false;
    return {
      ...DEFAULT_PROFILE,
      ...routing,
      rule_strategy: strategy,
      blacklist_rule_set: routing.blacklist_rule_set === "gfw" ? "gfw" : "not_cn",
      custom_final_outbound:
        routing.custom_final_outbound === "direct" || routing.custom_final_outbound === "proxy"
          ? routing.custom_final_outbound
          : routing.bypass_cn === false
            ? "proxy"
            : "direct",
      bypass_cn: strategy === "whitelist",
      bypass_proxy_nodes: Boolean(routing.bypass_proxy_nodes),
      bypass_proxy_nodes_auto_reload: Boolean(routing.bypass_proxy_nodes && routing.bypass_proxy_nodes_auto_reload),
      webrtc_mode: routing.webrtc_mode || "block",
      webrtc_exempt_p2p: Boolean(routing.webrtc_exempt_p2p),
      pre_resolve_ipv4: Boolean(routing.pre_resolve_ipv4),
      hijack_dns: hijackDns,
      fake_ip: hijackDns ? Boolean(routing.fake_ip) : false,
      fake_ip_filter: routing.fake_ip_filter || [],
      outage_policy: outagePolicy,
      kill_switch: outagePolicy === "kill_switch",
      per_app_packages: routing.per_app_packages || [],
      custom_rules_enabled: routing.custom_rules_enabled !== false,
      custom_rules: routing.custom_rules || [],
    };
  }, [routing]);

  const isDirty = useMemo(() => !isRoutingProfileEqual(draft, baselineProfile), [draft, baselineProfile]);
  const isDefault = useMemo(() => isRoutingProfileEqual(draft, DEFAULT_PROFILE), [draft]);

  // refreshAll returns new objects even when only node or rule-set status changed.
  const previousBaseline = useRef<{ id: string; profile: RoutingProfile } | null>(null);
  const submittedDraft = useRef<RoutingProfile | null>(null);
  useEffect(() => {
    const previous = previousBaseline.current;
    previousBaseline.current = { id: activeProfileId, profile: baselineProfile };
    const submitted = submittedDraft.current;
    if (!saving) submittedDraft.current = null;
    if (!previous || previous.id !== activeProfileId) {
      setDraft(baselineProfile);
      setEditingFilter(null);
    } else if (!isRoutingProfileEqual(previous.profile, baselineProfile)) {
      setDraft((current) =>
        current === submitted ? baselineProfile : mergeRoutingRefresh(current, submitted ?? previous.profile, baselineProfile),
      );
    }
  }, [activeProfileId, baselineProfile, saving]);

  useLayer({
    open: presetsOpen && !isMobile,
    panel: presetsMenuRef,
    onDismiss: () => setPresetsOpen(false),
  });

  const reorderRule = (fromIndex: number, toIndex: number) => {
    if (fromIndex === toIndex || toIndex < 0 || toIndex >= draft.custom_rules.length) return;
    const ruleName = draft.custom_rules[fromIndex]?.name || `Rule #${fromIndex + 1}`;
    setDraft((prev) => {
      const next = [...prev.custom_rules];
      const [item] = next.splice(fromIndex, 1);
      if (!item) return prev;
      next.splice(toIndex, 0, item);
      return { ...prev, custom_rules: next };
    });
    setReorderStatus(tr("routing.reorderedNotice", { name: ruleName, pos: toIndex + 1 }));
  };

  const reorderRuleRef = useRef(reorderRule);
  reorderRuleRef.current = reorderRule;

  const clearHoldTimer = () => {
    holdOriginRef.current = null;
    if (holdTimerRef.current !== null) {
      window.clearTimeout(holdTimerRef.current);
      holdTimerRef.current = null;
    }
  };

  useEffect(() => () => clearHoldTimer(), []);

  useEffect(() => {
    if (dragIndex === null) return;
    const onPointerMove = (e: PointerEvent) => {
      const currentIdx = activeDragRef.current;
      if (currentIdx === null || !listRef.current) return;
      const rows = Array.from(listRef.current.querySelectorAll<HTMLElement>("[data-rule-row]"));
      for (const row of rows) {
        const idxAttr = Number(row.dataset.ruleRow);
        if (!Number.isFinite(idxAttr) || idxAttr === currentIdx) continue;
        const rect = row.getBoundingClientRect();
        const mid = rect.top + rect.height / 2;
        if ((currentIdx < idxAttr && e.clientY > mid) || (currentIdx > idxAttr && e.clientY < mid)) {
          reorderRuleRef.current(currentIdx, idxAttr);
          activeDragRef.current = idxAttr;
          setDragIndex(idxAttr);
          break;
        }
      }
    };

    const endDrag = () => {
      clearHoldTimer();
      if (activeDragRef.current !== null) {
        activeDragRef.current = null;
        setDragIndex(null);
      }
    };

    window.addEventListener("pointermove", onPointerMove);
    window.addEventListener("pointerup", endDrag);
    window.addEventListener("pointercancel", endDrag);
    return () => {
      window.removeEventListener("pointermove", onPointerMove);
      window.removeEventListener("pointerup", endDrag);
      window.removeEventListener("pointercancel", endDrag);
    };
  }, [dragIndex !== null]);

  const startDrag = (idx: number) => {
    activeDragRef.current = idx;
    dragStartedAtRef.current = Date.now();
    setDragIndex(idx);
  };

  const handleRowPointerDown = (idx: number, e: React.PointerEvent<HTMLDivElement>) => {
    const target = e.target as HTMLElement;
    if (target.closest("button, input, select, [role='switch']")) return;
    if (holdTimerRef.current !== null) window.clearTimeout(holdTimerRef.current);
    holdOriginRef.current = { x: e.clientX, y: e.clientY };
    holdTimerRef.current = window.setTimeout(() => {
      holdOriginRef.current = null;
      startDrag(idx);
    }, 200);
  };

  const handleRowPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    const origin = holdOriginRef.current;
    if (!origin || holdTimerRef.current === null) return;
    if (Math.hypot(e.clientX - origin.x, e.clientY - origin.y) > 8) {
      clearHoldTimer();
    }
  };

  const updateRule = (index: number, patch: Partial<RoutingRule>) => {
    setDraft((prev) => ({
      ...prev,
      custom_rules: prev.custom_rules.map((r, i) => (i === index ? { ...r, ...patch } : r)),
    }));
  };

  const moveRule = (index: number, delta: -1 | 1) => {
    reorderRule(index, index + delta);
  };

  const openAddRuleModal = () => {
    setEditingRuleIdx(null);
    setRuleModalOpen(true);
  };

  const openEditRuleModal = (index: number) => {
    setEditingRuleIdx(index);
    setRuleModalOpen(true);
  };

  const handleModalSave = (savedRule: RoutingRule) => {
    setDraft((prev) => {
      if (editingRuleIdx === null) {
        return { ...prev, custom_rules: [...prev.custom_rules, savedRule] };
      }
      return {
        ...prev,
        custom_rules: prev.custom_rules.map((r, i) => (i === editingRuleIdx ? savedRule : r)),
      };
    });
    setRuleModalOpen(false);
    setEditingRuleIdx(null);
    notify(tr("routing.ruleSaved"));
  };

  const removeRule = (index: number) => {
    setDraft((prev) => ({
      ...prev,
      custom_rules: prev.custom_rules.filter((_, i) => i !== index),
    }));
  };

  const handleSave = async (): Promise<boolean> => {
    if (saving || profileChanging || routingWritePending) return false;
    setSaving(true);
    try {
      const payload: RoutingProfile = {
        ...draft,
        rule_strategy: effectiveRuleStrategy,
        blacklist_rule_set: selectedBlacklistKey,
        custom_final_outbound: draft.custom_final_outbound === "direct" ? "direct" : "proxy",
        bypass_cn: effectiveRuleStrategy === "whitelist",
        bypass_proxy_nodes: Boolean(draft.bypass_proxy_nodes),
        bypass_proxy_nodes_auto_reload: Boolean(draft.bypass_proxy_nodes && draft.bypass_proxy_nodes_auto_reload),
        pre_resolve_ipv4: Boolean(draft.pre_resolve_ipv4),
        hijack_dns: draft.hijack_dns !== false,
        fake_ip: draft.hijack_dns === false ? false : Boolean(draft.fake_ip),
        outage_policy: effectiveOutagePolicy,
        kill_switch: effectiveOutagePolicy === "kill_switch",
        webrtc_exempt_p2p: Boolean(draft.webrtc_exempt_p2p),
        allow_lan_broadcast: Boolean(draft.bypass_lan && draft.allow_lan_broadcast),
        custom_rules_enabled: draft.custom_rules_enabled !== false,
      };
      const prevRouting = routing;
      const hasEnabledPackageRule = (p: RoutingProfile | null | undefined) =>
        Boolean(
          p?.custom_rules_enabled !== false &&
            p?.custom_rules?.some((r) => r.enabled && (r.package_name?.length ?? 0) > 0),
        );
      const vpnLayerChanged =
        isAndroid &&
        prevRouting != null &&
        (Boolean(prevRouting.bypass_lan) !== Boolean(payload.bypass_lan) ||
          Boolean(prevRouting.bypass_lan && prevRouting.allow_lan_broadcast) !== Boolean(payload.allow_lan_broadcast) ||
          (prevRouting.per_app_mode || "all") !== (payload.per_app_mode || "all") ||
          JSON.stringify(prevRouting.per_app_packages || []) !== JSON.stringify(payload.per_app_packages || []) ||
          hasEnabledPackageRule(prevRouting) !== hasEnabledPackageRule(payload));

      await api.saveRouting(payload);
      submittedDraft.current = draft;
      await refreshAll();

      if (vpnLayerChanged && androidBridge.getVpnStatus()?.active) {
        androidBridge.prepareAndStartVpn({
          per_app_mode: payload.per_app_mode || "all",
          per_app_packages: payload.per_app_packages || [],
          bypass_lan: payload.bypass_lan,
          allow_lan_broadcast: payload.allow_lan_broadcast,
        });
        notify(
          locale === "zh-CN"
            ? "路由策略已保存，正在刷新 Android VPN 路由…"
            : "Routing policy saved, refreshing Android VPN routes…",
        );
      } else {
        notify(locale === "zh-CN" ? "路由策略已保存" : "Routing policy saved");
      }
      return true;
    } catch (err) {
      notify(formatApiError(err), "error");
      return false;
    } finally {
      setSaving(false);
    }
  };

  const isDirtyRef = useRef(isDirty);
  isDirtyRef.current = isDirty;
  const handleSaveRef = useRef(handleSave);
  handleSaveRef.current = handleSave;

  useEffect(() => {
    registerUnsavedGuard("routing", {
      isDirty: () => isDirtyRef.current,
      isBusy: () => saving || profileChanging || ruleModalOpen || qrModalOpen,
      save: () => handleSaveRef.current(),
      discard: () => {
        // Tab panes stay mounted, including their raw text input drafts.
        setDraft(baselineProfile);
        setEditingFilter(null);
      },
    });
    return () => registerUnsavedGuard("routing", null);
  }, [registerUnsavedGuard, baselineProfile, saving, profileChanging, ruleModalOpen, qrModalOpen]);

  const handleResetDefault = () => {
    setDraft(DEFAULT_PROFILE);
    notify(tr("routing.resetDone"));
  };

  type RulePresetId = "all" | "ai" | "google" | "github" | "steam" | "social" | "apple_cn" | "cdn";

  const buildRulePreset = (preset: Exclude<RulePresetId, "all">): { rules: RoutingRule[]; replaceIds: string[] } => {
    if (preset === "ai") {
      return {
        replaceIds: ["preset-ai-services", "preset-google-ai"],
        rules: [
          {
            id: "preset-ai-services",
            name:
              locale === "zh-CN"
                ? "AI 服务（OpenAI / Claude / Gemini / Cursor / Antigravity）"
                : "AI Services (OpenAI / Claude / Gemini / Cursor / Antigravity)",
            enabled: true,
            domain_suffix: [
              "openai.com",
              "chatgpt.com",
              "oaistatic.com",
              "oaiusercontent.com",
              "anthropic.com",
              "claude.ai",
              "claude.com",
              "gemini.google.com",
              "aistudio.google.com",
              "generativelanguage.googleapis.com",
              "deepmind.google",
              "notebooklm.google.com",
              "labs.google",
              "antigravity.google",
              "antigravity.google.com",
              "jetski-webchannel.googleapis.com",
              "aicode.googleapis.com",
              "cloudcode-pa.googleapis.com",
              "daily-cloudcode-pa.googleapis.com",
              "cursor.sh",
              "cursor.com",
              "perplexity.ai",
              "x.ai",
              "grok.com",
              "githubcopilot.com",
              "poe.com",
            ],
            outbound: "proxy",
          },
        ],
      };
    }

    if (preset === "google") {
      // Ordered from most-specific subdomains (Play / YouTube) to broad core domains
      // so users can route AI or Play to dedicated nodes/groups without being shadowed by google.com.
      return {
        replaceIds: [
          "preset-google-proxy",
          "preset-google-play",
          "preset-google-youtube",
          "preset-google-core",
        ],
        rules: [
          {
            id: "preset-google-play",
            name: locale === "zh-CN" ? "Google Play 商店与下载（代理）" : "Google Play Store & Downloads (Proxy)",
            enabled: true,
            domain_suffix: [
              "play.google.com",
              "play.googleapis.com",
              "play-fe.googleapis.com",
              "playatoms-pa.googleapis.com",
              "play-lh.googleusercontent.com",
              "android.clients.google.com",
              "android.googleapis.com",
              "android.com",
              "gvt1.com",
              "gvt2.com",
              "gvt3.com",
              "gvt1-cn.com",
              "gvt2-cn.com",
              "xn--ngstr-lra8j.com",
              "dl.google.com",
              "services.googleapis.cn",
              "payments.google.com",
              "pay.google.com",
            ],
            outbound: "proxy",
          },
          {
            id: "preset-google-youtube",
            name: locale === "zh-CN" ? "YouTube 流媒体（代理）" : "YouTube Streaming (Proxy)",
            enabled: true,
            domain_suffix: [
              "youtube.com",
              "youtu.be",
              "googlevideo.com",
              "ytimg.com",
              "ggpht.com",
            ],
            outbound: "proxy",
          },
          {
            id: "preset-google-core",
            name: locale === "zh-CN" ? "Google 核心与 Firebase（代理）" : "Google Core & Firebase (Proxy)",
            enabled: true,
            domain_suffix: [
              "google.com",
              "google.com.hk",
              "googleapis.com",
              "gstatic.com",
              "googleusercontent.com",
              "gmail.com",
              "googlemail.com",
              "firebaseio.com",
              "firebaseapp.com",
              "g.co",
              "goo.gl",
            ],
            outbound: "proxy",
          },
        ],
      };
    }

    if (preset === "github") {
      return {
        replaceIds: ["preset-github-dev"],
        rules: [
          {
            id: "preset-github-dev",
            name: locale === "zh-CN" ? "GitHub 与开发者生态（代理）" : "GitHub & Developer Ecosystem (Proxy)",
            enabled: true,
            domain_suffix: [
              "github.com",
              "githubusercontent.com",
              "githubassets.com",
              "github.io",
              "ghcr.io",
              "docker.io",
              "docker.com",
              "huggingface.co",
              "hf.co",
              "npmjs.org",
              "npmjs.com",
              "pypi.org",
              "files.pythonhosted.org",
              "crates.io",
              "pkg.go.dev",
              "proxy.golang.org",
              "stackoverflow.com",
              "vercel.com",
            ],
            outbound: "proxy",
          },
        ],
      };
    }

    if (preset === "steam") {
      return {
        replaceIds: [
          "preset-steam-download-direct",
          "preset-steam-game-ports-direct",
          "preset-steam-store-proxy",
        ],
        rules: [
          {
            id: "preset-steam-download-direct",
            name: locale === "zh-CN" ? "Steam 下载与本地 CDN（直连）" : "Steam Downloads & CDN (Direct)",
            enabled: true,
            domain_suffix: [
              "steamserver.net",
              "steamcontent.com",
              "dl.steam.clngaa.com",
              "st.dl.eccdnx.com",
              "st.dl.bscstorage.net",
              "steampipe.akamaized.net",
            ],
            outbound: "direct",
          },
          {
            id: "preset-steam-game-ports-direct",
            name: locale === "zh-CN" ? "Steam 游戏联机端口（直连）" : "Steam Game Ports (Direct)",
            enabled: true,
            port_range: ["27015:27050"],
            outbound: "direct",
          },
          {
            id: "preset-steam-store-proxy",
            name: locale === "zh-CN" ? "Steam 登录 / 商店 / 社区（代理）" : "Steam Login/Store/Community (Proxy)",
            enabled: true,
            domain_suffix: [
              "steampowered.com",
              "steamcommunity.com",
              "steamstatic.com",
              "steamcommunity-a.akamaihd.net",
              "steamgames.com",
              "steamusercontent.com",
              "s.team",
            ],
            outbound: "proxy",
          },
        ],
      };
    }

    if (preset === "social") {
      return {
        replaceIds: ["preset-social-streaming", "preset-telegram-ip-proxy"],
        rules: [
          {
            id: "preset-social-streaming",
            name:
              locale === "zh-CN"
                ? "通讯与海外流媒体（Telegram / Discord / Netflix / Spotify / X）"
                : "Messaging & Streaming (Telegram / Discord / Netflix / Spotify / X)",
            enabled: true,
            domain_suffix: [
              "t.me",
              "telegram.org",
              "telegram.me",
              "telegra.ph",
              "telesco.pe",
              "discord.com",
              "discord.gg",
              "discordapp.com",
              "discordapp.net",
              "discord.media",
              "netflix.com",
              "netflix.net",
              "nflxvideo.net",
              "nflximg.net",
              "nflxso.net",
              "spotify.com",
              "scdn.co",
              "spotifycdn.com",
              "x.com",
              "twitter.com",
              "twimg.com",
              "t.co",
            ],
            outbound: "proxy",
          },
          {
            id: "preset-telegram-ip-proxy",
            name: locale === "zh-CN" ? "Telegram 直连 IP 段（代理）" : "Telegram Direct IP Ranges (Proxy)",
            enabled: true,
            ip_cidr: [
              "91.108.4.0/22",
              "91.108.8.0/22",
              "91.108.12.0/22",
              "91.108.16.0/22",
              "91.108.20.0/22",
              "91.108.56.0/22",
              "149.154.160.0/20",
            ],
            outbound: "proxy",
          },
        ],
      };
    }

    if (preset === "apple_cn") {
      return {
        replaceIds: ["preset-apple-ms-cn-direct"],
        rules: [
          {
            id: "preset-apple-ms-cn-direct",
            name:
              locale === "zh-CN"
                ? "Apple / Microsoft 下载与国内常用直连"
                : "Apple / Microsoft Downloads & CN Direct",
            enabled: true,
            domain_suffix: [
              "mzstatic.com",
              "apple-dns.net",
              "cdn-apple.com",
              "itunes.apple.com",
              "updates.cdn-apple.com",
              "swcdn.apple.com",
              "icloud-content.com",
              "push.apple.com",
              "windowsupdate.com",
              "update.microsoft.com",
              "download.microsoft.com",
              "msftconnecttest.com",
              "msftncsi.com",
              "dl.delivery.mp.microsoft.com",
              "alipay.com",
              "alicdn.com",
              "weixin.qq.com",
              "qq.com",
              "taobao.com",
              "jd.com",
              "bilibili.com",
              "hdslb.com",
              "12306.cn",
              "gov.cn",
            ],
            outbound: "direct",
          },
        ],
      };
    }

    const lbGroup = groups.find((g) => {
      const s = (g.strategy || "").trim().toLowerCase();
      return s === "loadbalance" || s === "load-balance" || s === "hash";
    });
    return {
      replaceIds: ["preset-cdn-loadbalance"],
      rules: [
        {
          id: "preset-cdn-loadbalance",
          name: locale === "zh-CN" ? "CDN 与开源镜像并发均衡" : "CDN & Open-Source Mirrors (LB)",
          enabled: true,
          domain_suffix: [
            "jsdelivr.net",
            "unpkg.com",
            "cdnjs.cloudflare.com",
            "raw.githubusercontent.com",
            "objects.githubusercontent.com",
            "pypi.org",
            "files.pythonhosted.org",
            "registry.npmjs.org",
            "crates.io",
            "static.crates.io",
          ],
          outbound: lbGroup ? lbGroup.id : "proxy",
        },
      ],
    };
  };

  const applyRulePreset = (preset: RulePresetId) => {
    setPresetsOpen(false);
    if (preset === "all") {
      const suites: Array<Exclude<RulePresetId, "all">> = [
        "ai",
        "google",
        "github",
        "steam",
        "social",
        "apple_cn",
      ];
      const allRules: RoutingRule[] = [];
      const replaceIds = new Set<string>();
      for (const s of suites) {
        const built = buildRulePreset(s);
        allRules.push(...built.rules);
        for (const id of built.replaceIds) replaceIds.add(id);
      }
      setDraft((prev) => {
        const filtered = prev.custom_rules.filter((r) => !r.id || !replaceIds.has(r.id));
        return { ...prev, custom_rules: [...allRules, ...filtered] };
      });
      notify(tr("routing.presetAdded", { name: tr("routing.presetAllCommon") }));
      return;
    }

    const built = buildRulePreset(preset);
    const replaceIds = new Set(built.replaceIds);
    setDraft((prev) => {
      const filtered = prev.custom_rules.filter((r) => !r.id || !replaceIds.has(r.id));
      return { ...prev, custom_rules: [...built.rules, ...filtered] };
    });
    const labelMap: Record<Exclude<RulePresetId, "all">, string> = {
      ai: tr("routing.presetAi"),
      google: tr("routing.presetGoogle"),
      github: tr("routing.presetGithubDev"),
      steam: tr("routing.presetSteam"),
      social: tr("routing.presetSocialStreaming"),
      apple_cn: tr("routing.presetAppleMsDirect"),
      cdn: tr("routing.presetCdnLb"),
    };
    notify(tr("routing.presetAdded", { name: labelMap[preset] }));
  };

  const rulePresetMenuItems: Array<{ id: RulePresetId; title: string; desc: string; highlight?: boolean }> = [
    {
      id: "all",
      title: tr("routing.presetAllCommon"),
      desc: tr("routing.presetAllCommonDesc"),
      highlight: true,
    },
    { id: "ai", title: tr("routing.presetAi"), desc: tr("routing.presetAiDesc") },
    { id: "google", title: tr("routing.presetGoogle"), desc: tr("routing.presetGoogleDesc") },
    { id: "github", title: tr("routing.presetGithubDev"), desc: tr("routing.presetGithubDevDesc") },
    { id: "steam", title: tr("routing.presetSteam"), desc: tr("routing.presetSteamDesc") },
    { id: "social", title: tr("routing.presetSocialStreaming"), desc: tr("routing.presetSocialStreamingDesc") },
    { id: "apple_cn", title: tr("routing.presetAppleMsDirect"), desc: tr("routing.presetAppleMsDirectDesc") },
    { id: "cdn", title: tr("routing.presetCdnLb"), desc: tr("routing.presetCdnLbDesc") },
  ];

  const anchorItems = [
    { id: "routing-mode", label: tr("routing.anchorMode") },
    { id: "routing-dns", label: tr("routing.anchorDns") },
    { id: "routing-dns-diag", label: tr("dnsDiag.tabDns") },
    ...(isAndroid ? [{ id: "routing-per-app", label: tr("routing.anchorPerApp") }] : []),
    { id: "routing-tailscale", label: tr("routing.anchorTailscale") },
    { id: "routing-rules", label: tr("routing.anchorRules") },
  ];

  return (
    <div inert={profileChanging || routingWritePending} aria-busy={profileChanging || routingWritePending} className="flex flex-col md:flex-row md:items-start gap-4">
      <div className="flex-1 min-w-0 space-y-5">
      {/* Unified Sticky Top Bar (Desktop sticky; mobile flows normally so it never clips under mobile header) */}
      <div className="md:sticky md:top-0 md:z-20 rounded-[10px] border border-border bg-card/95 px-3 py-2.5 backdrop-blur space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex min-w-0 items-center gap-2">
            <Route className="h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
            <h2 className="truncate text-base font-semibold text-foreground">{tr("routing.title")}</h2>
            {isDirty ? (
              <span className="shrink-0 whitespace-nowrap badge-radius border border-amber-500/40 bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-600 dark:text-amber-400">
                {tr("routing.unsavedBadge")}
              </span>
            ) : null}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <ProfileSwitcher compact draftLocked={isDirty || saving || routingWritePending} onChanging={setProfileChanging} />
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setQrModalOpen(true)}
            >
              <QrCode className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
              {tr("routing.qrShareBtn")}
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={isDefault || saving}
              onClick={handleResetDefault}
            >
              <RotateCcw className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
              {tr("routing.resetDefault")}
            </Button>
            <Button
              type="button"
              size="sm"
              disabled={!isDirty || saving || routingWritePending}
              onClick={() => void handleSave()}
              className="disabled:bg-muted disabled:text-muted-foreground disabled:border disabled:border-border disabled:opacity-100"
            >
              <Save className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
              {tr("action.save")}
            </Button>
          </div>
        </div>
        <SectionAnchorBar embedded ariaLabel={tr("routing.anchorNav")} items={anchorItems} />
      </div>

      {/* Mode & Preset Switches & DNS */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <section id="routing-mode" tabIndex={-1} className="scroll-mt-28 outline-none">
          <Card className="h-full">
            <CardHeader className="pb-3">
              <CardTitle className="text-base">{tr("overview.mode")}</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid grid-cols-3 gap-2">
                {(
                  [
                    { id: "rule", label: tr("routing.modeRule") },
                    { id: "global", label: tr("routing.modeGlobal") },
                    { id: "direct", label: tr("routing.modeDirect") },
                  ] as const
                ).map((item) => (
                  <InlineButton
                    key={item.id}
                    type="button"
                    onClick={() => setDraft((prev) => ({ ...prev, mode: item.id }))}
                    className={[
                      "rounded-xl border px-3 py-2 text-xs font-semibold transition-colors",
                      draft.mode === item.id
                        ? "border-primary bg-primary/15 text-primary"
                        : "bg-background text-muted-foreground hover:text-foreground",
                    ].join(" ")}
                  >
                    {item.label}
                  </InlineButton>
                ))}
              </div>

              <div className="space-y-3 border-t pt-3">
                {!adsRuleReady ||
                !cnRuleReady ||
                (draft.mode === "rule" && effectiveRuleStrategy === "blacklist" && !blacklistRuleReady) ? (
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-xs">
                    <span className="min-w-0 flex-1 leading-snug text-amber-700 dark:text-amber-300">
                      {tr("routing.srsSyncNeededDesc")}
                    </span>
                    <div className="flex shrink-0 items-center gap-1.5">
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        onClick={() => navigateTo("settings", "settings-cores")}
                        className="h-7 shrink-0 px-2 text-[11px] text-amber-700 hover:bg-amber-500/15 dark:text-amber-300"
                      >
                        {tr("routing.manageRulesetsBtn")}
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={syncingRuleSets}
                        onClick={() => void handleQuickSyncRuleSets()}
                        className="h-7 shrink-0 border-amber-500/40 bg-background/80 px-2.5 text-[11px]"
                      >
                        <RefreshCw className={`mr-1.5 h-3 w-3 ${syncingRuleSets ? "animate-spin" : ""}`} aria-hidden="true" />
                        {syncingRuleSets ? tr("routing.syncingSrs") : tr("routing.syncSrsNow")}
                      </Button>
                    </div>
                  </div>
                ) : null}
                <div className="flex items-center justify-between gap-2 text-sm">
                  <div className="flex min-w-0 items-center gap-1.5">
                    <span className={!adsRuleReady ? "text-muted-foreground" : ""}>{tr("routing.blockAds")}</span>
                    {!adsRuleReady ? (
                      <span className="shrink-0 whitespace-nowrap badge-radius border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-medium text-amber-600 dark:text-amber-400">
                        {tr("routing.srsRequiredBadge")}
                      </span>
                    ) : null}
                  </div>
                  <Switch
                    aria-label={tr("routing.blockAds")}
                    disabled={!adsRuleReady}
                    checked={adsRuleReady && draft.block_ads}
                    onCheckedChange={(checked) => setDraft((prev) => ({ ...prev, block_ads: checked }))}
                  />
                </div>
                <div className="flex items-center justify-between gap-2 text-sm">
                  <span>{tr("routing.bypassLan")}</span>
                  <Switch
                    aria-label={tr("routing.bypassLan")}
                    checked={draft.bypass_lan}
                    onCheckedChange={(checked) =>
                      setDraft((prev) => ({
                        ...prev,
                        bypass_lan: checked,
                        allow_lan_broadcast: checked ? Boolean(prev.allow_lan_broadcast) : false,
                      }))
                    }
                  />
                </div>
                <div className="flex items-center justify-between gap-3 rounded-lg border border-border/60 bg-muted/25 px-3 py-2 text-sm">
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5">
                      <span className="font-medium text-foreground">{tr("routing.allowLanBroadcast")}</span>
                      <HelpTip
                        ariaLabel={tr("routing.allowLanBroadcast")}
                        text={tr("routing.allowLanBroadcastHint")}
                      />
                    </div>
                  </div>
                  <Switch
                    className="shrink-0"
                    aria-label={tr("routing.allowLanBroadcast")}
                    checked={Boolean(draft.bypass_lan && draft.allow_lan_broadcast)}
                    onCheckedChange={(checked) =>
                      setDraft((prev) => ({
                        ...prev,
                        bypass_lan: checked ? true : prev.bypass_lan,
                        allow_lan_broadcast: checked,
                      }))
                    }
                  />
                </div>
                {/* 3-Way Rule Strategy (Whitelist / Blacklist / Custom) */}
                {draft.mode === "rule" ? (
                  <div className="space-y-2 rounded-lg border border-border/70 bg-muted/20 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-foreground">{tr("routing.ruleStrategyLabel")}</span>
                      {effectiveRuleStrategy === "whitelist" && !cnRuleReady ? (
                        <span className="shrink-0 whitespace-nowrap badge-radius border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-medium text-amber-600 dark:text-amber-400">
                          {tr("routing.srsRequiredBadge")}
                        </span>
                      ) : effectiveRuleStrategy === "blacklist" && !blacklistRuleReady ? (
                        <span className="shrink-0 whitespace-nowrap badge-radius border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-medium text-amber-600 dark:text-amber-400">
                          {tr("routing.srsRequiredBadge")}
                        </span>
                      ) : null}
                    </div>
                    <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-3" role="radiogroup" aria-label={tr("routing.ruleStrategyLabel")}>
                      {(
                        [
                          { id: "whitelist" as const, label: tr("routing.ruleStrategyWhitelist") },
                          { id: "blacklist" as const, label: tr("routing.ruleStrategyBlacklist") },
                          { id: "custom" as const, label: tr("routing.ruleStrategyCustom") },
                        ] as const
                      ).map((opt) => {
                        const selected = effectiveRuleStrategy === opt.id;
                        return (
                          <InlineButton
                            key={opt.id}
                            type="button"
                            role="radio"
                            aria-checked={selected}
                            onClick={() =>
                              setDraft((prev) => ({
                                ...prev,
                                rule_strategy: opt.id,
                                bypass_cn: opt.id === "whitelist",
                              }))
                            }
                            className={[
                              "rounded-[8px] border px-2.5 py-1.5 text-left text-xs font-medium transition-colors",
                              selected
                                ? "border-primary bg-primary/15 text-primary"
                                : "border-border bg-background text-muted-foreground hover:text-foreground",
                            ].join(" ")}
                          >
                            {opt.label}
                          </InlineButton>
                        );
                      })}
                    </div>
                    <p className="text-[11px] leading-snug text-muted-foreground">
                      {effectiveRuleStrategy === "whitelist"
                        ? tr("routing.ruleStrategyWhitelistDesc")
                        : effectiveRuleStrategy === "blacklist"
                          ? tr("routing.ruleStrategyBlacklistDesc")
                          : tr("routing.ruleStrategyCustomDesc")}
                    </p>

                    {effectiveRuleStrategy === "blacklist" ? (
                      <div className="space-y-1 pt-1">
                        <div className="flex items-center justify-between gap-2">
                          <label htmlFor={`${idPrefix}-blacklist-ruleset`} className="text-[11px] font-medium text-muted-foreground">
                            {tr("routing.blacklistRuleSetLabel")}
                          </label>
                          {!blacklistRuleReady ? (
                            <span className="badge-radius border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-medium text-amber-600 dark:text-amber-400">
                              {selectedBlacklistTag} · {tr("routing.srsRequiredBadge")}
                            </span>
                          ) : null}
                        </div>
                        <Select
                          id={`${idPrefix}-blacklist-ruleset`}
                          size="sm"
                          value={selectedBlacklistKey}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              blacklist_rule_set: e.target.value === "gfw" ? "gfw" : "not_cn",
                            }))
                          }
                        >
                          <option value="not_cn">{tr("routing.blacklistNotCn")}</option>
                          <option value="gfw">{tr("routing.blacklistGfw")}</option>
                        </Select>
                      </div>
                    ) : null}

                    {effectiveRuleStrategy === "custom" ? (
                      <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                        <span className="text-[11px] font-medium text-muted-foreground">{tr("routing.customFinalLabel")}</span>
                        <div className="inline-flex rounded-[7px] border border-border bg-background p-0.5 text-[11px]">
                          {(
                            [
                              { id: "direct" as const, label: tr("routing.customFinalDirect") },
                              { id: "proxy" as const, label: tr("routing.customFinalProxy") },
                            ] as const
                          ).map((item) => {
                            const active = (draft.custom_final_outbound || "proxy") === item.id;
                            return (
                              <InlineButton
                                key={item.id}
                                type="button"
                                onClick={() =>
                                  setDraft((prev) => ({
                                    ...prev,
                                    custom_final_outbound: item.id,
                                  }))
                                }
                                className={`rounded-[5px] px-2.5 py-1 font-medium transition-colors ${
                                  active
                                    ? "bg-primary text-primary-foreground"
                                    : "text-muted-foreground hover:text-foreground"
                                }`}
                              >
                                {item.label}
                              </InlineButton>
                            );
                          })}
                        </div>
                      </div>
                    ) : null}
                  </div>
                ) : null}

                {/* Anti-Nesting: Bypass Saved Proxy Nodes (Address + Port) */}
                <div className="space-y-2 rounded-lg border border-border/60 bg-muted/20 px-3 py-2 text-sm">
                  <div className="flex items-center justify-between gap-3">
                    <div className="flex min-w-0 items-center gap-1.5">
                      <span className="font-medium text-foreground">{tr("routing.bypassProxyNodes")}</span>
                      <HelpTip
                        ariaLabel={tr("routing.bypassProxyNodes")}
                        text={tr("routing.bypassProxyNodesHint")}
                      />
                    </div>
                    <Switch
                      className="shrink-0"
                      aria-label={tr("routing.bypassProxyNodes")}
                      checked={Boolean(draft.bypass_proxy_nodes)}
                      onCheckedChange={(checked) =>
                        setDraft((prev) => ({
                          ...prev,
                          bypass_proxy_nodes: checked,
                          bypass_proxy_nodes_auto_reload: checked ? prev.bypass_proxy_nodes_auto_reload : false,
                        }))
                      }
                    />
                  </div>
                  {draft.bypass_proxy_nodes ? (
                    <div className="flex items-center justify-between gap-3 border-t border-border/50 pt-2 text-xs">
                      <div className="flex min-w-0 items-center gap-1.5">
                        <span className="text-muted-foreground">{tr("routing.bypassProxyNodesAutoReload")}</span>
                        <HelpTip
                          ariaLabel={tr("routing.bypassProxyNodesAutoReload")}
                          text={tr("routing.bypassProxyNodesAutoReloadHint")}
                        />
                      </div>
                      <Switch
                        className="shrink-0"
                        aria-label={tr("routing.bypassProxyNodesAutoReload")}
                        checked={Boolean(draft.bypass_proxy_nodes_auto_reload)}
                        onCheckedChange={(checked) =>
                          setDraft((prev) => ({ ...prev, bypass_proxy_nodes_auto_reload: checked }))
                        }
                      />
                    </div>
                  ) : null}
                </div>

                {/* 3-Way All-Node Outage Policy */}
                <div className="space-y-2 border-t pt-3 text-sm">
                  <div className="flex min-w-0 items-center gap-1.5">
                    <span className="font-medium text-foreground">{tr("routing.outagePolicyLabel")}</span>
                    <HelpTip ariaLabel={tr("routing.outagePolicyLabel")} text={tr("routing.outagePolicyHint")} />
                  </div>
                  <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-3" role="radiogroup" aria-label={tr("routing.outagePolicyLabel")}>
                    {(
                      [
                        { id: "kill_switch" as const, label: tr("routing.outagePolicyKillSwitch") },
                        { id: "keep_retrying" as const, label: tr("routing.outagePolicyKeepRetrying") },
                        { id: "direct_fallback" as const, label: tr("routing.outagePolicyDirectFallback") },
                      ] as const
                    ).map((opt) => {
                      const selected = effectiveOutagePolicy === opt.id;
                      return (
                        <InlineButton
                          key={opt.id}
                          type="button"
                          role="radio"
                          aria-checked={selected}
                          onClick={() =>
                            setDraft((prev) => ({
                              ...prev,
                              outage_policy: opt.id,
                              kill_switch: opt.id === "kill_switch",
                            }))
                          }
                          className={[
                            "rounded-[8px] border px-2.5 py-1.5 text-left text-xs font-medium transition-colors",
                            selected
                              ? opt.id === "direct_fallback"
                                ? "border-destructive/60 bg-destructive/15 text-destructive"
                                : "border-primary bg-primary/15 text-primary"
                              : "border-border bg-background text-muted-foreground hover:text-foreground",
                          ].join(" ")}
                        >
                          {opt.label}
                        </InlineButton>
                      );
                    })}
                  </div>
                  {effectiveOutagePolicy === "direct_fallback" ? (
                    <p className="rounded-[8px] border border-destructive/35 bg-destructive/10 px-2.5 py-1.5 text-[11px] leading-snug text-destructive">
                      {tr("routing.outageDirectWarning")}
                    </p>
                  ) : null}
                </div>
                {!isAndroid ? (
                  <div className="flex items-center justify-between gap-3 border-t pt-3 text-sm">
                    <div className="flex min-w-0 items-center gap-1.5">
                      <span className={`font-medium ${tailscaleEnabled ? "text-muted-foreground" : "text-foreground"}`}>
                        {tr("routing.bypassSystemTailscale")}
                      </span>
                      {tailscaleEnabled ? (
                        <span className="badge-radius border border-primary/30 bg-primary/10 px-1.5 py-0.5 text-[10px] font-medium text-primary">
                          {tr("tailscale.modeBuiltin")}
                        </span>
                      ) : null}
                      <HelpTip
                        ariaLabel={tr("routing.bypassSystemTailscale")}
                        text={tr("routing.bypassSystemTailscaleHint")}
                      />
                    </div>
                    <Switch
                      className="shrink-0"
                      aria-label={tr("routing.bypassSystemTailscale")}
                      disabled={Boolean(tailscaleEnabled)}
                      checked={!tailscaleEnabled && draft.bypass_system_tailscale !== false}
                      onCheckedChange={(checked) => setDraft((prev) => ({ ...prev, bypass_system_tailscale: checked }))}
                    />
                  </div>
                ) : null}
              </div>
            </CardContent>
          </Card>
        </section>

        <section id="routing-dns" tabIndex={-1} className="scroll-mt-28 outline-none">
          <Card className="h-full">
            <CardHeader className="pb-3">
              <CardTitle className="text-base">DNS</CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="space-y-1">
                <label htmlFor={`${idPrefix}-local-dns`} className="text-xs font-medium text-muted-foreground">
                  {tr("routing.localDns")}
                </label>
                <Input
                  id={`${idPrefix}-local-dns`}
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={draft.local_dns}
                  onChange={(e) => setDraft((prev) => ({ ...prev, local_dns: e.target.value }))}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor={`${idPrefix}-remote-dns`} className="text-xs font-medium text-muted-foreground">
                  {tr("routing.remoteDns")}
                </label>
                <Input
                  id={`${idPrefix}-remote-dns`}
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={draft.remote_dns}
                  onChange={(e) => setDraft((prev) => ({ ...prev, remote_dns: e.target.value }))}
                />
              </div>
              <div className="flex items-center justify-between gap-3 rounded-[8px] border border-border/70 bg-muted/25 px-3 py-2 text-sm">
                <div className="flex min-w-0 items-center gap-1.5">
                  <span className="font-medium text-foreground">{tr("routing.disableIpv6")}</span>
                  <HelpTip ariaLabel={tr("routing.disableIpv6")} text={tr("routing.disableIpv6Hint")} />
                </div>
                <Switch
                  className="shrink-0"
                  aria-label={tr("routing.disableIpv6")}
                  checked={
                    draft.disable_ipv6 !== undefined
                      ? draft.disable_ipv6
                      : !(
                          draft.domain_strategy === "prefer_ipv6" ||
                          draft.domain_strategy === "ipv6_only" ||
                          draft.domain_strategy === "as_is"
                        )
                  }
                  onCheckedChange={(checked) =>
                    setDraft((prev) => ({
                      ...prev,
                      disable_ipv6: checked,
                      domain_strategy: checked
                        ? prev.domain_strategy === "ipv4_only"
                          ? "ipv4_only"
                          : "prefer_ipv4"
                        : prev.domain_strategy === "ipv4_only" || prev.domain_strategy === "prefer_ipv4" || !prev.domain_strategy
                          ? "prefer_ipv6"
                          : prev.domain_strategy,
                    }))
                  }
                />
              </div>
              <div className="space-y-1">
                <label htmlFor={`${idPrefix}-domain-strategy`} className="text-xs font-medium text-muted-foreground">
                  {tr("routing.domainStrategy")}
                </label>
                <Select
                  id={`${idPrefix}-domain-strategy`}
                  value={draft.domain_strategy || "prefer_ipv4"}
                  onChange={(e) => {
                    const nextStrategy = e.target.value;
                    const nextDisableV6 = !(
                      nextStrategy === "prefer_ipv6" ||
                      nextStrategy === "ipv6_only" ||
                      nextStrategy === "as_is"
                    );
                    setDraft((prev) => ({
                      ...prev,
                      domain_strategy: nextStrategy,
                      disable_ipv6: nextDisableV6,
                    }));
                  }}
                >
                  <option value="prefer_ipv4">prefer_ipv4</option>
                  <option value="prefer_ipv6">prefer_ipv6</option>
                  <option value="ipv4_only">ipv4_only</option>
                  <option value="ipv6_only">ipv6_only</option>
                  <option value="as_is">as_is</option>
                </Select>
              </div>
              {(() => {
                const effectiveDisableV6 =
                  draft.disable_ipv6 !== undefined
                    ? draft.disable_ipv6
                    : !(
                        draft.domain_strategy === "prefer_ipv6" ||
                        draft.domain_strategy === "ipv6_only" ||
                        draft.domain_strategy === "as_is"
                      );
                return (
                  <div className="flex items-center justify-between gap-3 rounded-[8px] border border-border/60 bg-muted/20 px-3 py-2 text-sm">
                    <div className="flex min-w-0 items-center gap-1.5">
                      <span className={`font-medium ${effectiveDisableV6 ? "text-foreground" : "text-muted-foreground"}`}>
                        {tr("routing.preResolveIpv4")}
                      </span>
                      <HelpTip ariaLabel={tr("routing.preResolveIpv4")} text={tr("routing.preResolveIpv4Hint")} />
                    </div>
                    <Switch
                      className="shrink-0"
                      aria-label={tr("routing.preResolveIpv4")}
                      disabled={!effectiveDisableV6}
                      checked={effectiveDisableV6 && Boolean(draft.pre_resolve_ipv4)}
                      onCheckedChange={(checked) => setDraft((prev) => ({ ...prev, pre_resolve_ipv4: checked }))}
                    />
                  </div>
                );
              })()}

            <div className="space-y-3 border-t pt-3">
              <div className="flex items-center justify-between gap-2 text-sm">
                <span className="min-w-0">{tr("routing.hijackDns")}</span>
                <Switch
                  aria-label={tr("routing.hijackDns")}
                  checked={draft.hijack_dns !== false}
                  onCheckedChange={(checked) =>
                    setDraft((prev) => ({
                      ...prev,
                      hijack_dns: checked,
                      fake_ip: checked ? prev.fake_ip : false,
                    }))
                  }
                />
              </div>

              {(() => {
                const fakeIpLockedByTransparent = Boolean(status?.fakeip_disabled || status?.tproxy_enabled);
                const fakeIpLockedByNoHijack = draft.hijack_dns === false;
                const fakeIpDisabled = fakeIpLockedByTransparent || fakeIpLockedByNoHijack;
                return (
                  <>
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between gap-3 text-sm">
                        <div className="flex min-w-0 items-center gap-1.5">
                          <span className={fakeIpDisabled ? "text-muted-foreground" : ""}>
                            {tr("routing.fakeIp")}
                          </span>
                          <HelpTip ariaLabel={tr("routing.fakeIp")} text={tr("routing.fakeIpHint")} />
                        </div>
                        <Switch
                          className="shrink-0"
                          aria-label={tr("routing.fakeIp")}
                          disabled={fakeIpDisabled}
                          checked={fakeIpDisabled ? false : Boolean(draft.fake_ip)}
                          onCheckedChange={(checked) => setDraft((prev) => ({ ...prev, fake_ip: checked }))}
                        />
                      </div>
                      {fakeIpLockedByTransparent ? (
                        <p className="rounded-[8px] border border-amber-500/25 bg-amber-500/8 px-2.5 py-1.5 text-[11px] leading-snug text-amber-700 dark:text-amber-300">
                          {tr("routing.fakeIpDisabledByTproxy")}
                        </p>
                      ) : fakeIpLockedByNoHijack ? (
                        <p className="rounded-[8px] border border-amber-500/25 bg-amber-500/8 px-2.5 py-1.5 text-[11px] leading-snug text-amber-700 dark:text-amber-300">
                          {tr("routing.fakeIpNeedsHijackDns")}
                        </p>
                      ) : null}
                    </div>

                    {draft.fake_ip && !fakeIpDisabled ? (
                      <div className="space-y-2.5">
                        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                          <div className="space-y-1">
                            <label htmlFor={`${idPrefix}-fakeip-v4`} className="block text-xs font-medium text-muted-foreground">
                              {tr("routing.fakeIpV4Range")}
                            </label>
                            <Input
                              id={`${idPrefix}-fakeip-v4`}
                              className="font-mono text-xs"
                              placeholder="198.18.0.0/15"
                              value={draft.fake_ip_v4_range ?? "198.18.0.0/15"}
                              onChange={(e) => setDraft((prev) => ({ ...prev, fake_ip_v4_range: e.target.value }))}
                            />
                          </div>
                          <div className="space-y-1">
                            <label htmlFor={`${idPrefix}-fakeip-v6`} className="block text-xs font-medium text-muted-foreground">
                              {tr("routing.fakeIpV6Range")}
                            </label>
                            <Input
                              id={`${idPrefix}-fakeip-v6`}
                              className="font-mono text-xs"
                              placeholder="fc00::/18"
                              value={draft.fake_ip_v6_range ?? "fc00::/18"}
                              onChange={(e) => setDraft((prev) => ({ ...prev, fake_ip_v6_range: e.target.value }))}
                            />
                          </div>
                        </div>
                        <div className="space-y-1">
                          <label htmlFor={`${idPrefix}-fakeip-filter`} className="block text-xs font-medium text-muted-foreground">
                            {tr("routing.fakeIpFilter")}
                          </label>
                          <Input
                            id={`${idPrefix}-fakeip-filter`}
                            className="font-mono text-xs"
                            autoCorrect="off"
                            autoCapitalize="none"
                            spellCheck={false}
                            placeholder=".lan, .ts.net, pool.ntp.org"
                            value={editingFilter ?? (draft.fake_ip_filter || []).join(", ")}
                            onChange={(e) => {
                              const text = e.target.value;
                              setEditingFilter(text);
                              setDraft((prev) => ({ ...prev, fake_ip_filter: splitCSV(text) }));
                            }}
                            onBlur={() => setEditingFilter(null)}
                          />
                        </div>
                      </div>
                    ) : null}
                  </>
                );
              })()}

              <div className="space-y-2 border-t pt-3">
                <div className="flex items-center gap-1.5">
                  <label htmlFor={`${idPrefix}-webrtc-mode`} className="block text-xs font-medium text-foreground">
                    {tr("routing.webrtcTitle")}
                  </label>
                  <HelpTip ariaLabel={tr("routing.webrtcTitle")} text={tr("routing.webrtcDesc")} />
                </div>
                <Select
                  id={`${idPrefix}-webrtc-mode`}
                  value={draft.webrtc_mode || "block"}
                  onChange={(e) =>
                    setDraft((prev) => ({ ...prev, webrtc_mode: e.target.value as "block" | "proxy" | "direct" }))
                  }
                >
                  <option value="block">{tr("overview.webrtcBlock")}</option>
                  <option value="proxy">{tr("overview.webrtcProxy")}</option>
                  <option value="direct">{tr("overview.webrtcDirect")}</option>
                </Select>
                {(draft.webrtc_mode || "block") === "block" ? (
                  <div className="flex items-center justify-between gap-3 rounded-[8px] border border-border/60 bg-muted/20 px-3 py-2 text-xs">
                    <div className="flex min-w-0 items-center gap-1.5">
                      <span className="font-medium text-foreground">{tr("routing.webrtcExemptP2p")}</span>
                      <HelpTip ariaLabel={tr("routing.webrtcExemptP2p")} text={tr("routing.webrtcExemptP2pHint")} />
                    </div>
                    <Switch
                      className="shrink-0"
                      aria-label={tr("routing.webrtcExemptP2p")}
                      checked={Boolean(draft.webrtc_exempt_p2p)}
                      onCheckedChange={(checked) => setDraft((prev) => ({ ...prev, webrtc_exempt_p2p: checked }))}
                    />
                  </div>
                ) : null}
                {draft.webrtc_mode === "proxy" ? (
                  <p className="text-[11px] leading-snug text-muted-foreground">
                    {tr("routing.webrtcProxyTcpHint")}
                  </p>
                ) : null}
                {!isAndroidClient() && !isTunActive && !status?.tproxy_enabled ? (
                  <div className="flex items-start gap-2 rounded-[8px] border border-amber-500/25 bg-amber-500/8 px-2.5 py-1.5 text-[11px] leading-snug text-amber-700 dark:text-amber-300">
                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>{tr("overview.webrtcNonTunCaveat")}</span>
                  </div>
                ) : null}
              </div>
            </div>
          </CardContent>
        </Card>
        </section>
      </div>

      {/* Rule Simulation & DNS Leak Diagnostics */}
      <section id="routing-dns-diag" tabIndex={-1} className="scroll-mt-28 outline-none">
        <DnsDiagnosticsCard />
      </section>

      {/* Android Per-App Proxy (placed directly above Custom Rules on mobile/Android) */}
      {isAndroid ? (
        <section id="routing-per-app" tabIndex={-1} className="scroll-mt-28 outline-none">
          <PerAppProxyCard
            mode={draft.per_app_mode || "all"}
            packages={draft.per_app_packages || []}
            onChangeMode={(nextMode) => setDraft((prev) => ({ ...prev, per_app_mode: nextMode }))}
            onChangePackages={(nextPackages) =>
              setDraft((prev) => ({ ...prev, per_app_packages: nextPackages }))
            }
          />
        </section>
      ) : null}

      {/* Built-in Parallel Tailscale / Headscale Mesh */}
      <section id="routing-tailscale" tabIndex={-1} className="scroll-mt-28 outline-none">
        <TailscaleCard forceExpandSignal={tailscaleExpandSignal} />
      </section>

      {/* Ordered Compact Custom Rules */}
      <section id="routing-rules" tabIndex={-1} className="scroll-mt-28 outline-none">
      <p role="status" className="visually-hidden">
        {reorderStatus}
      </p>
      <Card>
        <CardHeader className="flex flex-col gap-2 pb-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-1.5">
            <CardTitle className="text-base">{tr("routing.customRules")} ({draft.custom_rules.length})</CardTitle>
            <HelpTip ariaLabel={tr("routing.customRules")} text={tr("routing.compactHint")} />
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <label className="inline-flex items-center gap-2 rounded-[6px] border border-border bg-muted/40 px-2.5 py-1 text-xs font-medium text-foreground cursor-pointer select-none">
              <span>{tr("routing.customRulesEnabled")}</span>
              <Switch
                aria-label={tr("routing.customRulesEnabled")}
                checked={draft.custom_rules_enabled !== false}
                onCheckedChange={(checked) =>
                  setDraft((prev) => ({ ...prev, custom_rules_enabled: checked }))
                }
              />
            </label>
            <div ref={presetsMenuRef} className="relative">
              <Button
                type="button"
                variant="outline"
                size="sm"
                aria-expanded={presetsOpen}
                onClick={() => setPresetsOpen((v) => !v)}
              >
                <Sparkles className="mr-1.5 h-3.5 w-3.5 text-primary" aria-hidden="true" />
                <span>{tr("routing.presetsBtn")}</span>
                <ChevronDown className="ml-1 h-3.5 w-3.5 opacity-70" aria-hidden="true" />
              </Button>
              {presetsOpen ? (
                <div
                  role="menu"
                  className="hidden md:block absolute right-0 top-full z-30 mt-1 max-h-[70vh] w-96 max-w-[calc(100vw-24px)] overflow-y-auto rounded-[10px] border border-border bg-popover p-1.5 text-popover-foreground shadow-sm"
                >
                  {rulePresetMenuItems.map((item, idx) => (
                    <InlineButton
                      key={item.id}
                      type="button"
                      role="menuitem"
                      onClick={() => applyRulePreset(item.id)}
                      className={[
                        "w-full rounded-[6px] px-2.5 py-2 text-left transition-colors",
                        idx > 0 ? "mt-0.5" : "",
                        item.highlight
                          ? "border border-primary/30 bg-primary/10 hover:bg-primary/15"
                          : "hover:bg-muted",
                      ].join(" ")}
                    >
                      <div className={`text-xs font-semibold ${item.highlight ? "text-primary" : "text-foreground"}`}>
                        {item.title}
                      </div>
                      <div className="mt-0.5 text-[11px] leading-snug text-muted-foreground">{item.desc}</div>
                    </InlineButton>
                  ))}
                </div>
              ) : null}
              <BottomSheetDialog
                open={presetsOpen && isMobile}
                title={tr("routing.presetsBtn")}
                onClose={() => setPresetsOpen(false)}
              >
                <div className="max-h-[65vh] space-y-2 overflow-y-auto pr-0.5">
                  {rulePresetMenuItems.map((item) => (
                    <InlineButton
                      key={item.id}
                      type="button"
                      onClick={() => applyRulePreset(item.id)}
                      className={[
                        "w-full rounded-[8px] border px-3 py-2.5 text-left transition-colors",
                        item.highlight
                          ? "border-primary/40 bg-primary/10 hover:bg-primary/15"
                          : "border-border bg-card hover:bg-muted",
                      ].join(" ")}
                    >
                      <div className={`text-xs font-semibold ${item.highlight ? "text-primary" : "text-foreground"}`}>
                        {item.title}
                      </div>
                      <div className="mt-1 text-[11px] leading-relaxed text-muted-foreground">{item.desc}</div>
                    </InlineButton>
                  ))}
                </div>
              </BottomSheetDialog>
            </div>
            <Button type="button" variant="outline" size="sm" onClick={openAddRuleModal}>
              <Plus className="mr-1.5 h-4 w-4" aria-hidden="true" />
              {tr("routing.addRule")}
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {draft.custom_rules_enabled === false ? (
            <div className="mb-3 rounded-[8px] border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-xs leading-relaxed text-amber-700 dark:text-amber-300">
              {tr("routing.customRulesPausedBanner")}
            </div>
          ) : null}
          {draft.custom_rules.length === 0 ? (
            <div className="flex flex-col items-center gap-2.5 py-5 text-center">
              <p className="text-xs text-muted-foreground">
                {locale === "zh-CN" ? "暂无自定义规则，将按内置规则与 DNS 策略执行。" : "No custom rules configured."}
              </p>
              <Button type="button" variant="outline" size="sm" onClick={() => applyRulePreset("all")}>
                <Sparkles className="mr-1.5 h-3.5 w-3.5 text-primary" aria-hidden="true" />
                {tr("routing.presetAllCommon")}
              </Button>
            </div>
          ) : (
            <div
              ref={listRef}
              className={`space-y-1.5 transition-opacity ${draft.custom_rules_enabled === false ? "opacity-60" : ""}`}
            >
              {draft.custom_rules.map((rule, idx) => {
                const ruleLabel = rule.name || `Rule #${idx + 1}`;
                const condPills = summarizeRuleConditions(rule);
                const resolvedGroup = groups.find((g) => g.id === rule.outbound);
                const resolvedNode = nodes.find((n) => n.id === rule.outbound);
                const targetLabel =
                  rule.outbound === "proxy"
                    ? tr("routing.outboundMainProxy")
                    : rule.outbound === "direct"
                      ? tr("routing.outboundDirect")
                      : rule.outbound === "block"
                        ? tr("routing.outboundBlock")
                        : rule.outbound === "tailscale-ep"
                          ? tr("routing.outboundTailscale")
                          : resolvedGroup
                          ? `${tr("settings.targetGroupPrefix")}: ${resolvedGroup.name}`
                          : resolvedNode
                            ? `${tr("settings.targetNodePrefix")}: ${resolvedNode.user_alias || resolvedNode.name}`
                            : rule.outbound;
                const outboundTone =
                  rule.outbound === "block"
                    ? "bg-destructive/15 text-destructive"
                    : rule.outbound === "direct"
                      ? "bg-muted text-foreground"
                      : "bg-primary/15 text-primary";

                const selected = ruleModalOpen && editingRuleIdx === idx;
                return (
                  <SwipeActionRow
                    key={rule.id || idx}
                    className={`rounded-[6px] border transition-colors ${
                      selected ? "border-primary bg-accent/50" : "border-border bg-background/70"
                    } ${dragIndex === idx ? "rule-row-dragging" : ""} ${!rule.enabled ? "opacity-60" : ""}`}
                    actions={[
                      {
                        key: "edit",
                        label: tr("action.edit"),
                        icon: <Pencil className="h-4 w-4" />,
                        tone: "primary",
                        onClick: () => openEditRuleModal(idx),
                      },
                      {
                        key: "delete",
                        label: tr("action.delete"),
                        icon: <Trash2 className="h-4 w-4" />,
                        tone: "danger",
                        onClick: () => removeRule(idx),
                      },
                    ]}
                  >
                  <div
                    data-rule-row={idx}
                    onPointerDown={(e) => handleRowPointerDown(idx, e)}
                    onPointerMove={handleRowPointerMove}
                    onPointerUp={clearHoldTimer}
                    onPointerCancel={clearHoldTimer}
                    onPointerLeave={clearHoldTimer}
                    className="dense-row flex flex-wrap items-center gap-2 px-2.5 py-1.5 text-xs select-none hover:bg-muted/35"
                  >
                    <InlineButton
                      type="button"
                      onPointerDown={(e) => {
                        e.stopPropagation();
                        startDrag(idx);
                      }}
                      aria-label={`${tr("routing.dragHandle")} ${ruleLabel}`}
                      title={tr("routing.dragHandle")}
                      className="inline-flex h-7 w-7 shrink-0 touch-none cursor-grab items-center justify-center rounded-[6px] text-muted-foreground hover:bg-muted hover:text-foreground active:cursor-grabbing"
                    >
                      <GripVertical className="h-3.5 w-3.5" aria-hidden="true" />
                    </InlineButton>

                    <span className="w-6 shrink-0 mono-num text-[11px] font-semibold text-muted-foreground">
                      #{idx + 1}
                    </span>

                    <div className="min-w-32 flex-1 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-semibold text-foreground">{ruleLabel}</span>
                        {rule.invert ? (
                          <span className="badge-radius bg-amber-500/15 px-1.5 py-0.5 mono-num text-[10px] font-semibold text-amber-400">
                            INVERT
                          </span>
                        ) : null}
                      </div>
                      <div className="flex flex-wrap items-center gap-1">
                        {condPills.slice(0, 3).map((pill, pIdx) => (
                          <span
                            key={pIdx}
                            className="max-w-40 truncate badge-radius bg-muted px-1.5 py-0.5 mono-num text-[10px] text-muted-foreground"
                            title={pill}
                          >
                            {pill}
                          </span>
                        ))}
                        {condPills.length > 3 ? (
                          <span className="badge-radius bg-muted px-1.5 py-0.5 mono-num text-[10px] text-muted-foreground">
                            +{condPills.length - 3}
                          </span>
                        ) : null}
                        {condPills.length === 0 ? (
                          <span className="text-[10px] text-muted-foreground/70 mono-num">match-all</span>
                        ) : null}
                      </div>
                    </div>

                    <span className={`shrink-0 badge-radius px-2 py-0.5 text-[11px] font-semibold ${outboundTone}`}>
                      {targetLabel}
                    </span>

                    <div className="flex shrink-0 items-center gap-1">
                      <Switch
                        aria-label={`Enable ${ruleLabel}`}
                        checked={rule.enabled}
                        onCheckedChange={(checked) => updateRule(idx, { enabled: checked })}
                      />
                      <InlineButton
                        type="button"
                        onClick={() => openEditRuleModal(idx)}
                        aria-label={`${tr("action.edit")} ${ruleLabel}`}
                        className="hidden md:inline-flex h-7 w-7 items-center justify-center rounded-[6px] text-muted-foreground hover:bg-muted hover:text-foreground"
                      >
                        <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                      </InlineButton>
                      <InlineButton
                        type="button"
                        onClick={() => moveRule(idx, -1)}
                        disabled={idx === 0}
                        aria-label={`Move ${ruleLabel} up`}
                        className="inline-flex h-7 w-7 max-md:min-h-10 max-md:min-w-10 items-center justify-center rounded-[6px] text-muted-foreground hover:bg-muted disabled:opacity-40"
                      >
                        <ArrowUp className="h-3.5 w-3.5" aria-hidden="true" />
                      </InlineButton>
                      <InlineButton
                        type="button"
                        onClick={() => moveRule(idx, 1)}
                        disabled={idx === draft.custom_rules.length - 1}
                        aria-label={`Move ${ruleLabel} down`}
                        className="inline-flex h-7 w-7 max-md:min-h-10 max-md:min-w-10 items-center justify-center rounded-[6px] text-muted-foreground hover:bg-muted disabled:opacity-40"
                      >
                        <ArrowDown className="h-3.5 w-3.5" aria-hidden="true" />
                      </InlineButton>
                      <InlineButton
                        type="button"
                        onClick={() => removeRule(idx)}
                        aria-label={`${tr("action.delete")} ${ruleLabel}`}
                        className="hidden md:inline-flex h-7 w-7 items-center justify-center rounded-[6px] text-muted-foreground hover:bg-destructive/15 hover:text-destructive"
                      >
                        <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                      </InlineButton>
                    </div>
                  </div>
                  </SwipeActionRow>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>
      </section>
      </div>

      {/* Right Context Inspector for Rule Editor */}
      <ContextInspector
        open={ruleModalOpen}
        title={
          editingRuleIdx !== null
            ? `${tr("routing.editRule")} — ${draft.custom_rules[editingRuleIdx]?.name || `#${editingRuleIdx + 1}`}`
            : tr("routing.addRule")
        }
        subtitle={tr("inspector.ruleTitle")}
        onClose={() => {
          setRuleModalOpen(false);
          setEditingRuleIdx(null);
        }}
      >
        <RuleEditorForm
          key={editingRuleIdx !== null ? draft.custom_rules[editingRuleIdx]?.id || String(editingRuleIdx) : "new-rule"}
          embedded
          initialRule={editingRuleIdx !== null ? draft.custom_rules[editingRuleIdx] || null : null}
          isAndroid={isAndroid}
          nodes={nodes}
          groups={groups}
          listeners={listeners}
          onClose={() => {
            setRuleModalOpen(false);
            setEditingRuleIdx(null);
          }}
          onSave={handleModalSave}
        />
      </ContextInspector>

      <RoutingQrModal
        open={qrModalOpen}
        profile={draft}
        onClose={() => setQrModalOpen(false)}
        onImported={async (importedProfile) => {
          setDraft(importedProfile);
          await api.saveRouting(importedProfile);
          await refreshAll();
          if (isAndroid && androidBridge.getVpnStatus()?.active) {
            androidBridge.prepareAndStartVpn({
              per_app_mode: importedProfile.per_app_mode || "all",
              per_app_packages: importedProfile.per_app_packages || [],
              bypass_lan: importedProfile.bypass_lan,
              allow_lan_broadcast: Boolean(importedProfile.bypass_lan && importedProfile.allow_lan_broadcast),
            });
          }
        }}
      />
    </div>
  );
}
