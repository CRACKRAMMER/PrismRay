// SPDX-License-Identifier: MPL-2.0

import { InlineButton, InlineInput } from "@/components/ui/inline.tsx";
import React, { useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  CheckSquare,
  Copy,
  Eraser,
  Gauge,
  GitBranch,
  GripVertical,
  Hand,
  Layers,
  LayoutGrid,
  List,
  Pencil,
  Play,
  Plus,
  QrCode,
  RotateCcw,
  Search,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Square,
  Star,
  Tag,
  Trash2,
  X,
  Zap,
} from "lucide-react";
import { type GroupConfig, type NodeConfig, type ProbeMode, androidBridge, api, formatApiError } from "../lib/api.ts";
import {
  ALL_PROTOCOLS,
  type LoadBalanceMode,
  type NodeFilterTab,
  type NodeHealthState,
  type NodeSortField,
  type SortDirection,
  buildNodeFilterTabs,
  computeLoadBalancePool,
  formatLatency,
  formatSpeedMbps,
  getNodeHealthState,
  getNodeHealthStyles,
  nodeHasInsecureTLS,
  nodeHasTag,
  nodeMatchesFilterTabs,
  normalizeLoadBalanceMode,
  serializeLoadBalanceShards,
  sortNodesByMetric,
} from "../lib/helpers.ts";
import { duplicateNodeIds } from "../lib/nodeDedup.ts";
import { copyTextSafe } from "../lib/clipboard.ts";
import { useAppStore } from "../store/appStore.ts";
import { BottomSheetDialog, ContextInspector, useIsMobile } from "../components/ContextInspector.tsx";
import { DeleteRecordsDialog, type DeleteRequest } from "../components/DeleteRecordsDialog.tsx";
import { HelpTip } from "../components/HelpTip.tsx";
import { HoverPopover, TruncateTip } from "../components/HoverPopover.tsx";
import { NodeContextMenu, type NodeContextMenuState } from "../components/NodeContextMenu.tsx";
import { NodeEditorForm, QRSharePanel } from "../components/NodeFormModal.tsx";
import { NodeMultiSelectDropdown } from "../components/NodeMultiSelectDropdown.tsx";
import { NodeTabMultiSelect, type LockedSourceTab, type TagCheckState } from "../components/NodeTabMultiSelect.tsx";
import { QrLinkImportModal } from "../components/QrLinkImportModal.tsx";
import { SwipeActionRow } from "../components/SwipeActionRow.tsx";
import { ColumnResizeHandle } from "../components/ColumnResizeHandle.tsx";
import { DurationInput } from "../components/DurationInput.tsx";
import {
  type DurationUnit,
  formatGoDuration,
  joinToMilliseconds,
  parseGoDuration,
  splitMilliseconds,
} from "../lib/duration.ts";
import { type ColumnSpecMap, useResizableColumns } from "../lib/useResizableColumns.ts";
import { Button } from "../components/ui/button.tsx";
import { Card, CardContent, CardHeader, CardTitle } from "../components/ui/card.tsx";
import { Checkbox } from "../components/ui/checkbox.tsx";
import { Input } from "../components/ui/input.tsx";
import { Select } from "../components/ui/select.tsx";

type GroupStrategy = "selector" | "urltest" | "failover" | "loadbalance";
type GroupSortMode = "manual" | "name" | "strategy" | "count";
type ProxyTableCol = "select" | "name" | "protocol" | "endpoint" | "ping" | "latency" | "down" | "up" | "action";

const PROXY_TABLE_COL_SPECS: ColumnSpecMap<ProxyTableCol> = {
  select: { defaultWidth: 36, minWidth: 34, maxWidth: 64 },
  name: { defaultWidth: 196, minWidth: 140, maxWidth: 560 },
  protocol: { defaultWidth: 84, minWidth: 70, maxWidth: 180 },
  endpoint: { defaultWidth: 152, minWidth: 110, maxWidth: 380 },
  ping: { defaultWidth: 66, minWidth: 56, maxWidth: 150 },
  latency: { defaultWidth: 78, minWidth: 68, maxWidth: 160 },
  down: { defaultWidth: 76, minWidth: 66, maxWidth: 160 },
  up: { defaultWidth: 76, minWidth: 66, maxWidth: 160 },
  action: { defaultWidth: 192, minWidth: 184, maxWidth: 280 },
};

const groupCollator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

function canonicalStrategy(raw: string): GroupStrategy {
  const lower = (raw || "").trim().toLowerCase();
  if (lower === "urltest" || lower === "latency") return "urltest";
  if (lower === "failover") return "failover";
  if (lower === "loadbalance" || lower === "load-balance" || lower === "hash") return "loadbalance";
  return "selector";
}

export function ProxiesView() {
  const fieldId = useId();
  const {
    tr,
    locale,
    status,
    isProxyRunning,
    nodes,
    groups,
    listeners,
    profiles,
    activeProfileId,
    tailscaleDetourId,
    routing,
    subscriptions,
    customNodeTabs,
    saveCustomNodeTabs,
    nodeViewMode,
    setNodeViewMode,
    healthSettings,
    highLatencyMs,
    updateHighLatencyMs,
    activeTab,
    pendingAction,
    consumePendingAction,
    refreshAll,
    toggleConnect,
    notify,
  } = useAppStore();

  const [selectedTabIds, setSelectedTabIds] = useState<string[]>([]);
  const [search, setSearch] = useState("");
  const [protoFilter, setProtoFilter] = useState("all");
  const [probeMode, setProbeMode] = useState<ProbeMode>("urltest");
  const [sortField, setSortField] = useState<NodeSortField>("default");
  const [sortDir, setSortDir] = useState<SortDirection>("asc");
  const sortDirectionLabel = locale === "zh-CN"
    ? (sortDir === "asc" ? "改为降序排列" : "改为升序排列")
    : (sortDir === "asc" ? "Sort descending" : "Sort ascending");
  const [sortStatus, setSortStatus] = useState("");
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [probingBatch, setProbingBatch] = useState(false);
  const [probingNodeIds, setProbingNodeIds] = useState<Set<string>>(() => new Set());
  const [probingGroupIds, setProbingGroupIds] = useState<Set<string>>(() => new Set());

  const [savingTabs, setSavingTabs] = useState(false);
  const [deletion, setDeletion] = useState<DeleteRequest | null>(null);
  const [batchBusy, setBatchBusy] = useState(false);

  const isMobile = useIsMobile();
  const [inspectorMode, setInspectorMode] = useState<null | "node" | "group">(null);
  const [filterSheetOpen, setFilterSheetOpen] = useState(false);
  const [editingNode, setEditingNode] = useState<NodeConfig | null>(null);
  const [qrState, setQrState] = useState<{ name: string; uri: string } | null>(null);
  const qrRequest = useRef(0);
  useLayoutEffect(() => {
    if (activeTab !== "proxies") setQrState(null);
    return () => { qrRequest.current++; };
  }, [activeTab, inspectorMode, editingNode]);
  const [contextMenu, setContextMenu] = useState<NodeContextMenuState | null>(null);
  const lastContextMenuAtRef = useRef<number>(0);
  const listStageRef = useRef<HTMLDivElement | null>(null);
  const [isNarrowList, setIsNarrowList] = useState(false);
  const [visibleNodeLimit, setVisibleNodeLimit] = useState(80);
  const loadMoreSentinelRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (isMobile || nodeViewMode !== "list") return;
    const el = listStageRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const update = () => setIsNarrowList(el.clientWidth > 0 && el.clientWidth < 640);
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, [isMobile, nodeViewMode]);

  const openNodeContextMenu = (e: React.MouseEvent, node: NodeConfig) => {
    e.preventDefault();
    e.stopPropagation();
    lastContextMenuAtRef.current = Date.now();
    setContextMenu({ x: e.clientX, y: e.clientY, node });
  };

  useEffect(() => {
    if (activeTab === "proxies" && pendingAction === "quick-create:node") {
      consumePendingAction("quick-create:node");
      setEditingNode(null);
      setInspectorMode("node");
    }
  }, [activeTab, pendingAction, consumePendingAction]);

  const [editingGroupId, setEditingGroupId] = useState<string | null>(null);
  const [groupName, setGroupName] = useState("");
  const [groupStrategy, setGroupStrategy] = useState<GroupStrategy>("selector");
  const [groupPriorityRule, setGroupPriorityRule] = useState("");
  const [groupAutoFailover, setGroupAutoFailover] = useState<"inherit" | "on" | "off">("inherit");
  const [groupFailoverTrigger, setGroupFailoverTrigger] = useState<"high_latency_or_unavailable" | "unavailable_only">("high_latency_or_unavailable");
  const [groupHighLatencyInput, setGroupHighLatencyInput] = useState("");
  const [groupLoadBalanceShardsInput, setGroupLoadBalanceShardsInput] = useState("");
  const [groupLoadBalanceMode, setGroupLoadBalanceMode] = useState<LoadBalanceMode>("round_robin");
  const nodeMap = useMemo(() => {
    const map = new Map<string, NodeConfig>();
    for (const n of nodes) {
      map.set(n.id, n);
    }
    return map;
  }, [nodes]);
  const nativeLbV1 = status?.capabilities?.native_load_balance !== false;
  const nativeLbV2 = status?.capabilities?.native_load_balance_v2 !== false;
  const [groupDetourId, setGroupDetourId] = useState("");
  const [groupIntervalVal, setGroupIntervalVal] = useState(5);
  const [groupIntervalUnit, setGroupIntervalUnit] = useState<DurationUnit>("m");
  const [groupToleranceVal, setGroupToleranceVal] = useState(50);
  const [groupToleranceUnit, setGroupToleranceUnit] = useState<DurationUnit>("ms");
  const [groupSortOrder, setGroupSortOrder] = useState(0);
  const [groupSelectedNodeId, setGroupSelectedNodeId] = useState("");
  const [groupManualPin, setGroupManualPin] = useState(false);
  const [groupNodeIds, setGroupNodeIds] = useState<string[]>([]);
  const [savingGroup, setSavingGroup] = useState(false);

  const [highLatInput, setHighLatInput] = useState(String(highLatencyMs));
  const [savingHighLat, setSavingHighLat] = useState(false);
  const [groupSortBy, setGroupSortBy] = useState<GroupSortMode>("manual");
  const [groupOrderOverride, setGroupOrderOverride] = useState<string[] | null>(null);
  const [groupDragIndex, setGroupDragIndex] = useState<number | null>(null);
  const groupListRef = useRef<HTMLDivElement>(null);
  const activeGroupDragRef = useRef<number | null>(null);
  const groupOrderOverrideRef = useRef<string[] | null>(null);

  useEffect(() => {
    setHighLatInput(String(highLatencyMs));
  }, [highLatencyMs]);

  const commitHighLatencyThreshold = async () => {
    const parsed = Number(highLatInput);
    if (!Number.isFinite(parsed)) {
      setHighLatInput(String(highLatencyMs));
      return;
    }
    const clamped = Math.min(10000, Math.max(100, Math.round(parsed)));
    if (clamped === highLatencyMs) {
      setHighLatInput(String(clamped));
      return;
    }
    setSavingHighLat(true);
    try {
      await updateHighLatencyMs(clamped);
    } catch (err) {
      notify(formatApiError(err), "error");
      setHighLatInput(String(highLatencyMs));
    } finally {
      setSavingHighLat(false);
    }
  };

  useEffect(() => {
    if (activeGroupDragRef.current === null) {
      setGroupOrderOverride(null);
      groupOrderOverrideRef.current = null;
    }
  }, [groups]);

  const [qrImportOpen, setQrImportOpen] = useState(false);

  const subNameMap = useMemo(() => {
    const map = new Map<string, string>();
    for (const s of subscriptions) {
      map.set(s.id, s.name);
    }
    return map;
  }, [subscriptions]);

  const allUserTags = useMemo(() => {
    const ordered: string[] = [];
    const seen = new Set<string>();
    const pushTag = (raw: string) => {
      const clean = raw.trim();
      if (!clean || seen.has(clean)) return;
      seen.add(clean);
      ordered.push(clean);
    };
    for (const t of customNodeTabs) pushTag(t);
    for (const n of nodes) {
      for (const t of n.tags || []) pushTag(t);
      if (n.group) pushTag(n.group);
    }
    return ordered;
  }, [customNodeTabs, nodes]);

  const nodeTabs = useMemo<NodeFilterTab[]>(
    () =>
      buildNodeFilterTabs(nodes, subscriptions, customNodeTabs, {
        all: tr("proxies.tabAll"),
        manual: tr("proxies.tabManual"),
        favorites: tr("proxies.tabFavorites"),
      }),
    [nodes, subscriptions, customNodeTabs, tr],
  );

  const validTabIdSet = useMemo(() => new Set(nodeTabs.map((t) => t.id)), [nodeTabs]);
  const effectiveSelectedTabIds = useMemo(
    () => selectedTabIds.filter((id) => id !== "all" && validTabIdSet.has(id)),
    [selectedTabIds, validTabIdSet],
  );

  const filteredNodes = useMemo(() => {
    const q = search.trim().toLowerCase();
    return nodes.filter((n) => {
      if (!nodeMatchesFilterTabs(n, effectiveSelectedTabIds)) return false;

      if (protoFilter !== "all" && n.protocol !== protoFilter) return false;
      if (!q) return true;
      return (
        n.name.toLowerCase().includes(q) ||
        (n.user_alias || "").toLowerCase().includes(q) ||
        (n.group || "").toLowerCase().includes(q) ||
        (n.tags || []).join(" ").toLowerCase().includes(q) ||
        n.address.toLowerCase().includes(q) ||
        n.protocol.toLowerCase().includes(q)
      );
    });
  }, [nodes, effectiveSelectedTabIds, search, protoFilter]);

  const displayedNodes = useMemo(
    () => sortNodesByMetric(filteredNodes, sortField, sortDir),
    [filteredNodes, sortField, sortDir],
  );

  // Progressive render window keeps large 300+ node subscriptions fast without breaking table/card layout.
  useEffect(() => {
    setVisibleNodeLimit(80);
  }, [search, protoFilter, sortField, sortDir, effectiveSelectedTabIds, nodeViewMode]);

  useEffect(() => {
    const sentinel = loadMoreSentinelRef.current;
    if (!sentinel || visibleNodeLimit >= displayedNodes.length || typeof IntersectionObserver === "undefined") {
      return;
    }
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((entry) => entry.isIntersecting)) {
          setVisibleNodeLimit((prev) => Math.min(displayedNodes.length, prev + 80));
        }
      },
      { rootMargin: "320px 0px" },
    );
    observer.observe(sentinel);
    return () => observer.disconnect();
  }, [visibleNodeLimit, displayedNodes.length]);

  const renderedNodes = useMemo(
    () => (displayedNodes.length > visibleNodeLimit ? displayedNodes.slice(0, visibleNodeLimit) : displayedNodes),
    [displayedNodes, visibleNodeLimit],
  );

  const nodeIdSet = useMemo(() => new Set(nodes.map((n) => n.id)), [nodes]);
  const selectedValidIds = useMemo(
    () => selectedIds.filter((id) => nodeIdSet.has(id)),
    [selectedIds, nodeIdSet],
  );
  const selectedSet = useMemo(() => new Set(selectedValidIds), [selectedValidIds]);
  const allFilteredSelected =
    displayedNodes.length > 0 && displayedNodes.every((n) => selectedSet.has(n.id));

  const toggleSelectNode = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const toggleSelectAllFiltered = () => {
    const filteredIds = displayedNodes.map((n) => n.id);
    if (allFilteredSelected) {
      const filteredSet = new Set(filteredIds);
      setSelectedIds((prev) => prev.filter((id) => !filteredSet.has(id)));
    } else {
      setSelectedIds((prev) => Array.from(new Set([...prev, ...filteredIds])));
    }
  };

  const probeModeLabel = (mode: ProbeMode) => {
    switch (mode) {
      case "ping":
        return tr("proxies.probeModePing");
      case "speed":
      case "speed_down":
        return tr("proxies.probeModeSpeed");
      case "full":
        return tr("proxies.probeModeFull");
      default:
        return tr("proxies.probeModeUrl");
    }
  };

  const handleSortFieldChange = (nextField: NodeSortField) => {
    if (nextField === sortField && nextField !== "default") {
      const nextDir: SortDirection = sortDir === "asc" ? "desc" : "asc";
      setSortDir(nextDir);
      setSortStatus(
        locale === "zh-CN"
          ? `已切换排序方向为${nextDir === "asc" ? "升序" : "降序"}`
          : `Sort direction changed to ${nextDir}`,
      );
      return;
    }
    const defaultDir: SortDirection = nextField === "down" || nextField === "up" ? "desc" : "asc";
    setSortField(nextField);
    setSortDir(defaultDir);
    if (nextField !== "default") {
      setSortStatus(
        locale === "zh-CN"
          ? `已按 ${nextField} 排序`
          : `Sorted nodes by ${nextField}`,
      );
    }
  };

  const handleProbeBatch = async (targetIds?: string[]) => {
    setProbingBatch(true);
    try {
      const payload =
        targetIds && targetIds.length > 0
          ? { node_ids: targetIds, mode: probeMode }
          : { mode: probeMode };
      const res = await api.probeNodes(payload);
      await refreshAll();
      notify(tr("proxies.probeCompleted", { count: res.tested, mode: probeModeLabel(probeMode) }));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setProbingBatch(false);
    }
  };

  const handleProbeSingle = async (id: string) => {
    setProbingNodeIds((prev) => {
      const next = new Set(prev);
      next.add(id);
      return next;
    });
    try {
      const res = await api.probeNode(id, { mode: probeMode });
      if (res?.error) {
        notify(res.error, "error");
      }
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      await refreshAll();
      setProbingNodeIds((prev) => {
        const next = new Set(prev);
        next.delete(id);
        return next;
      });
    }
  };

  const handleProbeGroup = async (group: GroupConfig) => {
    setProbingGroupIds((prev) => {
      const next = new Set(prev);
      next.add(group.id);
      return next;
    });
    try {
      const effectiveRule = group.priority_rule || healthSettings?.priority_rule || "latency_first";
      const groupProbeMode: ProbeMode =
        probeMode === "urltest"
          ? effectiveRule === "speed_first"
            ? "speed_down"
            : "urltest"
          : probeMode;
      await api.probeGroup(group.id, { mode: groupProbeMode });
      await refreshAll();
      notify(tr("proxies.groupProbed", { name: group.name }));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setProbingGroupIds((prev) => {
        const next = new Set(prev);
        next.delete(group.id);
        return next;
      });
    }
  };

  const handleCreateCustomTab = async (rawName: string) => {
    const clean = rawName.trim();
    if (!clean) return;
    setSavingTabs(true);
    try {
      const next = Array.from(new Set([...customNodeTabs, clean]));
      await saveCustomNodeTabs(next);
      setSelectedTabIds((prev) => Array.from(new Set([...prev, `utag:${clean}`])));
      notify(tr("proxies.tabCreated", { name: clean }));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setSavingTabs(false);
    }
  };

  const handleDeleteCustomTab = async (tagName: string) => {
    const clean = tagName.trim();
    if (!clean) return;
    setSavingTabs(true);
    try {
      const nextTabs = customNodeTabs.filter((t) => t !== clean);
      await saveCustomNodeTabs(nextTabs);
      const affectedIds = nodes.filter((n) => nodeHasTag(n, clean)).map((n) => n.id);
      if (affectedIds.length > 0) {
        await api.batchNodes({ action: "update", ids: affectedIds, remove_tag: clean });
      }
      setSelectedTabIds((prev) => prev.filter((id) => id !== `utag:${clean}`));
      await refreshAll();
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setSavingTabs(false);
    }
  };

  const handleCommitRenameTab = async (oldName: string, newName: string) => {
    const clean = newName.trim();
    if (!clean || clean === oldName) {
      return;
    }
    setSavingTabs(true);
    try {
      const nextTabs = Array.from(
        new Set(customNodeTabs.map((t) => (t === oldName ? clean : t))),
      );
      if (!nextTabs.includes(clean)) nextTabs.push(clean);
      await saveCustomNodeTabs(nextTabs);
      const affectedIds = nodes.filter((n) => nodeHasTag(n, oldName)).map((n) => n.id);
      if (affectedIds.length > 0) {
        await api.batchNodes({
          action: "update",
          ids: affectedIds,
          remove_tag: oldName,
          add_tag: clean,
        });
      }
      setSelectedTabIds((prev) => prev.map((id) => (id === `utag:${oldName}` ? `utag:${clean}` : id)));
      await refreshAll();
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setSavingTabs(false);
    }
  };

  const selectedNodesList = useMemo(
    () => nodes.filter((n) => selectedSet.has(n.id)),
    [nodes, selectedSet],
  );

  const batchLockedSources = useMemo<LockedSourceTab[]>(() => {
    const seen = new Set<string>();
    const out: LockedSourceTab[] = [];
    for (const n of selectedNodesList) {
      const sid = (n.sub_id || "").trim();
      if (sid && !seen.has(sid)) {
        seen.add(sid);
        out.push({ id: sid, label: subNameMap.get(sid) || sid });
      }
    }
    return out;
  }, [selectedNodesList, subNameMap]);

  const batchTagStates = useMemo<Record<string, TagCheckState>>(() => {
    const map: Record<string, TagCheckState> = {};
    if (selectedNodesList.length === 0) return map;
    for (const tag of allUserTags) {
      let hit = 0;
      for (const n of selectedNodesList) {
        if (nodeHasTag(n, tag)) hit += 1;
      }
      map[tag] = hit === 0 ? "none" : hit === selectedNodesList.length ? "all" : "some";
    }
    return map;
  }, [selectedNodesList, allUserTags]);

  const handleBatchToggleTag = async (tagName: string, nextChecked: boolean) => {
    const clean = tagName.trim();
    if (!clean || selectedNodesList.length === 0) return;
    setSavingTabs(true);
    try {
      await api.batchNodes({
        action: "update",
        ids: selectedNodesList.map((n) => n.id),
        ...(nextChecked ? { add_tag: clean } : { remove_tag: clean }),
      });
      await refreshAll();
      notify(
        nextChecked
          ? tr("proxies.tabAdded", { count: selectedNodesList.length, name: clean })
          : tr("proxies.tabRemoved", { count: selectedNodesList.length, name: clean }),
      );
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setSavingTabs(false);
    }
  };

  const handleBatchCreateAndAssignTag = async (rawName: string) => {
    const clean = rawName.trim();
    if (!clean || selectedNodesList.length === 0) return;
    setSavingTabs(true);
    try {
      if (!customNodeTabs.includes(clean)) {
        await saveCustomNodeTabs([...customNodeTabs, clean]);
      }
      await api.batchNodes({
        action: "update",
        ids: selectedNodesList.map((n) => n.id),
        add_tag: clean,
      });
      await refreshAll();
      notify(tr("proxies.tabAdded", { count: selectedNodesList.length, name: clean }));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setSavingTabs(false);
    }
  };

  const timedOutNodes = useMemo(
    () => displayedNodes.filter((n) => typeof n.latency === "number" && n.latency < 0),
    [displayedNodes],
  );

  const duplicates = useMemo(() => duplicateNodeIds(displayedNodes, {
    nodes, groups, listeners, routing, profiles, activeProfileId, status, tailscaleDetourId,
  }), [displayedNodes, nodes, groups, listeners, routing, profiles, activeProfileId, status, tailscaleDetourId]);

  // A subscription refresh or profile edit may race with the confirmation dialog.
  // Recheck the same visible IDs against current records before deleting anything.
  const confirmDuplicateIds = async (ids: string[]) => {
    try {
      const [nodes, groups, listeners, routing, status, profiles, tailscale] = await Promise.all([
        api.listNodes(), api.listGroups(), api.listListeners(), api.getRouting(),
        api.getStatus(), api.listProfiles(), api.getTailscale(),
      ]);
      const fresh = new Map(nodes.map((node) => [node.id, node]));
      const visible = displayedNodes.flatMap((node) => fresh.get(node.id) || []);
      const checked = duplicateNodeIds(visible, {
        nodes, groups, listeners, routing, status,
        profiles: profiles.profiles, activeProfileId: profiles.active_id,
        tailscaleDetourId: tailscale.config.detour_id ?? "",
      });
      if (!checked) {
        notify(tr("proxies.dedupIncomplete"), "warning");
        return false;
      }
      const current = new Set(checked);
      if (current.size !== ids.length || ids.some((id) => !current.has(id))) {
        notify(tr("proxies.dedupChanged"), "warning");
        await refreshAll();
        return false;
      }
      return true;
    } catch {
      notify(tr("proxies.dedupIncomplete"), "warning");
      return false;
    }
  };

  const handleCopyNodeUri = async (node: NodeConfig) => {
    try {
      const res = await api.getNodeUri(node.id);
      const ok = await copyTextSafe(res.uri);
      if (ok) {
        notify(tr("toast.copied"));
      } else {
        notify(tr("proxies.copyUriFailed"), "error");
      }
    } catch (err) {
      notify(formatApiError(err), "error");
    }
  };

  const handleCloneNode = async (node: NodeConfig) => {
    try {
      const {
        id: _id,
        sub_id: _subId,
        latency: _lat,
        ping_ms: _ping,
        down_speed_mbps: _down,
        up_speed_mbps: _up,
        ...rest
      } = node;
      await api.addNode({
        ...rest,
        name: `${node.name} (Copy)`,
        user_alias: node.user_alias ? `${node.user_alias} (Copy)` : undefined,
      });
      await refreshAll();
      notify(tr("proxies.nodeCloned"));
    } catch (err) {
      notify(formatApiError(err), "error");
    }
  };

  const confirmBatchDelete = (ids: string[], kind: "selection" | "timeout" | "duplicate") => {
    if (!ids.length || batchBusy) return;
    const label = kind === "selection" ? tr("proxies.deleteSelected", { count: ids.length })
      : `${tr(kind === "timeout" ? "proxies.cleanTimedOut" : "proxies.deduplicate")} (${ids.length})`;
    setDeletion({
      message: locale === "zh-CN" ? `${label}？此操作无法撤销。` : `${label}? This cannot be undone.`,
      perform: async () => {
        setBatchBusy(true);
        try {
          if (kind === "duplicate" && !(await confirmDuplicateIds(ids))) return;
          const res = await api.batchNodes({ action: kind === "duplicate" ? "deduplicate" : "delete", ids });
          const dropped = new Set(ids);
          setSelectedIds((prev) => prev.filter((id) => !dropped.has(id)));
          await refreshAll();
          const key = kind === "selection" ? "proxies.deletedSelected"
            : kind === "timeout" ? "proxies.cleanedTimedOut" : "proxies.deduplicatedNodes";
          notify(tr(key, { count: res.deleted }));
        } catch (err) {
          if (kind === "duplicate" && (err as { response?: { status?: number } })?.response?.status === 409) {
            notify(tr("proxies.dedupChanged"), "warning");
            await refreshAll();
          } else {
            notify(formatApiError(err), "error");
          }
        } finally {
          setBatchBusy(false);
        }
      },
    });
  };

  const handleBatchExportSelected = async () => {
    if (selectedValidIds.length === 0) return;
    setBatchBusy(true);
    try {
      const uris: string[] = [];
      const chunkSize = 10;
      for (let i = 0; i < selectedValidIds.length; i += chunkSize) {
        const chunk = selectedValidIds.slice(i, i + chunkSize);
        const results = await Promise.allSettled(chunk.map((id) => api.getNodeUri(id)));
        for (const r of results) {
          if (r.status === "fulfilled" && r.value.uri) {
            uris.push(r.value.uri);
          }
        }
      }
      if (uris.length === 0) {
        notify(tr("proxies.copyUriFailed"), "error");
        return;
      }
      const ok = await copyTextSafe(uris.join("\n"));
      if (ok) {
        notify(tr("proxies.exportedSelectedUris", { count: uris.length }));
      } else {
        notify(tr("proxies.copyUriFailed"), "error");
      }
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setBatchBusy(false);
    }
  };

  const handleToggleFavorite = async (node: NodeConfig) => {
    try {
      await api.updateNode(node.id, { ...node, favorite: !node.favorite });
      await refreshAll();
    } catch (err) {
      notify(formatApiError(err), "error");
    }
  };

  const confirmDeleteNode = (id: string) => {
    const node = nodes.find((n) => n.id === id);
    if (!node) return;
    const name = node.user_alias || node.name;
    setDeletion({
      message: locale === "zh-CN" ? `删除节点“${name}”？` : `Delete node “${name}”?`,
      perform: () => handleDeleteNode(id),
    });
  };

  const handleDeleteNode = async (id: string) => {
    try {
      await api.deleteNode(id);
      setSelectedIds((prev) => prev.filter((item) => item !== id));
      await refreshAll();
    } catch (err) {
      notify(formatApiError(err), "error");
    }
  };

  const handleOpenQR = async (node: NodeConfig) => {
    if (activeTab !== "proxies") return;
    const request = ++qrRequest.current;
    try {
      const res = await api.getNodeUri(node.id);
      if (request !== qrRequest.current) return;
      setQrState({ name: node.user_alias || node.name, uri: res.uri });
    } catch (err) {
      if (request !== qrRequest.current) return;
      notify(formatApiError(err), "error");
    }
  };

  const openNodeInspector = (node: NodeConfig | null) => {
    setEditingNode(node);
    setInspectorMode("node");
  };

  const handleSelectGroupNode = async (groupId: string, nodeId: string, auto = false) => {
    try {
      await api.selectGroupNode(groupId, nodeId, auto);
      if (androidBridge.available() && status?.active_group_id === groupId) {
        let hint = "";
        if (!auto && nodeId) {
          const grp = groups.find((g) => g.id === groupId);
          const nd = nodes.find((n) => n.id === nodeId);
          const grpName = grp?.name?.trim() || "";
          const nodeName = (nd?.user_alias || nd?.name || "").trim();
          if (grpName && nodeName && nodeName !== grpName) {
            hint = `${grpName} → ${nodeName}`;
          } else {
            hint = grpName || nodeName;
          }
        }
        androidBridge.refreshVpnNotification(hint);
      }
      await refreshAll();
    } catch (err) {
      notify(formatApiError(err), "error");
    }
  };

  const openCreateGroupForm = () => {
    setEditingGroupId(null);
    setGroupName("");
    setGroupStrategy("selector");
    setGroupPriorityRule("");
    setGroupAutoFailover("inherit");
    setGroupFailoverTrigger("high_latency_or_unavailable");
    setGroupHighLatencyInput("");
    setGroupLoadBalanceShardsInput("");
    setGroupLoadBalanceMode("round_robin");
    setGroupDetourId("");
    setGroupIntervalVal(5);
    setGroupIntervalUnit("m");
    setGroupToleranceVal(50);
    setGroupToleranceUnit("ms");
    setGroupSortOrder(groups.length);
    setGroupSelectedNodeId("");
    setGroupManualPin(false);
    setGroupNodeIds([]);
    setInspectorMode("group");
  };

  const openEditGroupForm = (g: GroupConfig) => {
    const strat = canonicalStrategy(g.strategy);
    const parsedInt = parseGoDuration(
      g.interval || (strat === "failover" ? "5m" : strat === "loadbalance" ? "10m" : "5m"),
      ["ms", "s", "m", "h", "d"],
      { value: strat === "failover" ? 1 : strat === "loadbalance" ? 10 : 5, unit: "m" },
    );
    const parsedTol = splitMilliseconds(
      g.tolerance_ms || (strat === "failover" ? 150 : 50),
      ["ms", "s", "m"],
      "ms",
    );
    setEditingGroupId(g.id);
    setGroupName(g.name);
    setGroupStrategy(strat);
    setGroupPriorityRule(g.priority_rule === "speed_first" || g.priority_rule === "latency_first" ? g.priority_rule : "");
    setGroupAutoFailover(
      strat === "selector"
        ? g.auto_failover === true
          ? "on"
          : g.auto_failover === false
            ? "off"
            : "inherit"
        : "inherit",
    );
    setGroupFailoverTrigger(
      g.failover_trigger === "unavailable_only" ? "unavailable_only" : "high_latency_or_unavailable",
    );
    setGroupHighLatencyInput(g.high_latency_ms && g.high_latency_ms > 0 ? String(g.high_latency_ms) : "");
    setGroupLoadBalanceShardsInput(
      g.load_balance_shards && g.load_balance_shards > 0 ? String(g.load_balance_shards) : "",
    );
    setGroupLoadBalanceMode(
      strat === "loadbalance"
        ? normalizeLoadBalanceMode(g.load_balance_mode, "domain_hash")
        : "round_robin",
    );
    setGroupDetourId(g.detour_id || "");
    setGroupIntervalVal(parsedInt.value);
    setGroupIntervalUnit(parsedInt.unit);
    setGroupToleranceVal(parsedTol.value);
    setGroupToleranceUnit(parsedTol.unit);
    setGroupSortOrder(g.sort_order || 0);
    setGroupSelectedNodeId(g.selected_node_id || "");
    setGroupManualPin(Boolean(g.manual_pin));
    setGroupNodeIds(g.node_ids || []);
    setInspectorMode("group");
  };

  const closeGroupForm = () => {
    setEditingGroupId(null);
    setInspectorMode(null);
  };

  const handleSubmitGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (savingGroup || !groupName.trim()) return;
    const editor = e.currentTarget;
    setSavingGroup(true);
    try {
      let nextSelected = "";
      let nextManualPin = false;
      if (groupStrategy === "selector") {
        nextSelected =
          groupSelectedNodeId && groupNodeIds.includes(groupSelectedNodeId)
            ? groupSelectedNodeId
            : groupNodeIds[0] || "";
      } else if (groupStrategy === "urltest" || groupStrategy === "failover") {
        const effectiveRule = groupPriorityRule || healthSettings?.priority_rule || "latency_first";
        if (groupManualPin && groupSelectedNodeId && groupNodeIds.includes(groupSelectedNodeId)) {
          nextSelected = groupSelectedNodeId;
          nextManualPin = true;
        } else if (
          effectiveRule === "speed_first" &&
          groupSelectedNodeId &&
          groupNodeIds.includes(groupSelectedNodeId)
        ) {
          nextSelected = groupSelectedNodeId;
          nextManualPin = false;
        }
      }
      const selectorFailoverActive =
        groupStrategy === "selector" &&
        (groupAutoFailover === "on" || (groupAutoFailover === "inherit" && Boolean(healthSettings?.failover)));
      const supportsTrigger = groupStrategy === "failover" || groupStrategy === "urltest" || selectorFailoverActive;
      const needsHealthTiming = groupStrategy !== "selector" || selectorFailoverActive;
      const serializedInterval =
        groupIntervalVal > 0
          ? formatGoDuration(groupIntervalVal, groupIntervalUnit)
          : groupStrategy === "loadbalance"
            ? "10m"
            : "5m";
      const serializedToleranceMs = Math.max(0, joinToMilliseconds(groupToleranceVal, groupToleranceUnit));
      const parsedGroupHighLat = groupHighLatencyInput.trim() === "" ? 0 : Math.round(Number(groupHighLatencyInput));
      const serializedHighLat =
        supportsTrigger && groupFailoverTrigger === "high_latency_or_unavailable" && Number.isFinite(parsedGroupHighLat) && parsedGroupHighLat > 0
          ? Math.min(10000, Math.max(100, parsedGroupHighLat))
          : 0;
      const serializedLBShards =
        groupStrategy === "loadbalance"
          ? serializeLoadBalanceShards(groupLoadBalanceShardsInput, groupLoadBalanceMode, nativeLbV2)
          : 0;
      const serializedLBMode = groupStrategy === "loadbalance" ? groupLoadBalanceMode : "";
      const payload = {
        name: groupName.trim(),
        strategy: groupStrategy,
        selected_node_id: nextSelected,
        manual_pin: nextManualPin,
        priority_rule: groupPriorityRule,
        auto_failover:
          groupStrategy === "selector"
            ? groupAutoFailover === "inherit"
              ? null
              : groupAutoFailover === "on"
            : null,
        failover_trigger: (supportsTrigger ? groupFailoverTrigger : "") as GroupConfig["failover_trigger"],
        high_latency_ms: serializedHighLat,
        load_balance_shards: serializedLBShards,
        load_balance_mode: serializedLBMode as GroupConfig["load_balance_mode"],
        detour_id: groupDetourId.trim(),
        interval: needsHealthTiming ? serializedInterval : "",
        tolerance_ms: needsHealthTiming ? serializedToleranceMs || (groupStrategy === "failover" ? 150 : 50) : 0,
        sort_order: groupSortOrder,
        node_ids: groupNodeIds,
      };
      if (editingGroupId) {
        await api.updateGroup(editingGroupId, { id: editingGroupId, ...payload });
        notify(locale === "zh-CN" ? "策略分组已更新" : "Policy group updated");
      } else {
        await api.createGroup(payload);
        notify(locale === "zh-CN" ? "策略分组已创建" : "Policy group created");
      }
      if (editor.isConnected) closeGroupForm();
      await refreshAll();
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setSavingGroup(false);
    }
  };

  const displayedGroups = useMemo(() => {
    const copy = [...groups];
    if (groupSortBy === "manual") {
      if (groupOrderOverride) {
        const orderMap = new Map<string, number>();
        groupOrderOverride.forEach((id, idx) => orderMap.set(id, idx));
        copy.sort((a, b) => (orderMap.get(a.id) ?? a.sort_order) - (orderMap.get(b.id) ?? b.sort_order));
      } else {
        copy.sort((a, b) => (a.sort_order ?? 0) - (b.sort_order ?? 0));
      }
      return copy;
    }
    if (groupSortBy === "name") {
      copy.sort((a, b) => groupCollator.compare(a.name, b.name));
    } else if (groupSortBy === "strategy") {
      copy.sort(
        (a, b) =>
          groupCollator.compare(canonicalStrategy(a.strategy), canonicalStrategy(b.strategy)) ||
          groupCollator.compare(a.name, b.name),
      );
    } else if (groupSortBy === "count") {
      copy.sort((a, b) => (b.node_ids?.length || 0) - (a.node_ids?.length || 0) || groupCollator.compare(a.name, b.name));
    }
    return copy;
  }, [groups, groupSortBy, groupOrderOverride]);

  const persistGroupOrder = async (orderedIds: string[]) => {
    try {
      await api.reorderGroups(orderedIds);
      setGroupOrderOverride(null);
      groupOrderOverrideRef.current = null;
      await refreshAll();
      notify(tr("proxies.groupReordered"));
    } catch (err) {
      setGroupOrderOverride(null);
      groupOrderOverrideRef.current = null;
      notify(formatApiError(err), "error");
    }
  };

  const swapGroupOrderDraft = (fromIndex: number, toIndex: number) => {
    const base = groupOrderOverrideRef.current || displayedGroups.map((g) => g.id);
    if (fromIndex === toIndex || toIndex < 0 || toIndex >= base.length) return;
    const next = [...base];
    const [item] = next.splice(fromIndex, 1);
    if (!item) return;
    next.splice(toIndex, 0, item);
    groupOrderOverrideRef.current = next;
    setGroupOrderOverride(next);
  };

  const moveGroupOrder = (idx: number, delta: -1 | 1) => {
    const targetIdx = idx + delta;
    const ids = displayedGroups.map((g) => g.id);
    if (targetIdx < 0 || targetIdx >= ids.length) return;
    const next = [...ids];
    const [item] = next.splice(idx, 1);
    if (!item) return;
    next.splice(targetIdx, 0, item);
    groupOrderOverrideRef.current = next;
    setGroupOrderOverride(next);
    void persistGroupOrder(next);
  };

  const groupDragHandlersRef = useRef({ swapGroupOrderDraft, persistGroupOrder });
  groupDragHandlersRef.current = { swapGroupOrderDraft, persistGroupOrder };

  useEffect(() => {
    if (groupDragIndex === null) return;
    const onPointerMove = (e: PointerEvent) => {
      const currentIdx = activeGroupDragRef.current;
      if (currentIdx === null || !groupListRef.current) return;
      const cards = Array.from(groupListRef.current.querySelectorAll<HTMLElement>("[data-group-card]"));
      for (const card of cards) {
        const idxAttr = Number(card.dataset.groupCard);
        if (!Number.isFinite(idxAttr) || idxAttr === currentIdx) continue;
        const rect = card.getBoundingClientRect();
        if (
          e.clientX >= rect.left &&
          e.clientX <= rect.right &&
          ((currentIdx < idxAttr && e.clientY > rect.top + rect.height / 2) ||
            (currentIdx > idxAttr && e.clientY < rect.top + rect.height / 2))
        ) {
          groupDragHandlersRef.current.swapGroupOrderDraft(currentIdx, idxAttr);
          activeGroupDragRef.current = idxAttr;
          setGroupDragIndex(idxAttr);
          break;
        }
      }
    };

    const endGroupDrag = () => {
      if (activeGroupDragRef.current !== null) {
        activeGroupDragRef.current = null;
        setGroupDragIndex(null);
        const pending = groupOrderOverrideRef.current;
        if (pending && pending.length > 0) {
          void groupDragHandlersRef.current.persistGroupOrder(pending);
        }
      }
    };

    window.addEventListener("pointermove", onPointerMove);
    window.addEventListener("pointerup", endGroupDrag);
    window.addEventListener("pointercancel", endGroupDrag);
    return () => {
      window.removeEventListener("pointermove", onPointerMove);
      window.removeEventListener("pointerup", endGroupDrag);
      window.removeEventListener("pointercancel", endGroupDrag);
    };
  }, [groupDragIndex !== null]);

  const handleDeleteGroup = async (groupId: string) => {
    try {
      await api.deleteGroup(groupId);
      if (editingGroupId === groupId) {
        closeGroupForm();
      }
      await refreshAll();
    } catch (err) {
      notify(formatApiError(err), "error");
    }
  };

  const getNodeSourceLabel = (n: NodeConfig): string => {
    const sid = n.sub_id?.trim();
    if (sid) return subNameMap.get(sid) || sid;
    const grp = n.group?.trim();
    if (grp && !(n.tags || []).includes(grp)) return `#${grp}`;
    return tr("proxies.sourceManual");
  };

  const getDetourLabel = (detourId?: string) => {
    const id = (detourId || "").trim();
    if (!id) return "";
    const g = groups.find((item) => item.id === id);
    if (g) return g.name;
    const targetNode = nodes.find((item) => item.id === id);
    if (targetNode) return targetNode.user_alias || targetNode.name;
    return id;
  };

  const renderStrategyPill = (strat: GroupStrategy, memberCount: number) => {
    const config: Record<
      GroupStrategy,
      { label: string; icon: React.ReactNode; toneClass: string }
    > = {
      selector: {
        label: locale === "zh-CN" ? "手动选择" : "Manual",
        icon: <Hand className="h-3 w-3 shrink-0" aria-hidden="true" />,
        toneClass: "border-border/80 bg-muted/75 text-foreground/80",
      },
      urltest: {
        label: locale === "zh-CN" ? "自动优选" : "Auto Fast",
        icon: <Zap className="h-3 w-3 shrink-0" aria-hidden="true" />,
        toneClass: "border-primary/35 bg-primary/12 text-primary",
      },
      failover: {
        label: locale === "zh-CN" ? "故障转移" : "Failover",
        icon: <ShieldCheck className="h-3 w-3 shrink-0" aria-hidden="true" />,
        toneClass: "border-amber-500/35 bg-amber-500/12 text-amber-700 dark:text-amber-400",
      },
      loadbalance: {
        label: locale === "zh-CN" ? "负载均衡" : "Load Balance",
        icon: <GitBranch className="h-3 w-3 shrink-0" aria-hidden="true" />,
        toneClass: "border-emerald-500/35 bg-emerald-500/12 text-emerald-700 dark:text-emerald-400",
      },
    };
    const c = config[strat];
    return (
      <>
        <span
          className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-full border px-2 py-0.5 text-[11px] font-medium leading-none ${c.toneClass}`}
        >
          {c.icon}
          <span>{c.label}</span>
        </span>
        <span className="inline-flex shrink-0 items-center whitespace-nowrap rounded-full bg-muted/60 px-1.5 py-0.5 text-[10px] leading-none text-muted-foreground tabular-nums">
          {locale === "zh-CN" ? `${memberCount} 节点` : `${memberCount} nodes`}
        </span>
      </>
    );
  };

  const nodeHealthLabel = (state: NodeHealthState) => {
    switch (state) {
      case "ok":
        return tr("proxies.statusOk");
      case "high":
        return tr("proxies.statusHigh");
      case "unavailable":
        return tr("proxies.statusUnavailable");
      default:
        return tr("proxies.statusUntested");
    }
  };

  const renderNodeTelemetryBadge = (n: NodeConfig, showExtraWhenWide = false) => {
    const healthState = getNodeHealthState(n.latency, highLatencyMs);
    const health = getNodeHealthStyles(healthState);

    return (
      <HoverPopover
        stopPropagationOnTap
        ariaLabel={tr("proxies.metricUrl")}
        maxWidthPx={280}
        className="inline-flex shrink-0 items-center gap-1.5 cursor-help"
        content={
          <div className="space-y-2 text-xs tabular-nums">
            <div className="flex items-center justify-between gap-2 border-b border-border pb-1.5">
              <span className="truncate font-semibold text-foreground">{n.user_alias || n.name}</span>
              <span className="shrink-0 badge-radius bg-muted px-1.5 py-0.5 text-[10px] uppercase text-muted-foreground">
                {n.protocol}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="break-all font-mono text-[11px] text-muted-foreground">
                {n.address}:{n.port}
              </span>
              <span
                className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-1.5 py-0.5 text-[10px] font-medium leading-none ${health.badgeClass}`}
              >
                <span className={`h-1.5 w-1.5 rounded-full ${health.dotClass}`} aria-hidden="true" />
                {nodeHealthLabel(healthState)}
              </span>
            </div>
            <div className="grid grid-cols-2 gap-x-4 gap-y-1.5 pt-0.5 text-[11px]">
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">{tr("proxies.metricPing")}</span>
                <span className="font-medium text-foreground">{formatLatency(n.ping_ms)}</span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">{tr("proxies.metricUrl")}</span>
                <span className={`font-medium ${health.textClass}`}>{formatLatency(n.latency)}</span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">{tr("proxies.metricDown")}</span>
                <span className="font-medium text-emerald-600 dark:text-emerald-400">
                  {formatSpeedMbps(n.down_speed_mbps)}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">{tr("proxies.metricUp")}</span>
                <span className="font-medium text-sky-500">{formatSpeedMbps(n.up_speed_mbps)}</span>
              </div>
            </div>
          </div>
        }
      >
        <span
          className={`inline-flex items-center gap-1 badge-radius border px-1.5 py-0.5 text-[11px] font-medium leading-none tabular-nums ${health.badgeClass}`}
        >
          <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${health.dotClass}`} aria-hidden="true" />
          <span>{formatLatency(n.latency)}</span>
        </span>
        {showExtraWhenWide && n.down_speed_mbps && n.down_speed_mbps > 0 ? (
          <span className="node-card-extra-metric inline-flex items-center text-[11px] font-medium leading-none text-emerald-600 dark:text-emerald-400 tabular-nums">
            ↓{formatSpeedMbps(n.down_speed_mbps)}
          </span>
        ) : null}
      </HoverPopover>
    );
  };

  const renderNodeActionButtons = (n: NodeConfig, compact = false) => {
    const isActive = isProxyRunning && !status?.active_group_id && status?.active_node_id === n.id;
    const displayName = n.user_alias || n.name;
    const connectTip = isActive ? tr("action.disconnect") : tr("action.connect");
    return (
      <div className={`flex flex-nowrap items-center gap-0.5 ${compact ? "justify-start" : "justify-end"}`}>
        <InlineButton
          type="button"
          onClick={() => void toggleConnect(isActive ? undefined : { nodeId: n.id })}
          title={connectTip}
          aria-label={`${connectTip} ${displayName}`}
          className={[
            "inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-[6px] border transition-[color,background-color,border-color,transform] duration-150 active:scale-[0.95]",
            isActive
              ? "border-primary/45 bg-primary/15 text-primary hover:bg-primary/25"
              : "border-transparent text-primary hover:bg-primary/15",
          ].join(" ")}
        >
          {isActive ? (
            <Square className="h-3 w-3 fill-current" aria-hidden="true" />
          ) : (
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
          )}
        </InlineButton>

        {compact ? (
          <InlineButton
            type="button"
            onClick={() => void handleToggleFavorite(n)}
            title={tr("proxies.tabFavorites")}
            aria-label={`${tr("proxies.tabFavorites")} ${displayName}`}
            className={[
              "inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-[6px] transition-[color,background-color,transform] duration-150 active:scale-[0.95] hover:bg-muted",
              n.favorite ? "text-amber-500" : "text-muted-foreground hover:text-foreground",
            ].join(" ")}
          >
            <Star className="h-3.5 w-3.5" fill={n.favorite ? "currentColor" : "none"} aria-hidden="true" />
          </InlineButton>
        ) : null}

        <InlineButton
          type="button"
          onClick={() => void handleProbeSingle(n.id)}
          disabled={probingNodeIds.has(n.id)}
          title={tr("proxies.metricUrl")}
          aria-label={`Probe ${displayName}`}
          className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-[6px] text-muted-foreground transition-[color,background-color,transform] duration-150 active:scale-[0.95] hover:bg-muted hover:text-foreground disabled:opacity-50"
        >
          <Gauge className={`h-3.5 w-3.5 ${probingNodeIds.has(n.id) ? "animate-spin text-primary" : ""}`} aria-hidden="true" />
        </InlineButton>

        <InlineButton
          type="button"
          onClick={() => openNodeInspector(n)}
          title={tr("action.edit")}
          aria-label={`${tr("action.edit")} ${displayName}`}
          className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-[6px] text-muted-foreground transition-[color,background-color,transform] duration-150 active:scale-[0.95] hover:bg-muted hover:text-foreground"
        >
          <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
        </InlineButton>

        <InlineButton
          type="button"
          onClick={() => void handleOpenQR(n)}
          title={tr("proxies.qrTitle")}
          aria-label={`${tr("proxies.qrTitle")} ${displayName}`}
          className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-[6px] text-muted-foreground transition-[color,background-color,transform] duration-150 active:scale-[0.95] hover:bg-muted hover:text-foreground"
        >
          <QrCode className="h-3.5 w-3.5" aria-hidden="true" />
        </InlineButton>

        <InlineButton
          type="button"
          onClick={() => confirmDeleteNode(n.id)}
          title={tr("action.delete")}
          aria-label={`${tr("action.delete")} ${displayName}`}
          className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-[6px] text-muted-foreground transition-[color,background-color,transform] duration-150 active:scale-[0.95] hover:bg-destructive/15 hover:text-destructive"
        >
          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
        </InlineButton>
      </div>
    );
  };

  const strategyDescKey =
    groupStrategy === "urltest"
      ? "proxies.strategyUrltestDesc"
      : groupStrategy === "failover"
        ? "proxies.strategyFailoverDesc"
        : groupStrategy === "loadbalance"
          ? "proxies.strategyLoadbalanceDesc"
          : "proxies.strategySelectorDesc";

  const globalRuleLabel = (rule?: string) => {
    if (rule === "speed_first") return tr("settings.ruleSpeedFirst");
    return tr("settings.ruleLatencyFirst");
  };
  const globalFailoverStateLabel = healthSettings?.failover
    ? locale === "zh-CN"
      ? "开启"
      : "On"
    : locale === "zh-CN"
      ? "关闭"
      : "Off";

  const isFiltered = effectiveSelectedTabIds.length > 0 || Boolean(search.trim()) || protoFilter !== "all";
  const primaryProbeTargets =
    selectedValidIds.length > 0
      ? selectedValidIds
      : isFiltered
        ? displayedNodes.map((n) => n.id)
        : undefined;
  const primaryProbeLabel =
    selectedValidIds.length > 0
      ? tr("proxies.probeSelected", { count: selectedValidIds.length })
      : isFiltered
        ? tr("proxies.probeFiltered", { count: displayedNodes.length })
        : tr("action.testAll");

  const {
    widths: nodeColWidths,
    resizingCol: resizingNodeCol,
    startResize: startNodeColResize,
    resetColumn: resetNodeColWidth,
  } = useResizableColumns("proxies-nodes", PROXY_TABLE_COL_SPECS);

  const renderSortableColHeader = (col: NodeSortField, label: string, widthKey: ProxyTableCol) => {
    const isSorted = sortField === col;
    return (
      <th
        scope="col"
        className="sortable-th whitespace-nowrap"
        aria-sort={isSorted ? (sortDir === "asc" ? "ascending" : "descending") : undefined}
      >
        <InlineButton type="button" onClick={() => handleSortFieldChange(col)}>
          <span>{label}</span>
          {isSorted ? (
            sortDir === "asc" ? (
              <ArrowUp className="h-3.5 w-3.5 shrink-0 text-primary" aria-hidden="true" />
            ) : (
              <ArrowDown className="h-3.5 w-3.5 shrink-0 text-primary" aria-hidden="true" />
            )
          ) : (
            <ArrowUpDown className="h-3.5 w-3.5 shrink-0 opacity-45" aria-hidden="true" />
          )}
        </InlineButton>
        <ColumnResizeHandle
          active={resizingNodeCol === widthKey}
          title={tr("table.resizeHint")}
          onPointerDown={(e) => startNodeColResize(widthKey, e)}
          onDoubleClick={() => resetNodeColWidth(widthKey)}
        />
      </th>
    );
  };

  const inspectedNode = useMemo(() => {
    if (!editingNode) return null;
    return nodes.find((n) => n.id === editingNode.id) ?? editingNode;
  }, [nodes, editingNode]);

  return (
    <div className="flex flex-col md:flex-row md:items-start gap-4">
      <div className="flex-1 min-w-0 space-y-4">
      <p role="status" className="visually-hidden">
        {sortStatus}
      </p>

      {/* Policy Groups */}
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 space-y-0 pb-2.5">
          <div className="flex items-center gap-2">
            <Layers className="h-4 w-4 text-primary" aria-hidden="true" />
            <CardTitle className="text-sm font-semibold">{tr("proxies.groupsTitle")}</CardTitle>
          </div>
          <div className="flex shrink-0 items-center gap-2 whitespace-nowrap">
            {groups.length > 1 ? (
              <Select
                size="sm"
                className="w-32 shrink-0"
                aria-label={tr("proxies.groupSortBy")}
                value={groupSortBy}
                onChange={(e) => setGroupSortBy(e.target.value as GroupSortMode)}
              >
                <option value="manual">{tr("proxies.groupSortManual")}</option>
                <option value="name">{tr("proxies.groupSortName")}</option>
                <option value="strategy">{tr("proxies.groupSortStrategy")}</option>
                <option value="count">{tr("proxies.groupSortCount")}</option>
              </Select>
            ) : null}
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="shrink-0 whitespace-nowrap"
              onClick={openCreateGroupForm}
            >
              <Plus className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
              {tr("proxies.addGroup")}
            </Button>
          </div>
        </CardHeader>

        <CardContent className="space-y-3">
          {displayedGroups.length === 0 ? (
            <p className="text-xs text-muted-foreground">{tr("proxies.groupEmpty")}</p>
          ) : (
            <div ref={groupListRef} className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,19rem),1fr))] gap-3">
              {displayedGroups.map((g, idx) => {
                const strat = canonicalStrategy(g.strategy);
                const lbPool =
                  strat === "loadbalance"
                    ? computeLoadBalancePool(
                        g.node_ids || [],
                        nodeMap,
                        g.load_balance_shards,
                        g.load_balance_mode,
                        nativeLbV1,
                        nativeLbV2,
                        isProxyRunning ? status?.live_lb_pools?.[g.id] : undefined,
                      )
                    : null;
                const dragging = groupDragIndex === idx;
                return (
                  <div
                    key={g.id}
                    data-group-card={idx}
                    className={`prism-card-interactive space-y-2 rounded-[10px] border border-border bg-muted/20 p-3 ${
                      dragging ? "rule-row-dragging" : "hover:border-primary/40"
                    }`}
                  >
                    {/* Row 1: Strict single-line title + 6 aligned action icons (never wraps on resize) */}
                    <div className="flex h-7 items-center justify-between gap-2">
                      <div className="flex min-w-0 flex-1 items-center gap-1.5">
                        {groupSortBy === "manual" && displayedGroups.length > 1 ? (
                          <InlineButton
                            type="button"
                            onPointerDown={() => {
                              groupOrderOverrideRef.current = displayedGroups.map((item) => item.id);
                              activeGroupDragRef.current = idx;
                              setGroupDragIndex(idx);
                            }}
                            aria-label={tr("routing.dragHandle")}
                            title={tr("routing.dragHandle")}
                            className="drag-handle inline-flex h-6 w-6 shrink-0 cursor-grab items-center justify-center rounded-[4px] text-muted-foreground hover:bg-muted hover:text-foreground active:cursor-grabbing max-md:min-h-10 max-md:min-w-10"
                          >
                            <GripVertical className="h-3.5 w-3.5" aria-hidden="true" />
                          </InlineButton>
                        ) : null}
                        <span className="min-w-0 truncate text-[13px] font-semibold leading-none text-foreground" title={g.name}>
                          {g.name}
                        </span>
                      </div>
                      <div className="flex shrink-0 flex-nowrap items-center gap-0.5">
                        {groupSortBy === "manual" && displayedGroups.length > 1 ? (
                          <>
                            <InlineButton
                              type="button"
                              disabled={idx === 0}
                              onClick={() => moveGroupOrder(idx, -1)}
                              title={locale === "zh-CN" ? "上移" : "Move up"}
                              aria-label="Move group up"
                              className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-[6px] text-muted-foreground transition-colors hover:bg-muted hover:text-foreground disabled:opacity-30"
                            >
                              <ArrowUp className="h-3.5 w-3.5" aria-hidden="true" />
                            </InlineButton>
                            <InlineButton
                              type="button"
                              disabled={idx === displayedGroups.length - 1}
                              onClick={() => moveGroupOrder(idx, 1)}
                              title={locale === "zh-CN" ? "下移" : "Move down"}
                              aria-label="Move group down"
                              className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-[6px] text-muted-foreground transition-colors hover:bg-muted hover:text-foreground disabled:opacity-30"
                            >
                              <ArrowDown className="h-3.5 w-3.5" aria-hidden="true" />
                            </InlineButton>
                          </>
                        ) : null}
                        <InlineButton
                          type="button"
                          disabled={probingGroupIds.has(g.id)}
                          onClick={() => void handleProbeGroup(g)}
                          title={tr("proxies.probeGroupBtn")}
                          aria-label={`${tr("proxies.probeGroupBtn")} ${g.name}`}
                          className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-[6px] text-muted-foreground transition-[color,background-color,transform] duration-150 active:scale-[0.95] hover:bg-muted hover:text-foreground disabled:opacity-50"
                        >
                          <Gauge className={`h-3.5 w-3.5 ${probingGroupIds.has(g.id) ? "animate-spin text-primary" : ""}`} aria-hidden="true" />
                        </InlineButton>
                        {(() => {
                          const groupActive = isProxyRunning && status?.active_group_id === g.id;
                          const tip = groupActive ? tr("action.disconnect") : tr("action.connect");
                          return (
                            <InlineButton
                              type="button"
                              onClick={() => void toggleConnect(groupActive ? undefined : { groupId: g.id })}
                              title={tip}
                              aria-label={`${tip} ${g.name}`}
                              className={[
                                "inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-[6px] border transition-[color,background-color,border-color,transform] duration-150 active:scale-[0.95]",
                                groupActive
                                  ? "border-primary/45 bg-primary/15 text-primary hover:bg-primary/25"
                                  : "border-transparent text-primary hover:bg-primary/15",
                              ].join(" ")}
                            >
                              {groupActive ? (
                                <Square className="h-3 w-3 fill-current" aria-hidden="true" />
                              ) : (
                                <Play className="h-3.5 w-3.5" aria-hidden="true" />
                              )}
                            </InlineButton>
                          );
                        })()}
                        <InlineButton
                          type="button"
                          onClick={() => openEditGroupForm(g)}
                          title={tr("proxies.editGroup")}
                          aria-label={`${tr("proxies.editGroup")} ${g.name}`}
                          className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-[6px] text-muted-foreground transition-[color,background-color,transform] duration-150 active:scale-[0.95] hover:bg-muted hover:text-foreground"
                        >
                          <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                        </InlineButton>
                        <InlineButton
                          type="button"
                          onClick={() => setDeletion({
                            message: locale === "zh-CN" ? `删除分组“${g.name}”？` : `Delete group “${g.name}”?`,
                            perform: () => handleDeleteGroup(g.id),
                          })}
                          title={tr("action.delete")}
                          aria-label={`${tr("action.delete")} ${g.name}`}
                          className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-[6px] text-muted-foreground transition-[color,background-color,transform] duration-150 active:scale-[0.95] hover:bg-destructive/15 hover:text-destructive"
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                        </InlineButton>
                      </div>
                    </div>

                    {/* Row 2: Harmonious localized strategy pill + count + metadata badges */}
                    <div className="flex flex-wrap items-center gap-1.5">
                      {renderStrategyPill(strat, (g.node_ids || []).length)}
                      {(strat === "urltest" || strat === "failover") && g.manual_pin ? (
                        <>
                          <span className="inline-flex shrink-0 items-center whitespace-nowrap rounded-full border border-amber-500/40 bg-amber-500/12 px-2 py-0.5 text-[10px] font-medium leading-none text-amber-700 dark:text-amber-400">
                            {tr("proxies.manualPinnedBadge")}
                          </span>
                          <InlineButton
                            type="button"
                            onClick={() => void handleSelectGroupNode(g.id, "", true)}
                            className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-full border border-primary/35 bg-primary/10 px-2 py-0.5 text-[10px] font-medium leading-none text-primary transition-colors hover:bg-primary/20"
                          >
                            <RotateCcw className="h-2.5 w-2.5" aria-hidden="true" />
                            <span>{tr("proxies.restoreAutoBtn")}</span>
                          </InlineButton>
                        </>
                      ) : null}
                      {g.priority_rule ? (
                        <span className="inline-flex shrink-0 items-center whitespace-nowrap rounded-full border border-border bg-background px-1.5 py-0.5 text-[10px] leading-none text-muted-foreground">
                          {globalRuleLabel(g.priority_rule)}
                        </span>
                      ) : null}
                      {strat === "selector" && (g.auto_failover === true || g.auto_failover === false) ? (
                        <span className="inline-flex shrink-0 items-center whitespace-nowrap rounded-full border border-border bg-background px-1.5 py-0.5 text-[10px] leading-none text-muted-foreground">
                          {g.auto_failover
                            ? locale === "zh-CN"
                              ? "自动切换"
                              : "Auto Switch"
                            : locale === "zh-CN"
                              ? "仅排序"
                              : "Rank Only"}
                        </span>
                      ) : null}
                      {strat === "failover" ||
                      (strat === "selector" &&
                        (g.auto_failover === true || (g.auto_failover == null && healthSettings?.failover))) ? (
                        <span className="inline-flex shrink-0 items-center whitespace-nowrap rounded-full border border-border bg-background px-1.5 py-0.5 text-[10px] leading-none text-muted-foreground">
                          {g.failover_trigger === "unavailable_only"
                            ? tr("proxies.failoverTriggerBadgeUnavailable")
                            : tr("proxies.failoverTriggerBadgeHighLat", {
                                ms: g.high_latency_ms && g.high_latency_ms > 0 ? g.high_latency_ms : highLatencyMs,
                              })}
                        </span>
                      ) : null}
                      {lbPool
                        ? (() => {
                            const poolTotal = lbPool.healthyCount > 0 ? lbPool.healthyCount : lbPool.totalCount;
                            const countText =
                              lbPool.limitedTopN || (lbPool.activeCount === 0 && lbPool.totalCount > 0)
                                ? tr("proxies.loadBalanceCountTopN", {
                                    active: lbPool.activeCount,
                                    total: poolTotal,
                                  })
                                : tr("proxies.loadBalanceCountAll", { count: lbPool.activeCount });
                            const modeBadgeText =
                              lbPool.mode === "random"
                                ? tr("proxies.loadBalanceModeBadgeRandom", { count: countText })
                                : lbPool.mode === "round_robin"
                                  ? tr("proxies.loadBalanceModeBadgeRoundRobin", { count: countText })
                                  : tr("proxies.loadBalanceShardsBadge", { count: countText });
                            return (
                              <>
                                <span className="inline-flex shrink-0 items-center whitespace-nowrap rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-medium leading-none text-emerald-700 dark:text-emerald-300 tabular-nums">
                                  {modeBadgeText}
                                </span>
                                <span
                                  className={[
                                    "inline-flex shrink-0 items-center whitespace-nowrap rounded-full border px-1.5 py-0.5 text-[10px] leading-none",
                                    lbPool.source === "live"
                                      ? "border-primary/35 bg-primary/10 text-primary"
                                      : "border-border bg-background text-muted-foreground",
                                  ].join(" ")}
                                >
                                  {lbPool.source === "live"
                                    ? tr("proxies.loadBalancePoolLiveBadge")
                                    : tr("proxies.loadBalancePoolEstimatedBadge")}
                                </span>
                                {lbPool.degradedLegacy ? (
                                  <span className="inline-flex shrink-0 items-center whitespace-nowrap rounded-full border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 text-[10px] font-medium leading-none text-amber-700 dark:text-amber-300">
                                    {tr("proxies.loadBalanceLegacyFallbackBadge")}
                                  </span>
                                ) : null}
                              </>
                            );
                          })()
                        : null}
                      {g.detour_id ? (
                        <span
                          className="inline-flex shrink-0 max-w-[12rem] items-center truncate whitespace-nowrap rounded-full border border-primary/30 bg-primary/10 px-2 py-0.5 text-[10px] font-medium leading-none text-primary"
                          title={tr("node.detourVia", { name: getDetourLabel(g.detour_id) })}
                        >
                          {tr("node.detourVia", { name: getDetourLabel(g.detour_id) })}
                        </span>
                      ) : null}
                    </div>

                    {lbPool ? (
                      <p className="text-[11px] leading-snug text-muted-foreground">
                        {lbPool.mode === "random"
                          ? tr("proxies.lbRandomReadonlyHint")
                          : lbPool.mode === "round_robin"
                            ? tr("proxies.lbRoundRobinReadonlyHint")
                            : tr("proxies.lbReadonlyHint")}
                      </p>
                    ) : null}

                    {(() => {
                      const liveNodeId = isProxyRunning ? status?.live_group_nodes?.[g.id] : undefined;
                      return (
                        <div className="flex flex-wrap gap-1.5">
                          {(g.node_ids || []).map((nid, idx) => {
                            const node = nodeMap.get(nid);
                            if (!node) return null;
                            const healthState = getNodeHealthState(node.latency, highLatencyMs);
                            const health = getNodeHealthStyles(healthState);
                            if (strat === "loadbalance" && lbPool) {
                              const activeRank = lbPool.activeRankMap.get(nid);
                              const reserveRank = lbPool.reserveRankMap.get(nid);
                              const isCooled = lbPool.cooledSet.has(nid);
                              const isFailed = lbPool.failedSet.has(nid);
                              const liveStatusNote = isFailed
                                ? ` · ${tr("proxies.loadBalanceFailedTag")}`
                                : isCooled
                                  ? ` · ${tr("proxies.loadBalanceCooledTag")}`
                                  : reserveRank
                                    ? ` · ${tr("proxies.loadBalanceReserveRank", { rank: reserveRank })}`
                                    : "";
                              return (
                                <div
                                  key={nid}
                                  title={`${node.user_alias || node.name} · ${nodeHealthLabel(healthState)} (${formatLatency(node.latency)})${liveStatusNote}`}
                                  className={[
                                    "inline-flex max-w-full select-none items-center gap-1.5 rounded-lg border px-2 py-1 text-left font-sans text-xs leading-none tabular-nums",
                                    activeRank
                                      ? "border-emerald-500/35 bg-emerald-500/8 text-foreground"
                                      : isFailed
                                        ? "border-destructive/35 bg-destructive/5 text-muted-foreground opacity-80"
                                        : isCooled
                                          ? "border-amber-500/35 bg-amber-500/5 text-muted-foreground opacity-85"
                                          : "border-border/70 bg-background/70 text-muted-foreground opacity-80",
                                  ].join(" ")}
                                >
                                  <span
                                    className={[
                                      "inline-flex shrink-0 items-center rounded px-1 py-0.5 text-[10px] font-semibold leading-none tabular-nums",
                                      activeRank
                                        ? "bg-emerald-500/20 text-emerald-700 dark:text-emerald-300"
                                        : isFailed
                                          ? "bg-destructive/15 text-destructive"
                                          : isCooled
                                            ? "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                                            : "bg-muted text-muted-foreground",
                                    ].join(" ")}
                                  >
                                    {activeRank
                                      ? lbPool.mode === "domain_hash"
                                        ? `S${activeRank}`
                                        : "LB"
                                      : isFailed
                                        ? tr("proxies.loadBalanceFailedTag")
                                        : isCooled
                                          ? tr("proxies.loadBalanceCooledTag")
                                          : reserveRank
                                            ? tr("proxies.loadBalanceReserveRank", { rank: reserveRank })
                                            : tr("proxies.priorityRank", { rank: idx + 1 })}
                                  </span>
                                  <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${health.dotClass}`} aria-hidden="true" />
                                  <span className="truncate leading-normal">{node.user_alias || node.name}</span>
                                  <span className={`shrink-0 text-xs font-medium leading-normal tabular-nums ${health.textClass}`}>
                                    {formatLatency(node.latency)}
                                  </span>
                                  {node.down_speed_mbps && node.down_speed_mbps > 0 ? (
                                    <span className="shrink-0 text-xs leading-normal text-emerald-600 dark:text-emerald-400 tabular-nums">
                                      {formatSpeedMbps(node.down_speed_mbps)}
                                    </span>
                                  ) : null}
                                </div>
                              );
                            }

                            const effectiveGroupRule =
                              g.priority_rule || healthSettings?.priority_rule || "latency_first";
                            const isManualSelected =
                              strat === "selector"
                                ? g.selected_node_id === nid
                                : Boolean(
                                    (g.manual_pin || effectiveGroupRule === "speed_first") &&
                                      g.selected_node_id === nid,
                                  );
                            const isLiveAuto =
                              (strat === "urltest" || strat === "failover") &&
                              !isManualSelected &&
                              liveNodeId === nid;
                            return (
                              <InlineButton
                                key={nid}
                                type="button"
                                onClick={() => void handleSelectGroupNode(g.id, nid)}
                                title={`${node.user_alias || node.name} · ${nodeHealthLabel(healthState)} (${formatLatency(node.latency)})`}
                                className={[
                                  "inline-flex max-w-full items-center gap-1.5 rounded-lg border px-2 py-1 text-left font-sans text-xs leading-none transition-colors tabular-nums active:scale-[0.98]",
                                  isManualSelected
                                    ? "border-primary bg-primary/15 font-medium text-primary"
                                    : isLiveAuto
                                      ? "border-emerald-500/45 bg-emerald-500/10 text-foreground"
                                      : "bg-background text-muted-foreground hover:text-foreground",
                                ].join(" ")}
                              >
                                <span className="inline-flex shrink-0 items-center rounded bg-muted px-1 py-0.5 text-[10px] font-semibold leading-none text-foreground tabular-nums">
                                  {tr("proxies.priorityRank", { rank: idx + 1 })}
                                </span>
                                <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${health.dotClass}`} aria-hidden="true" />
                                <span className="truncate leading-normal">{node.user_alias || node.name}</span>
                                {isLiveAuto ? (
                                  <span className="shrink-0 rounded bg-emerald-500/20 px-1 py-0.5 text-[10px] font-medium leading-none text-emerald-700 dark:text-emerald-300">
                                    {tr("proxies.liveAutoBadge")}
                                  </span>
                                ) : null}
                                <span className={`shrink-0 text-xs font-medium leading-normal tabular-nums ${health.textClass}`}>
                                  {formatLatency(node.latency)}
                                </span>
                                {node.down_speed_mbps && node.down_speed_mbps > 0 ? (
                                  <span className="shrink-0 text-xs leading-normal text-emerald-600 dark:text-emerald-400 tabular-nums">
                                    {formatSpeedMbps(node.down_speed_mbps)}
                                  </span>
                                ) : null}
                              </InlineButton>
                            );
                          })}
                        </div>
                      );
                    })()}
                  </div>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Node Source / User-Defined Category Multi-Select Filter */}
      <div className="flex flex-wrap items-center gap-2 rounded-[10px] border border-border bg-card p-2">
        <NodeTabMultiSelect
          mode="filter"
          tabs={nodeTabs}
          selectedTabIds={effectiveSelectedTabIds}
          onChangeTabIds={setSelectedTabIds}
          onCreateTab={handleCreateCustomTab}
          onRenameTab={handleCommitRenameTab}
          onDeleteTab={handleDeleteCustomTab}
          busy={savingTabs}
          className="w-full sm:w-72 shrink-0"
        />

        {effectiveSelectedTabIds.length > 0 ? (
          <div className="flex min-w-0 flex-1 flex-wrap items-center gap-1.5">
            {effectiveSelectedTabIds.map((tabId) => {
              const tab = nodeTabs.find((item) => item.id === tabId);
              if (!tab) return null;
              return (
                <span
                  key={tab.id}
                  className="inline-flex items-center gap-1 rounded-full border border-primary/35 bg-primary/10 px-2 py-0.5 text-[11px] font-medium text-primary"
                >
                  {tab.tagName ? <Tag className="h-3 w-3 shrink-0" aria-hidden="true" /> : null}
                  <span>{tab.tagName ? `#${tab.label}` : tab.label}</span>
                  <span className="mono-num text-[10px] opacity-75">({tab.count})</span>
                  <InlineButton
                    type="button"
                    aria-label={`${tr("action.delete")} ${tab.label}`}
                    onClick={() => setSelectedTabIds((prev) => prev.filter((id) => id !== tab.id))}
                    className="rounded-full p-0.5 text-primary/70 hover:bg-primary/15 hover:text-primary"
                  >
                    <X className="h-3 w-3" aria-hidden="true" />
                  </InlineButton>
                </span>
              );
            })}
          </div>
        ) : (
          <span className="hidden sm:inline text-xs text-muted-foreground">
            {tr("proxies.tabFilterPlaceholder")}
          </span>
        )}
      </div>

      {/* Filter Toolbar, Sort Controls & Multi-Mode Probe */}
      <div className="space-y-2 md:space-y-0 md:flex md:flex-wrap md:items-center md:justify-between md:gap-2">
        <div className="flex items-center gap-2 md:min-w-[20rem] md:flex-1 md:flex-wrap">
          <search className="relative flex-1 min-w-0 md:min-w-44">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 z-10 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
            <Input
              aria-label={tr("proxies.searchPlaceholder")}
              className="pl-8"
              placeholder={tr("proxies.searchPlaceholder")}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </search>

          {/* Mobile Filter & Sort Bottom-Sheet Trigger */}
          <Button
            type="button"
            variant="outline"
            onClick={() => setFilterSheetOpen(true)}
            className="md:hidden shrink-0"
          >
            <SlidersHorizontal className="mr-1.5 h-4 w-4" aria-hidden="true" />
            {tr("mobile.filterSheet")}
          </Button>

          <div className="hidden md:block w-28 shrink-0">
            <Select
              aria-label={tr("proxies.allProtocols")}
              size="sm"
              value={protoFilter}
              onChange={(e) => setProtoFilter(e.target.value)}
            >
              <option value="all">{tr("proxies.allProtocols")}</option>
              {ALL_PROTOCOLS.map((p) => (
                <option key={p} value={p}>
                  {p.toUpperCase()}
                </option>
              ))}
            </Select>
          </div>

          <div className="hidden md:flex items-center gap-1 shrink-0">
            <Select
              aria-label={tr("proxies.sortBy")}
              size="sm"
              className="w-28"
              value={sortField}
              onChange={(e) => handleSortFieldChange(e.target.value as NodeSortField)}
            >
              <option value="default">{tr("proxies.sortDefault")}</option>
              <option value="latency">{tr("proxies.sortLatency")}</option>
              <option value="ping">{tr("proxies.sortPing")}</option>
              <option value="down">{tr("proxies.sortDownSpeed")}</option>
              <option value="up">{tr("proxies.sortUpSpeed")}</option>
              <option value="name">{tr("proxies.sortName")}</option>
              <option value="protocol">{tr("proxies.sortProtocol")}</option>
            </Select>
            {sortField !== "default" ? (
              <InlineButton
                type="button"
                onClick={() => handleSortFieldChange(sortField)}
                aria-label={sortDirectionLabel}
                className="inline-flex h-8 w-8 items-center justify-center rounded-[6px] border border-border bg-background text-muted-foreground hover:text-foreground"
              >
                {sortDir === "asc" ? <ArrowUp className="h-3.5 w-3.5" /> : <ArrowDown className="h-3.5 w-3.5" />}
              </InlineButton>
            ) : null}
          </div>

          <div className="hidden md:inline-flex shrink-0 rounded-[6px] border border-border bg-background p-0.5" role="group" aria-label={tr("settings.nodeViewMode")}>
            <InlineButton
              type="button"
              aria-pressed={nodeViewMode === "grid"}
              aria-label={tr("proxies.viewGrid")}
              title={tr("proxies.viewGrid")}
              onClick={() => setNodeViewMode("grid")}
              className={[
                "inline-flex h-7 w-7 items-center justify-center rounded-[4px] transition-colors",
                nodeViewMode === "grid" ? "bg-primary/15 text-primary" : "text-muted-foreground hover:text-foreground",
              ].join(" ")}
            >
              <LayoutGrid className="h-3.5 w-3.5" aria-hidden="true" />
            </InlineButton>
            <InlineButton
              type="button"
              aria-pressed={nodeViewMode === "list"}
              aria-label={tr("proxies.viewList")}
              title={tr("proxies.viewList")}
              onClick={() => setNodeViewMode("list")}
              className={[
                "inline-flex h-7 w-7 items-center justify-center rounded-[4px] transition-colors",
                nodeViewMode === "list" ? "bg-primary/15 text-primary" : "text-muted-foreground hover:text-foreground",
              ].join(" ")}
            >
              <List className="h-3.5 w-3.5" aria-hidden="true" />
            </InlineButton>
          </div>

          <label
            title={tr("settings.highLatencyThresholdHint")}
            className="hidden md:inline-flex h-8 shrink-0 items-center gap-1 rounded-[6px] border border-border bg-background px-2 text-[11px] text-muted-foreground"
          >
            <span className="h-2 w-2 shrink-0 rounded-full bg-amber-500" aria-hidden="true" />
            <span className="whitespace-nowrap">{tr("proxies.highLatencyThreshold")} ≥</span>
            <InlineInput
              type="number"
              min={100}
              max={10000}
              step={50}
              disabled={savingHighLat}
              aria-label={tr("settings.highLatencyThreshold")}
              value={highLatInput}
              onChange={(e) => setHighLatInput(e.target.value)}
              onBlur={() => void commitHighLatencyThreshold()}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.currentTarget.blur();
                }
              }}
              className="w-12 bg-transparent text-right font-mono text-xs font-medium text-foreground tabular-nums focus:outline-none"
            />
            <span className="font-mono text-[10px]">ms</span>
          </label>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={displayedNodes.length === 0}
            onClick={toggleSelectAllFiltered}
          >
            {allFilteredSelected ? (
              <CheckSquare className="mr-1.5 h-3.5 w-3.5 text-primary" aria-hidden="true" />
            ) : (
              <Square className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
            )}
            {allFilteredSelected ? tr("proxies.clearSelection") : tr("proxies.selectAll")}
          </Button>
          {selectedValidIds.length > 0 && !allFilteredSelected ? (
            <Button type="button" variant="ghost" size="sm" onClick={() => setSelectedIds([])}>
              {tr("proxies.clearSelection")} ({selectedValidIds.length})
            </Button>
          ) : null}

          {selectedValidIds.length > 0 ? (
            <>
              <NodeTabMultiSelect
                mode="assign"
                lockedSources={batchLockedSources}
                customTags={allUserTags}
                tagStates={batchTagStates}
                onToggleTag={handleBatchToggleTag}
                onCreateAndAssignTag={handleBatchCreateAndAssignTag}
                triggerLabel={tr("proxies.assignTab")}
                busy={savingTabs}
                className="w-36 shrink-0"
              />
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={batchBusy}
                onClick={() => void handleBatchExportSelected()}
              >
                <Copy className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                {tr("proxies.exportSelected")}
              </Button>
              <Button
                type="button"
                size="sm"
                variant="destructive"
                disabled={batchBusy}
                onClick={() => confirmBatchDelete(selectedValidIds, "selection")}
              >
                <Trash2 className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                {tr("proxies.deleteSelected", { count: selectedValidIds.length })}
              </Button>
            </>
          ) : null}

          {timedOutNodes.length > 0 ? (
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={batchBusy}
              onClick={() => confirmBatchDelete(timedOutNodes.map((node) => node.id), "timeout")}
              title={tr("proxies.cleanTimedOutHint")}
            >
              <Eraser className="mr-1.5 h-3.5 w-3.5 text-destructive" aria-hidden="true" />
              {tr("proxies.cleanTimedOut")} ({timedOutNodes.length})
            </Button>
          ) : null}

          {duplicates && duplicates.length > 0 ? (
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={batchBusy}
              onClick={() => confirmBatchDelete(duplicates, "duplicate")}
              title={tr("proxies.deduplicateHint")}
            >
              <Sparkles className="mr-1.5 h-3.5 w-3.5 text-primary" aria-hidden="true" />
              {tr("proxies.deduplicate")} ({duplicates.length})
            </Button>
          ) : null}

          <div className="w-24 sm:w-28 shrink-0">
            <Select
              aria-label={tr("proxies.probeMode")}
              size="sm"
              value={probeMode}
              onChange={(e) => setProbeMode(e.target.value as ProbeMode)}
            >
              <option value="urltest">{tr("proxies.probeModeUrl")}</option>
              <option value="ping">{tr("proxies.probeModePing")}</option>
              <option value="speed">{tr("proxies.probeModeSpeed")}</option>
              <option value="full">{tr("proxies.probeModeFull")}</option>
            </Select>
          </div>

          <Button
            type="button"
            size="sm"
            variant={selectedValidIds.length > 0 ? "default" : "outline"}
            disabled={
              probingBatch ||
              (selectedValidIds.length > 0 ? selectedValidIds.length === 0 : displayedNodes.length === 0)
            }
            onClick={() => void handleProbeBatch(primaryProbeTargets)}
          >
            <Gauge className={`mr-1.5 h-3.5 w-3.5 ${probingBatch ? "animate-spin" : ""}`} aria-hidden="true" />
            {primaryProbeLabel}
          </Button>

          <Button type="button" size="sm" variant="outline" onClick={() => setQrImportOpen(true)}>
            <QrCode className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
            {tr("qr.scanBtn")}
          </Button>
          <Button type="button" size="sm" onClick={() => openNodeInspector(null)}>
            <Plus className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
            {tr("proxies.addNode")}
          </Button>
        </div>
      </div>

      {/* Node Cards Grid or Compact Sortable List */}
      {displayedNodes.length === 0 ? (
        <Card>
          <CardContent className="p-8 text-center text-xs text-muted-foreground">{tr("proxies.noNodes")}</CardContent>
        </Card>
      ) : nodeViewMode === "list" ? (
        isMobile ? (
          /* Mobile List with SwipeActionRow & >=48px targets (only mounted on mobile) */
          <div className="space-y-2">
            {renderedNodes.map((n) => {
              const isActive = isProxyRunning && !status?.active_group_id && status?.active_node_id === n.id;
              const isSelected = selectedSet.has(n.id);
              const isInspected = inspectorMode === "node" && editingNode?.id === n.id;
              const displayName = n.user_alias || n.name;
              return (
                <SwipeActionRow
                  key={n.id}
                  actionsLabel={tr("mobile.actions")}
                  className={`rounded-[10px] border bg-card transition-colors ${
                    isInspected
                      ? "border-primary bg-accent/45 ring-1 ring-primary/40"
                      : isSelected
                        ? "border-primary/80 bg-primary/10 ring-1 ring-primary/30"
                        : isActive
                          ? "border-emerald-500/60 bg-emerald-500/5"
                          : "border-border"
                  }`}
                  actions={[
                    {
                      key: "connect",
                      label: isActive ? tr("action.disconnect") : tr("action.connect"),
                      icon: isActive ? <Square className="h-3.5 w-3.5 fill-current" /> : <Play className="h-4 w-4" />,
                      tone: "primary",
                      onClick: () => void toggleConnect(isActive ? undefined : { nodeId: n.id }),
                    },
                    {
                      key: "probe",
                      label: tr("proxies.metricUrl"),
                      icon: <Gauge className="h-4 w-4" />,
                      onClick: () => void handleProbeSingle(n.id),
                    },
                    {
                      key: "edit",
                      label: tr("action.edit"),
                      icon: <Pencil className="h-4 w-4" />,
                      onClick: () => openNodeInspector(n),
                    },
                    {
                      key: "delete",
                      label: tr("action.delete"),
                      icon: <Trash2 className="h-4 w-4" />,
                      tone: "danger",
                      onClick: () => confirmDeleteNode(n.id),
                    },
                  ]}
                >
                  <div
                    role="button"
                    tabIndex={0}
                    aria-pressed={isSelected}
                    onClick={(e) => {
                      if (Date.now() - lastContextMenuAtRef.current < 450) return;
                      if (!(e.target as HTMLElement).closest("button, input, select, a, label")) {
                        toggleSelectNode(n.id);
                      }
                    }}
                    onContextMenu={(e) => openNodeContextMenu(e, n)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        toggleSelectNode(n.id);
                      }
                    }}
                    className="flex select-none items-start gap-2.5 p-3 text-left"
                  >
                    <Checkbox
                      aria-label={`${tr("proxies.colSelect")} ${displayName}`}
                      checked={isSelected}
                      onClick={(e) => e.stopPropagation()}
                      onChange={() => toggleSelectNode(n.id)}
                      className="mt-1 shrink-0"
                    />
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex min-w-0 items-center gap-1.5">
                          {isActive ? (
                            <span className="h-2 w-2 shrink-0 rounded-full bg-emerald-500" aria-hidden="true" />
                          ) : null}
                          <span className="truncate text-[14px] font-semibold text-foreground">{displayName}</span>
                          {n.favorite ? (
                            <Star className="h-3.5 w-3.5 shrink-0 text-amber-500" fill="currentColor" aria-hidden="true" />
                          ) : null}
                          {n.detour_id ? (
                            <span className="shrink-0 whitespace-nowrap badge-radius border border-primary/30 bg-primary/10 px-1.5 py-0.5 text-[10px] font-medium text-primary">
                              {tr("node.detourVia", { name: getDetourLabel(n.detour_id) })}
                            </span>
                          ) : null}
                        </div>
                        {(() => {
                          const health = getNodeHealthStyles(getNodeHealthState(n.latency, highLatencyMs));
                          return (
                            <span
                              className={`inline-flex items-center gap-1 badge-radius border px-1.5 py-0.5 mono-num text-[11px] font-medium shrink-0 ${health.badgeClass}`}
                            >
                              <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${health.dotClass}`} aria-hidden="true" />
                              {formatLatency(n.latency)}
                            </span>
                          );
                        })()}
                      </div>
                      <div className="flex items-center justify-between gap-2 mono-num text-xs text-muted-foreground">
                        <span className="truncate">
                          {n.protocol.toUpperCase()} · {n.address}:{n.port}
                        </span>
                        <span className="shrink-0">{formatSpeedMbps(n.down_speed_mbps)}</span>
                      </div>
                    </div>
                  </div>
                </SwipeActionRow>
              );
            })}
          </div>
        ) : (
          /* Desktop Adaptive List: mounts ONLY the active wide 9-col table OR narrow 2-row list */
          <div ref={listStageRef} className="proxies-list-stage">
            {!isNarrowList ? (
            <div className="table-wrapper">
              <table className="responsive-table table-resizable [&_th]:py-1.5 [&_th]:px-2 [&_td]:py-1.5 [&_td]:px-2">
                <colgroup>
                  <col style={{ width: `${nodeColWidths.select}px` }} />
                  <col style={{ width: `${nodeColWidths.name}px` }} />
                  <col style={{ width: `${nodeColWidths.protocol}px` }} />
                  <col style={{ width: `${nodeColWidths.endpoint}px` }} />
                  <col style={{ width: `${nodeColWidths.ping}px` }} />
                  <col style={{ width: `${nodeColWidths.latency}px` }} />
                  <col style={{ width: `${nodeColWidths.down}px` }} />
                  <col style={{ width: `${nodeColWidths.up}px` }} />
                  <col style={{ width: `${nodeColWidths.action}px` }} />
                </colgroup>
                <thead>
                  <tr>
                    <th scope="col" className="w-9">
                      <Checkbox
                        size="sm"
                        aria-label={allFilteredSelected ? tr("proxies.clearSelection") : tr("proxies.selectAll")}
                        checked={allFilteredSelected}
                        indeterminate={selectedValidIds.length > 0 && !allFilteredSelected}
                        onChange={toggleSelectAllFiltered}
                      />
                    </th>
                    {renderSortableColHeader("name", locale === "zh-CN" ? "节点名称 / 来源" : "Node / Source", "name")}
                    {renderSortableColHeader("protocol", locale === "zh-CN" ? "协议" : "Protocol", "protocol")}
                    <th scope="col" className="whitespace-nowrap">
                      <span className="block truncate">{tr("proxies.colEndpoint")}</span>
                      <ColumnResizeHandle
                        active={resizingNodeCol === "endpoint"}
                        title={tr("table.resizeHint")}
                        onPointerDown={(e) => startNodeColResize("endpoint", e)}
                        onDoubleClick={() => resetNodeColWidth("endpoint")}
                      />
                    </th>
                    {renderSortableColHeader("ping", tr("proxies.metricPing"), "ping")}
                    {renderSortableColHeader("latency", tr("proxies.metricUrl"), "latency")}
                    {renderSortableColHeader("down", tr("proxies.metricDown"), "down")}
                    {renderSortableColHeader("up", tr("proxies.metricUp"), "up")}
                    <th scope="col" className="whitespace-nowrap">
                      <span className="block truncate">{tr("connections.colAction")}</span>
                      <ColumnResizeHandle
                        active={resizingNodeCol === "action"}
                        title={tr("table.resizeHint")}
                        onPointerDown={(e) => startNodeColResize("action", e)}
                        onDoubleClick={() => resetNodeColWidth("action")}
                      />
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {renderedNodes.map((n) => {
                    const isActive = isProxyRunning && !status?.active_group_id && status?.active_node_id === n.id;
                    const isSelected = selectedSet.has(n.id);
                    const isInspected = inspectorMode === "node" && editingNode?.id === n.id;
                    const insecure = nodeHasInsecureTLS(n);
                    const displayName = n.user_alias || n.name;
                    return (
                      <tr
                        key={n.id}
                        onClick={(e) => {
                          if (Date.now() - lastContextMenuAtRef.current < 450) return;
                          if (!(e.target as HTMLElement).closest("button, input, select, a, label")) {
                            toggleSelectNode(n.id);
                          }
                        }}
                        onContextMenu={(e) => openNodeContextMenu(e, n)}
                        className={[
                          "cursor-pointer dense-row transition-colors duration-100 select-none",
                          isInspected
                            ? "bg-accent/70"
                            : isSelected
                              ? "bg-primary/12"
                              : isActive
                                ? "bg-emerald-500/10"
                                : "hover:bg-muted/40",
                        ].join(" ")}
                      >
                        <td data-label={tr("proxies.colSelect")}>
                          <Checkbox
                            size="sm"
                            aria-label={`${tr("proxies.colSelect")} ${displayName}`}
                            checked={isSelected}
                            onChange={() => toggleSelectNode(n.id)}
                          />
                        </td>
                        <th scope="row" className="min-w-0">
                          <div className="flex min-w-0 items-center gap-1.5">
                            <TruncateTip text={displayName} className="font-semibold text-foreground" />
                            <span className="shrink-0 whitespace-nowrap badge-radius bg-muted px-1.5 py-0.5 text-[10px] font-normal text-muted-foreground">
                              {getNodeSourceLabel(n)}
                            </span>
                            {n.detour_id ? (
                              <span
                                className="shrink-0 whitespace-nowrap badge-radius border border-primary/30 bg-primary/10 px-1.5 py-0.5 text-[10px] font-medium text-primary"
                                title={tr("node.detourVia", { name: getDetourLabel(n.detour_id) })}
                              >
                                {tr("node.detourVia", { name: getDetourLabel(n.detour_id) })}
                              </span>
                            ) : null}
                          </div>
                        </th>
                        <td data-label={locale === "zh-CN" ? "协议" : "Protocol"}>
                          <div className="flex flex-wrap items-center gap-1">
                            <span className="badge-radius border border-border bg-muted px-1.5 py-0.5 text-[11px] uppercase tabular-nums text-muted-foreground">
                              {n.protocol}
                            </span>
                            {insecure ? (
                              <span className="badge-radius bg-destructive/15 px-1.5 py-0.5 text-[10px] font-medium text-destructive">
                                {tr("proxies.insecureBadge")}
                              </span>
                            ) : null}
                          </div>
                        </td>
                        <td data-label={tr("proxies.colEndpoint")} className="mono-num text-xs text-muted-foreground">
                          <TruncateTip text={`${n.address}:${n.port}`} />
                        </td>
                        <td data-label={tr("proxies.metricPing")} className="whitespace-nowrap text-xs tabular-nums text-muted-foreground">
                          {formatLatency(n.ping_ms)}
                        </td>
                        <td data-label={tr("proxies.metricUrl")} className="whitespace-nowrap text-xs">
                          {renderNodeTelemetryBadge(n, false)}
                        </td>
                        <td data-label={tr("proxies.metricDown")} className="whitespace-nowrap text-xs tabular-nums text-emerald-500">
                          {formatSpeedMbps(n.down_speed_mbps)}
                        </td>
                        <td data-label={tr("proxies.metricUp")} className="whitespace-nowrap text-xs tabular-nums text-sky-400">
                          {formatSpeedMbps(n.up_speed_mbps)}
                        </td>
                        <td data-label={tr("connections.colAction")}>{renderNodeActionButtons(n, true)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            ) : (
            /* Ultra-compact 2-row narrow list (<640px container width): replaces tall 9-row stacked cards */
            <div className="space-y-2">
              {renderedNodes.map((n) => {
                const isActive = isProxyRunning && !status?.active_group_id && status?.active_node_id === n.id;
                const isSelected = selectedSet.has(n.id);
                const isInspected = inspectorMode === "node" && editingNode?.id === n.id;
                const insecure = nodeHasInsecureTLS(n);
                const displayName = n.user_alias || n.name;
                return (
                  <div
                    key={n.id}
                    data-narrow-node-row={n.id}
                    onClick={(e) => {
                      if (Date.now() - lastContextMenuAtRef.current < 450) return;
                      if (!(e.target as HTMLElement).closest("button, input, select, a, label")) {
                        toggleSelectNode(n.id);
                      }
                    }}
                    onContextMenu={(e) => openNodeContextMenu(e, n)}
                    className={[
                      "prism-card prism-card-interactive cursor-pointer select-none rounded-[10px] border px-3 py-2 space-y-1.5",
                      isInspected
                        ? "border-primary bg-accent/55"
                        : isSelected
                          ? "border-primary/80 bg-primary/10 ring-1 ring-primary/30"
                          : isActive
                            ? "border-emerald-500/60 bg-emerald-500/5"
                            : "border-border bg-card hover:border-primary/40",
                    ].join(" ")}
                  >
                    {/* Line 1: Checkbox + Truncated Name + Protocol + Hoverable 真连接 Telemetry Pill */}
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex min-w-0 flex-1 items-center gap-2">
                        <Checkbox
                          size="sm"
                          aria-label={`${tr("proxies.colSelect")} ${displayName}`}
                          checked={isSelected}
                          onChange={() => toggleSelectNode(n.id)}
                          className="shrink-0"
                        />
                        <TruncateTip text={displayName} className="text-[13px] font-semibold text-foreground" />
                        <span className="shrink-0 whitespace-nowrap badge-radius border border-border bg-muted px-1.5 py-0.5 text-[10px] uppercase leading-none text-muted-foreground">
                          {n.protocol}
                        </span>
                      </div>
                      {renderNodeTelemetryBadge(n, false)}
                    </div>

                    {/* Line 2: Compact Source/Detour on left + Single-Row Icon Actions on right */}
                    <div className="flex items-center justify-between gap-2 pl-5">
                      <div className="flex min-w-0 flex-1 items-center gap-1.5 overflow-hidden text-[11px]">
                        <span className="shrink-0 badge-radius bg-muted px-1.5 py-0.5 text-[10px] leading-none text-muted-foreground">
                          {getNodeSourceLabel(n)}
                        </span>
                        {n.detour_id ? (
                          <TruncateTip
                            text={tr("node.detourVia", { name: getDetourLabel(n.detour_id) })}
                            className="badge-radius border border-primary/30 bg-primary/10 px-1.5 py-0.5 text-[10px] font-medium leading-none text-primary"
                          />
                        ) : null}
                        {insecure ? (
                          <span className="shrink-0 badge-radius bg-destructive/15 px-1.5 py-0.5 text-[10px] font-medium leading-none text-destructive">
                            {tr("proxies.insecureBadge")}
                          </span>
                        ) : null}
                      </div>
                      <div className="shrink-0">{renderNodeActionButtons(n, true)}</div>
                    </div>
                  </div>
                );
              })}
            </div>
            )}
          </div>
        )
      ) : (
        <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,17rem),1fr))] gap-2.5">
          {renderedNodes.map((n, cardIdx) => {
            const isActive = isProxyRunning && !status?.active_group_id && status?.active_node_id === n.id;
            const isSelected = selectedSet.has(n.id);
            const isInspected = inspectorMode === "node" && editingNode?.id === n.id;
            const insecure = nodeHasInsecureTLS(n);
            const displayName = n.user_alias || n.name;
            return (
              <SwipeActionRow
                key={n.id}
                actionsLabel={tr("mobile.actions")}
                className="rounded-[10px]"
                actions={[
                  {
                    key: "connect",
                    label: isActive ? tr("action.disconnect") : tr("action.connect"),
                    icon: isActive ? <Square className="h-3.5 w-3.5 fill-current" /> : <Play className="h-4 w-4" />,
                    tone: "primary",
                    onClick: () => void toggleConnect(isActive ? undefined : { nodeId: n.id }),
                  },
                  {
                    key: "probe",
                    label: tr("proxies.metricUrl"),
                    icon: <Gauge className="h-4 w-4" />,
                    onClick: () => void handleProbeSingle(n.id),
                  },
                  {
                    key: "edit",
                    label: tr("action.edit"),
                    icon: <Pencil className="h-4 w-4" />,
                    onClick: () => openNodeInspector(n),
                  },
                  {
                    key: "delete",
                    label: tr("action.delete"),
                    icon: <Trash2 className="h-4 w-4" />,
                    tone: "danger",
                    onClick: () => confirmDeleteNode(n.id),
                  },
                ]}
              >
                <Card
                  data-node-card={n.id}
                  onClick={(e) => {
                    if (Date.now() - lastContextMenuAtRef.current < 450) return;
                    if (!(e.target as HTMLElement).closest("button, input, select, a, label")) {
                      toggleSelectNode(n.id);
                    }
                  }}
                  onContextMenu={(e) => openNodeContextMenu(e, n)}
                  className={[
                    "node-card-container prism-card-interactive cursor-pointer select-none",
                    cardIdx >= 12 ? "node-card-deferred" : "",
                    isInspected
                      ? "border-primary bg-accent/45"
                      : isSelected
                        ? "border-primary/80 bg-primary/10 ring-1 ring-primary/30"
                        : isActive
                          ? "border-emerald-500/60 bg-emerald-500/5"
                          : "hover:border-primary/40",
                  ].join(" ")}
                >
                  <CardContent className="space-y-2 p-3">
                    {/* Upper Tier: Checkbox + Name + Protocol + Favorite & Single-line Address */}
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex min-w-0 flex-1 items-start gap-2">
                        <Checkbox
                          size="sm"
                          aria-label={`${tr("proxies.colSelect")} ${displayName}`}
                          checked={isSelected}
                          onChange={() => toggleSelectNode(n.id)}
                          className="mt-1 shrink-0"
                        />
                        <div className="min-w-0 flex-1 space-y-0.5">
                          <div className="flex min-w-0 items-center gap-1.5">
                            <TruncateTip
                              text={displayName}
                              className="text-[13px] max-md:text-[15px] font-semibold text-foreground"
                            />
                            <span className="shrink-0 whitespace-nowrap badge-radius border border-border bg-muted px-1.5 py-0.5 text-[10px] uppercase leading-none text-muted-foreground">
                              {n.protocol}
                            </span>
                            {insecure ? (
                              <span
                                className="inline-flex shrink-0 items-center badge-radius bg-destructive/15 px-1 py-0.5 text-[10px] font-medium leading-none text-destructive"
                                title={tr("proxies.insecureBadge")}
                              >
                                <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                              </span>
                            ) : null}
                          </div>
                          <div className="flex min-w-0 items-center gap-1.5">
                            <TruncateTip
                              text={`${n.address}:${n.port}`}
                              className="font-mono text-[11px] text-muted-foreground"
                            />
                            {n.detour_id ? (
                              <TruncateTip
                                text={tr("node.detourVia", { name: getDetourLabel(n.detour_id) })}
                                className="shrink-0 max-w-[7.5rem] badge-radius border border-primary/30 bg-primary/10 px-1.5 py-0.5 text-[10px] font-medium leading-none text-primary"
                              />
                            ) : null}
                          </div>
                        </div>
                      </div>

                      <InlineButton
                        type="button"
                        onClick={() => void handleToggleFavorite(n)}
                        aria-label={tr("proxies.tabFavorites")}
                        className={[
                          "inline-flex h-7 w-7 max-md:h-[var(--m-btn-icon)] max-md:w-[var(--m-btn-icon)] shrink-0 items-center justify-center rounded-[6px] transition-colors hover:bg-muted",
                          n.favorite ? "text-amber-500" : "text-muted-foreground",
                        ].join(" ")}
                      >
                        <Star className="h-3.5 w-3.5" fill={n.favorite ? "currentColor" : "none"} aria-hidden="true" />
                      </InlineButton>
                    </div>

                    {/* Lower Tier (Unified single line): Hover/Press-Hold 真连接 Telemetry + Source | Icon Actions */}
                    <div className="flex items-center justify-between gap-2 border-t border-border/80 pt-2">
                      <div className="flex min-w-0 flex-1 items-center gap-1.5 overflow-hidden">
                        {renderNodeTelemetryBadge(n, true)}
                        <span className="truncate badge-radius bg-muted px-1.5 py-0.5 text-[10px] leading-none text-muted-foreground">
                          {getNodeSourceLabel(n)}
                        </span>
                      </div>
                      <div className="hidden md:block shrink-0">{renderNodeActionButtons(n, false)}</div>
                    </div>
                  </CardContent>
                </Card>
              </SwipeActionRow>
            );
          })}
        </div>
      )}
      {renderedNodes.length < displayedNodes.length ? (
        <div ref={loadMoreSentinelRef} className="flex items-center justify-center py-3">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => setVisibleNodeLimit((prev) => Math.min(displayedNodes.length, prev + 80))}
          >
            {locale === "zh-CN"
              ? `显示更多节点 (${renderedNodes.length} / ${displayedNodes.length})`
              : `Load more nodes (${renderedNodes.length} / ${displayedNodes.length})`}
          </Button>
        </div>
      ) : null}
      </div>

      {/* Node Right-Click Context Menu */}
      <NodeContextMenu
        state={contextMenu}
        isActive={Boolean(contextMenu && isProxyRunning && !status?.active_group_id && status?.active_node_id === contextMenu.node.id)}
        isSelected={Boolean(contextMenu && selectedSet.has(contextMenu.node.id))}
        selectedCount={selectedValidIds.length}
        probing={Boolean(contextMenu && probingNodeIds.has(contextMenu.node.id))}
        onClose={() => setContextMenu(null)}
        onToggleConnect={(id) => {
          const active = isProxyRunning && !status?.active_group_id && status?.active_node_id === id;
          void toggleConnect(active ? undefined : { nodeId: id });
        }}
        onProbeSingle={(id) => void handleProbeSingle(id)}
        onProbeSelected={() => void handleProbeBatch(selectedValidIds)}
        onToggleSelect={toggleSelectNode}
        onToggleFavorite={(node) => void handleToggleFavorite(node)}
        onEditNode={openNodeInspector}
        onShareQr={(node) => void handleOpenQR(node)}
        onCopyUri={(node) => void handleCopyNodeUri(node)}
        onCloneNode={(node) => void handleCloneNode(node)}
        onDeleteNode={confirmDeleteNode}
      />

      <DeleteRecordsDialog request={deletion} onClose={() => setDeletion(null)} />

      {/* Right Context Inspector for Node Details / Editor / Group Editor / QR Share */}
      <ContextInspector
        open={inspectorMode !== null}
        title={
          inspectorMode === "group"
            ? editingGroupId
              ? `${tr("proxies.editGroup")} — ${groupName}`
              : tr("proxies.addGroup")
            : inspectedNode
              ? `${tr("action.edit")} — ${inspectedNode.user_alias || inspectedNode.name}`
              : tr("proxies.addNode")
        }
        subtitle={
          inspectorMode === "node"
            ? tr("inspector.nodeTitle")
            : inspectorMode === "group"
              ? tr("group.inspectorSubtitle")
              : undefined
        }
        onClose={() => {
          if (inspectorMode === "group") closeGroupForm();
          else setInspectorMode(null);
        }}
      >
        {inspectorMode === "group" ? (
          <form onSubmit={(e) => void handleSubmitGroup(e)} className="space-y-4 text-xs">
            <fieldset className="min-w-0 space-y-3" disabled={savingGroup}>
              <div className="space-y-1">
                <label htmlFor={`${fieldId}-group-name`} className="text-xs font-medium text-muted-foreground">
                  {locale === "zh-CN" ? "分组名称" : "Group Name"}
                </label>
                <Input
                  id={`${fieldId}-group-name`}
                  placeholder={locale === "zh-CN" ? "分组名称 (例如 Auto / HK / LB)" : "Group name"}
                  value={groupName}
                  onChange={(e) => setGroupName(e.target.value)}
                  required
                />
              </div>

              <div className="space-y-1">
                <div className="flex items-center gap-1.5">
                  <label className="text-xs font-medium text-muted-foreground">{tr("proxies.groupStrategy")}</label>
                  <HelpTip
                    ariaLabel={tr("proxies.groupStrategy")}
                    text={
                      <div className="space-y-1">
                        <div className="font-medium text-foreground">{tr(strategyDescKey)}</div>
                        <div className="text-muted-foreground">{tr("proxies.noLoadBalanceHint")}</div>
                      </div>
                    }
                  />
                </div>
                <Select
                  aria-label={tr("proxies.groupStrategy")}
                  value={groupStrategy}
                  onChange={(e) => {
                    const next = e.target.value as GroupStrategy;
                    setGroupStrategy(next);
                    if (next === "failover") {
                      setGroupIntervalVal(1);
                      setGroupIntervalUnit("m");
                      setGroupToleranceVal(1);
                      setGroupToleranceUnit("s");
                    } else if (next === "loadbalance") {
                      if (!editingGroupId) {
                        setGroupLoadBalanceMode("round_robin");
                      }
                      setGroupIntervalVal(3);
                      setGroupIntervalUnit("m");
                      setGroupToleranceVal(50);
                      setGroupToleranceUnit("ms");
                    } else if (next === "urltest") {
                      setGroupIntervalVal(5);
                      setGroupIntervalUnit("m");
                      setGroupToleranceVal(50);
                      setGroupToleranceUnit("ms");
                    }
                  }}
                >
                  <option value="selector">selector ({locale === "zh-CN" ? "手动选择" : "Manual"})</option>
                  <option value="urltest">urltest ({locale === "zh-CN" ? "自动优选低延迟" : "Auto Fastest"})</option>
                  <option value="failover">failover ({locale === "zh-CN" ? "主备故障转移" : "Failover"})</option>
                  <option value="loadbalance">loadbalance ({locale === "zh-CN" ? "负载均衡" : "Load Balance"})</option>
                </Select>
                {groupStrategy === "loadbalance" ? (
                  <div className="mt-1.5 space-y-2.5 rounded-[8px] border border-border/70 bg-muted/20 p-2.5">
                    <div className="space-y-1">
                      <div className="flex items-center gap-1.5">
                        <label
                          className="text-xs font-medium text-muted-foreground"
                          htmlFor="group-lb-mode-select"
                        >
                          {tr("proxies.loadBalanceModeLabel")}
                        </label>
                        <HelpTip
                          ariaLabel={tr("proxies.loadBalanceModeLabel")}
                          text={tr("proxies.loadBalanceModeHint")}
                        />
                      </div>
                      <Select
                        id="group-lb-mode-select"
                        value={groupLoadBalanceMode}
                        onChange={(e) =>
                          setGroupLoadBalanceMode(e.target.value as LoadBalanceMode)
                        }
                      >
                        <option value="round_robin">{tr("proxies.loadBalanceModeRoundRobin")}</option>
                        <option value="random">{tr("proxies.loadBalanceModeRandom")}</option>
                        <option value="domain_hash">{tr("proxies.loadBalanceModeDomainHash")}</option>
                      </Select>
                      <p className="text-[11px] leading-snug text-muted-foreground">
                        {groupLoadBalanceMode === "round_robin"
                          ? tr("proxies.loadBalanceModeDescRoundRobin")
                          : groupLoadBalanceMode === "random"
                            ? tr("proxies.loadBalanceModeDescRandom")
                            : tr("proxies.loadBalanceModeDescDomainHash")}
                      </p>
                    </div>
                    <div className="space-y-1">
                      <div className="flex items-center gap-1.5">
                        <label
                          className="text-xs font-medium text-muted-foreground"
                          htmlFor="group-lb-shards-input"
                        >
                          {tr("proxies.loadBalanceShardsLabel")}
                        </label>
                        <HelpTip
                          ariaLabel={tr("proxies.loadBalanceShardsLabel")}
                          text={tr("proxies.loadBalanceShardsHint")}
                        />
                      </div>
                      <Input
                        id="group-lb-shards-input"
                        type="number"
                        min={0}
                        max={!nativeLbV2 && groupLoadBalanceMode === "domain_hash" ? 36 : 256}
                        step={1}
                        value={groupLoadBalanceShardsInput}
                        onChange={(e) => setGroupLoadBalanceShardsInput(e.target.value)}
                        placeholder={tr("proxies.loadBalanceShardsPlaceholder")}
                        className="font-mono text-xs"
                      />
                      <p className="text-[11px] leading-snug text-muted-foreground">
                        {tr("proxies.loadBalanceUpgradeZeroHint")}
                      </p>
                    </div>
                    {(!nativeLbV1 || (!nativeLbV2 && groupLoadBalanceMode === "domain_hash")) ? (
                      <p className="text-[11px] leading-snug text-amber-700 dark:text-amber-300">
                        {tr("proxies.loadBalanceLegacyCapHint")}
                      </p>
                    ) : null}
                    <p className="text-[11px] leading-snug text-muted-foreground">
                      {groupLoadBalanceMode === "domain_hash"
                        ? tr("proxies.loadBalanceBatteryHint")
                        : tr("proxies.loadBalanceNativeHint")}
                    </p>
                  </div>
                ) : null}
              </div>

              <div className="space-y-1">
                <div className="flex items-center gap-1.5">
                  <label className="text-xs font-medium text-muted-foreground" htmlFor="group-detour-select">
                    {tr("group.detourLabel")}
                  </label>
                  <HelpTip ariaLabel={tr("group.detourLabel")} text={tr("group.detourHint")} />
                </div>
                <Select
                  id="group-detour-select"
                  value={groupDetourId}
                  onChange={(e) => setGroupDetourId(e.target.value)}
                >
                  <option value="">{tr("node.detourNone")}</option>
                  {groups.filter((g) => g.id !== editingGroupId && (g.node_ids || []).length > 0).length > 0 ? (
                    <optgroup label={tr("node.detourGroups")}>
                      {groups
                        .filter((g) => g.id !== editingGroupId && (g.node_ids || []).length > 0)
                        .map((g) => (
                          <option key={g.id} value={g.id}>
                            {g.name} ({canonicalStrategy(g.strategy)})
                          </option>
                        ))}
                    </optgroup>
                  ) : null}
                  {nodes.filter((n) => !groupNodeIds.includes(n.id)).length > 0 ? (
                    <optgroup label={tr("node.detourNodes")}>
                      {nodes
                        .filter((n) => !groupNodeIds.includes(n.id))
                        .map((n) => (
                          <option key={n.id} value={n.id}>
                            {n.user_alias || n.name} ({n.protocol.toUpperCase()})
                          </option>
                        ))}
                    </optgroup>
                  ) : null}
                </Select>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="space-y-1">
                  <div className="flex h-5 items-center gap-1.5">
                    <label className="truncate text-xs font-medium text-muted-foreground">{tr("settings.priorityRule")}</label>
                  </div>
                  <Select
                    aria-label={tr("settings.priorityRule")}
                    value={groupPriorityRule}
                    onChange={(e) => setGroupPriorityRule(e.target.value)}
                  >
                    <option value="">
                      {tr("proxies.groupRuleInherit", { rule: globalRuleLabel(healthSettings?.priority_rule) })}
                    </option>
                    <option value="latency_first">{tr("settings.ruleLatencyFirst")}</option>
                    <option value="speed_first">{tr("settings.ruleSpeedFirst")}</option>
                  </Select>
                </div>
                {groupStrategy === "selector" ? (
                  <div className="space-y-1">
                    <div className="flex h-5 items-center gap-1.5">
                      <label className="truncate text-xs font-medium text-muted-foreground">{tr("proxies.failoverShort")}</label>
                      <HelpTip ariaLabel={tr("proxies.failoverShort")} text={tr("settings.autoFailover")} />
                    </div>
                    <Select
                      aria-label={tr("settings.autoFailover")}
                      value={groupAutoFailover}
                      onChange={(e) => setGroupAutoFailover(e.target.value as "inherit" | "on" | "off")}
                    >
                      <option value="inherit">
                        {tr("proxies.groupFailoverInherit", { state: globalFailoverStateLabel })}
                      </option>
                      <option value="on">{tr("proxies.groupFailoverOn")}</option>
                      <option value="off">{tr("proxies.groupFailoverOff")}</option>
                    </Select>
                  </div>
                ) : groupStrategy === "failover" || groupStrategy === "urltest" ? (
                  <div className="space-y-1">
                    <div className="flex h-5 items-center gap-1.5">
                      <label className="truncate text-xs font-medium text-muted-foreground">{tr("proxies.failoverTrigger")}</label>
                      <HelpTip ariaLabel={tr("proxies.failoverTrigger")} text={tr("proxies.failoverTriggerHint")} />
                    </div>
                    <Select
                      aria-label={tr("proxies.failoverTrigger")}
                      value={groupFailoverTrigger}
                      onChange={(e) =>
                        setGroupFailoverTrigger(e.target.value as "high_latency_or_unavailable" | "unavailable_only")
                      }
                    >
                      <option value="high_latency_or_unavailable">{tr("proxies.failoverTriggerHighLat")}</option>
                      <option value="unavailable_only">{tr("proxies.failoverTriggerUnavailable")}</option>
                    </Select>
                  </div>
                ) : null}
              </div>

              {groupStrategy === "selector" &&
              (groupAutoFailover === "on" || (groupAutoFailover === "inherit" && Boolean(healthSettings?.failover))) ? (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="space-y-1">
                    <div className="flex h-5 items-center gap-1.5">
                      <label className="truncate text-xs font-medium text-muted-foreground">{tr("proxies.failoverTrigger")}</label>
                      <HelpTip ariaLabel={tr("proxies.failoverTrigger")} text={tr("proxies.failoverTriggerHint")} />
                    </div>
                    <Select
                      aria-label={tr("proxies.failoverTrigger")}
                      value={groupFailoverTrigger}
                      onChange={(e) =>
                        setGroupFailoverTrigger(e.target.value as "high_latency_or_unavailable" | "unavailable_only")
                      }
                    >
                      <option value="high_latency_or_unavailable">{tr("proxies.failoverTriggerHighLat")}</option>
                      <option value="unavailable_only">{tr("proxies.failoverTriggerUnavailable")}</option>
                    </Select>
                  </div>
                  {groupFailoverTrigger === "high_latency_or_unavailable" ? (
                    <div className="space-y-1">
                      <div className="flex h-5 items-center gap-1.5">
                        <label className="truncate text-xs font-medium text-muted-foreground">{tr("proxies.groupHighLatency")}</label>
                      </div>
                      <Input
                        aria-label={tr("proxies.groupHighLatency")}
                        type="number"
                        min={100}
                        max={10000}
                        step={50}
                        placeholder={tr("proxies.groupHighLatencyInherit", { ms: highLatencyMs })}
                        value={groupHighLatencyInput}
                        onChange={(e) => setGroupHighLatencyInput(e.target.value)}
                      />
                    </div>
                  ) : null}
                </div>
              ) : (groupStrategy === "failover" || groupStrategy === "urltest") &&
                groupFailoverTrigger === "high_latency_or_unavailable" ? (
                <div className="space-y-1">
                  <label className="block text-xs font-medium text-muted-foreground">{tr("proxies.groupHighLatency")}</label>
                  <Input
                    aria-label={tr("proxies.groupHighLatency")}
                    type="number"
                    min={100}
                    max={10000}
                    step={50}
                    placeholder={tr("proxies.groupHighLatencyInherit", { ms: highLatencyMs })}
                    value={groupHighLatencyInput}
                    onChange={(e) => setGroupHighLatencyInput(e.target.value)}
                  />
                </div>
              ) : null}

              {groupStrategy !== "selector" ||
              groupAutoFailover === "on" ||
              (groupAutoFailover === "inherit" && Boolean(healthSettings?.failover)) ? (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="space-y-1">
                    <label className="block text-xs font-medium text-muted-foreground">{tr("proxies.groupIntervalClean")}</label>
                    <DurationInput
                      locale={locale}
                      value={groupIntervalVal}
                      unit={groupIntervalUnit}
                      units={["ms", "s", "m", "h", "d"]}
                      min={1}
                      ariaLabel={tr("proxies.groupIntervalClean")}
                      onChange={(v, u) => {
                        setGroupIntervalVal(v);
                        setGroupIntervalUnit(u);
                      }}
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="block text-xs font-medium text-muted-foreground">{tr("proxies.groupToleranceClean")}</label>
                    <DurationInput
                      locale={locale}
                      value={groupToleranceVal}
                      unit={groupToleranceUnit}
                      units={["ms", "s", "m"]}
                      min={0}
                      ariaLabel={tr("proxies.groupToleranceClean")}
                      onChange={(v, u) => {
                        setGroupToleranceVal(v);
                        setGroupToleranceUnit(u);
                      }}
                    />
                  </div>
                </div>
              ) : null}

              <NodeMultiSelectDropdown
                mode="nodes"
                nodes={nodes}
                subscriptions={subscriptions}
                customNodeTabs={customNodeTabs}
                selectedNodeIds={groupNodeIds}
                onChangeNodeIds={setGroupNodeIds}
                label={locale === "zh-CN" ? "组内节点（支持搜索与按标签页筛选）" : "Group Member Nodes (Search & Tab Filter)"}
              />
            </fieldset>

            <div className="flex justify-end gap-2 border-t border-border pt-3">
              <Button type="button" variant="ghost" size="sm" onClick={closeGroupForm}>
                {tr("action.cancel")}
              </Button>
              <Button type="submit" size="sm" disabled={savingGroup}>
                {tr("action.save")}
              </Button>
            </div>
          </form>
        ) : inspectorMode === "node" ? (
          <div className="space-y-3">
            {inspectedNode ? (
              <div className="flex flex-wrap items-center gap-1.5 rounded-[10px] border border-border bg-muted/40 p-2">
                {(() => {
                  const inspectedActive =
                    isProxyRunning && !status?.active_group_id && status?.active_node_id === inspectedNode.id;
                  return (
                    <Button
                      type="button"
                      size="sm"
                      variant={inspectedActive ? "default" : "outline"}
                      onClick={() => void toggleConnect(inspectedActive ? undefined : { nodeId: inspectedNode.id })}
                    >
                      {inspectedActive ? (
                        <Square className="mr-1 h-3 w-3 fill-current" aria-hidden="true" />
                      ) : (
                        <Play className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
                      )}
                      {inspectedActive ? tr("action.disconnect") : tr("action.connect")}
                    </Button>
                  );
                })()}
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={probingNodeIds.has(inspectedNode.id)}
                  onClick={() => void handleProbeSingle(inspectedNode.id)}
                >
                  <Gauge className={`mr-1 h-3.5 w-3.5 ${probingNodeIds.has(inspectedNode.id) ? "animate-spin text-primary" : ""}`} aria-hidden="true" />
                  {probeModeLabel(probeMode)}
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => void handleOpenQR(inspectedNode)}
                >
                  <QrCode className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
                  QR
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  onClick={() => void handleToggleFavorite(inspectedNode)}
                  aria-pressed={Boolean(inspectedNode.favorite)}
                  aria-label={tr("proxies.tabFavorites")}
                >
                  <Star
                    className={`h-3.5 w-3.5 ${inspectedNode.favorite ? "text-amber-500" : ""}`}
                    fill={inspectedNode.favorite ? "currentColor" : "none"}
                    aria-hidden="true"
                  />
                </Button>
              </div>
            ) : null}

            <NodeEditorForm
              key={inspectedNode?.id || "new-node"}
              embedded
              initialNode={inspectedNode}
              onClose={() => setInspectorMode(null)}
              onSaved={refreshAll}
            />
          </div>
        ) : null}
      </ContextInspector>

      {/* Sharing a saved node must leave its unsaved editor mounted underneath. */}
      <ContextInspector
        open={activeTab === "proxies" && Boolean(qrState)}
        title={`${tr("proxies.qrTitle")} — ${qrState?.name || ""}`}
        onClose={() => setQrState(null)}
      >
        {qrState && <QRSharePanel nodeName={qrState.name} uri={qrState.uri} onClose={() => setQrState(null)} />}
      </ContextInspector>

      {/* Mobile Bottom Sheet for Protocol Filter, Sort Order, View Mode & Probe Type */}
      {isMobile ? (
        <BottomSheetDialog open={filterSheetOpen} title={tr("mobile.filterSheet")} onClose={() => setFilterSheetOpen(false)}>
          <div className="space-y-3 text-xs">
            <div className="space-y-1">
              <label className="font-medium text-muted-foreground">{tr("proxies.allProtocols")}</label>
              <Select aria-label={tr("proxies.allProtocols")} value={protoFilter} onChange={(e) => setProtoFilter(e.target.value)}>
                <option value="all">{tr("proxies.allProtocols")}</option>
                {ALL_PROTOCOLS.map((p) => (
                  <option key={p} value={p}>
                    {p.toUpperCase()}
                  </option>
                ))}
              </Select>
            </div>
            <div className="space-y-1">
              <label className="font-medium text-muted-foreground">{tr("proxies.sortBy")}</label>
              <div className="flex gap-2">
                <Select
                  className="flex-1"
                  aria-label={tr("proxies.sortBy")}
                  value={sortField}
                  onChange={(e) => handleSortFieldChange(e.target.value as NodeSortField)}
                >
                  <option value="default">{tr("proxies.sortDefault")}</option>
                  <option value="latency">{tr("proxies.sortLatency")}</option>
                  <option value="ping">{tr("proxies.sortPing")}</option>
                  <option value="down">{tr("proxies.sortDownSpeed")}</option>
                  <option value="up">{tr("proxies.sortUpSpeed")}</option>
                  <option value="name">{tr("proxies.sortName")}</option>
                  <option value="protocol">{tr("proxies.sortProtocol")}</option>
                </Select>
                {sortField !== "default" ? (
                  <Button type="button" variant="outline" aria-label={sortDirectionLabel} onClick={() => handleSortFieldChange(sortField)}>
                    {sortDir === "asc" ? <ArrowUp className="h-4 w-4" /> : <ArrowDown className="h-4 w-4" />}
                  </Button>
                ) : null}
              </div>
            </div>
            <div className="space-y-1">
              <label className="font-medium text-muted-foreground">{tr("proxies.probeMode")}</label>
              <Select aria-label={tr("proxies.probeMode")} value={probeMode} onChange={(e) => setProbeMode(e.target.value as ProbeMode)}>
                <option value="urltest">{tr("proxies.probeModeUrl")}</option>
                <option value="ping">{tr("proxies.probeModePing")}</option>
                <option value="speed">{tr("proxies.probeModeSpeed")}</option>
                <option value="full">{tr("proxies.probeModeFull")}</option>
              </Select>
            </div>
            <div className="space-y-1">
              <label className="font-medium text-muted-foreground">{tr("settings.highLatencyThreshold")}</label>
              <div className="flex items-center gap-2">
                <Input
                  aria-label={tr("settings.highLatencyThreshold")}
                  type="number"
                  min={100}
                  max={10000}
                  step={50}
                  disabled={savingHighLat}
                  value={highLatInput}
                  onChange={(e) => setHighLatInput(e.target.value)}
                  onBlur={() => void commitHighLatencyThreshold()}
                  className="font-mono text-xs tabular-nums"
                />
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={savingHighLat}
                  onClick={() => void commitHighLatencyThreshold()}
                >
                  {tr("action.save")}
                </Button>
              </div>
              <p className="text-[11px] leading-snug text-muted-foreground">
                {tr("settings.highLatencyThresholdHint")}
              </p>
            </div>
            <div className="space-y-1">
              <label className="font-medium text-muted-foreground">{tr("settings.nodeViewMode")}</label>
              <div className="grid grid-cols-2 gap-2" role="group" aria-label={tr("settings.nodeViewMode")}>
                <Button
                  type="button"
                  aria-pressed={nodeViewMode === "grid"}
                  variant={nodeViewMode === "grid" ? "default" : "outline"}
                  onClick={() => setNodeViewMode("grid")}
                >
                  <LayoutGrid className="mr-1.5 h-4 w-4" />
                  {tr("proxies.viewGrid")}
                </Button>
                <Button
                  type="button"
                  aria-pressed={nodeViewMode === "list"}
                  variant={nodeViewMode === "list" ? "default" : "outline"}
                  onClick={() => setNodeViewMode("list")}
                >
                  <List className="mr-1.5 h-4 w-4" />
                  {tr("proxies.viewList")}
                </Button>
              </div>
            </div>
          </div>
        </BottomSheetDialog>
      ) : null}

      <QrLinkImportModal open={qrImportOpen} defaultMode="nodes" onClose={() => setQrImportOpen(false)} />
    </div>
  );
}
