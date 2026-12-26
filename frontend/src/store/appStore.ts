// SPDX-License-Identifier: MPL-2.0

import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import {
  type AuthStatus,
  type ConnectionsSnapshot,
  type CoresStatus,
  type GroupConfig,
  type HealthSettings,
  type ListenConfig,
  type LogEntry,
  type NodeConfig,
  type ProcessStatus,
  type RoutingProfile,
  type RoutingProfileSummary,
  type RuleSetSpec,
  type SubscriptionImportResult,
  type SubscriptionRecord,
  type TrafficSample,
  type TrayTargetItem,
  type TUNState,
  androidBridge,
  api,
  formatApiError,
  isAndroidClient,
  isDesktop,
  subscribeStream,
  updateNativeTray,
  updateNativeTrayTooltip,
} from "../lib/api.ts";
import { type Locale, getStoredLocale, setStoredLocale, t, type TranslationKey } from "../lib/i18n.ts";
import { DEFAULT_HIGH_LATENCY_MS, formatRate, mergeLogBatch } from "../lib/helpers.ts";
import { pairRoutingSnapshot, type RoutingSnapshot } from "../lib/routingSnapshot.ts";
import {
  type ThemeMode,
  applyThemeMode,
  getStoredThemeMode,
  subscribeThemeChanges,
} from "../lib/theme.ts";

export type NavTab = "overview" | "proxies" | "connections" | "subscriptions" | "routing" | "settings";
export type NodeViewMode = "grid" | "list";
export type ConnectionColumnId =
  | "target"
  | "network"
  | "outboundNode"
  | "engine"
  | "group"
  | "rule"
  | "process"
  | "traffic"
  | "duration"
  | "source"
  | "action";

export const DEFAULT_CONNECTION_COLUMNS: ConnectionColumnId[] = [
  "target",
  "network",
  "outboundNode",
  "engine",
  "group",
  "rule",
  "process",
  "traffic",
  "action",
];

export const ALL_CONNECTION_COLUMNS: ConnectionColumnId[] = [
  "target",
  "network",
  "outboundNode",
  "engine",
  "group",
  "rule",
  "process",
  "traffic",
  "duration",
  "source",
  "action",
];

const NODE_VIEW_STORAGE_KEY = "prismray-node-view-mode";
const CONN_COLS_STORAGE_KEY = "prismray-conn-columns";
const SIDEBAR_COLLAPSED_KEY = "prismray-sidebar-collapsed";
const RECENT_TARGETS_KEY = "prismray-recent-targets";

function getStoredSidebarCollapsed(): boolean {
  if (typeof window === "undefined") return false;
  try {
    return window.localStorage.getItem(SIDEBAR_COLLAPSED_KEY) === "1";
  } catch {
    return false;
  }
}

function getStoredRecentTargets(): string[] {
  if (typeof window === "undefined") return [];
  try {
    const raw = window.localStorage.getItem(RECENT_TARGETS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((v): v is string => typeof v === "string").slice(0, 5) : [];
  } catch {
    return [];
  }
}

function getStoredNodeViewMode(): NodeViewMode {
  if (typeof window === "undefined") return "grid";
  try {
    return window.localStorage.getItem(NODE_VIEW_STORAGE_KEY) === "list" ? "list" : "grid";
  } catch {
    return "grid";
  }
}

function getStoredConnectionColumns(): ConnectionColumnId[] {
  if (typeof window === "undefined") return DEFAULT_CONNECTION_COLUMNS;
  try {
    const raw = window.localStorage.getItem(CONN_COLS_STORAGE_KEY);
    if (!raw) return DEFAULT_CONNECTION_COLUMNS;
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed) || parsed.length === 0) return DEFAULT_CONNECTION_COLUMNS;
    const valid = parsed.filter((c): c is ConnectionColumnId =>
      ALL_CONNECTION_COLUMNS.includes(c as ConnectionColumnId),
    );
    return valid.length > 0 ? valid : DEFAULT_CONNECTION_COLUMNS;
  } catch {
    return DEFAULT_CONNECTION_COLUMNS;
  }
}

export interface ToastNotice {
  id: number;
  message: string;
  tone: "success" | "warning" | "error";
  durationSec: number;
}

export interface TrafficPoint {
  time: string;
  upKB: number;
  downKB: number;
  proxyUpKB: number;
  proxyDownKB: number;
  directUpKB: number;
  directDownKB: number;
}

export interface UnsavedTabGuard {
  discard?: () => void;
  isDirty: () => boolean;
  isBusy?: () => boolean;
  save: () => Promise<boolean>;
}

export interface AppStoreValue {
  activeTab: NavTab;
  setActiveTab: (tab: NavTab) => void;
  pendingAnchor: string | null;
  navigateTo: (tab: NavTab, anchorId?: string) => void;
  consumePendingAnchor: (expectedAnchor?: string) => string | null;
  pendingAction: string | null;
  dispatchTabAction: (tab: NavTab, action: string, anchorId?: string) => void;
  consumePendingAction: (expectedPrefix?: string) => string | null;
  registerUnsavedGuard: (tab: NavTab, guard: UnsavedTabGuard | null) => void;
  pendingTabSwitch: NavTab | null;
  savingPendingTabSwitch: boolean;
  confirmTabSwitchSave: () => Promise<void>;
  confirmTabSwitchDiscard: () => void;
  cancelTabSwitch: () => void;
  locale: Locale;
  setLocale: (loc: Locale) => void;
  tr: (key: TranslationKey, vars?: Record<string, string | number>) => string;
  themeMode: ThemeMode;
  resolvedTheme: "light" | "dark";
  setThemeMode: (mode: ThemeMode) => void;
  nodeViewMode: NodeViewMode;
  setNodeViewMode: (mode: NodeViewMode) => void;
  sidebarCollapsed: boolean;
  setSidebarCollapsed: (collapsed: boolean) => void;
  commandPaletteOpen: boolean;
  setCommandPaletteOpen: (open: boolean) => void;
  connectionColumns: ConnectionColumnId[];
  setConnectionColumns: (cols: ConnectionColumnId[]) => void;
  customNodeTabs: string[];
  saveCustomNodeTabs: (tabs: string[]) => Promise<void>;
  notice: ToastNotice | null;
  notify: (message: string, tone?: "success" | "warning" | "error") => void;
  clearNotice: () => void;

  authStatus: AuthStatus | null;
  status: ProcessStatus | null;
  isProxyRunning: boolean;
  isTunActive: boolean;
  nodes: NodeConfig[];
  groups: GroupConfig[];
  listeners: ListenConfig[];
  routing: RoutingProfile | null;
  routingWritePending: boolean;
  withRoutingWrite: <T>(write: () => Promise<T>) => Promise<T | undefined>;
  updateRoutingPatch: (patch: Partial<RoutingProfile>, message: string) => Promise<void>;
  loadingRoutingProfile: boolean;
  refreshAfterProfileChange: (id: string) => Promise<void>;
  switchRoutingMode: (mode: "rule" | "global" | "direct") => Promise<void>;
  profiles: RoutingProfileSummary[];
  activeProfileId: string;
  ruleSets: RuleSetSpec[];
  subscriptions: SubscriptionRecord[];
  tunState: TUNState | null;
  cores: CoresStatus | null;
  healthSettings: HealthSettings | null;
  highLatencyMs: number;
  updateHighLatencyMs: (ms: number) => Promise<void>;
  systemProxyEnabled: boolean;
  tailscaleEnabled: boolean;
  tailscaleState: string;
  tailscaleDetourId?: string;
  storeRevision: number;
  lastImportDiagnostic: SubscriptionImportResult | null;
  setLastImportDiagnostic: (res: SubscriptionImportResult | null) => void;

  busy: boolean;
  refreshAll: () => Promise<void>;
  refreshStatus: () => Promise<void>;
  toggleConnect: (target?: { nodeId?: string; groupId?: string }) => Promise<void>;
  toggleTUN: (enabled: boolean) => Promise<void>;
  toggleSystemProxy: (enabled: boolean) => Promise<void>;
  setAuthStatus: React.Dispatch<React.SetStateAction<AuthStatus | null>>;
}

export interface TrafficTelemetryValue {
  trafficNow: TrafficSample;
  trafficHistory: TrafficPoint[];
}

export interface ConnectionsTelemetryValue {
  connections: ConnectionsSnapshot;
}

export interface LogsTelemetryValue {
  logs: LogEntry[];
}

export interface AppTelemetryValue {
  connections: ConnectionsSnapshot;
  logs: LogEntry[];
  trafficNow: TrafficSample;
  trafficHistory: TrafficPoint[];
}

const AppStoreContext = createContext<AppStoreValue | null>(null);
const TrafficTelemetryContext = createContext<TrafficTelemetryValue | null>(null);
const ConnectionsTelemetryContext = createContext<ConnectionsTelemetryValue | null>(null);
const LogsTelemetryContext = createContext<LogsTelemetryValue | null>(null);

function AppTelemetryProvider({
  unlocked,
  activeTab,
  trayTooltipBase,
  isRunning,
  locale,
  children,
}: {
  unlocked: boolean;
  activeTab: NavTab;
  trayTooltipBase: string;
  isRunning: boolean;
  locale: Locale;
  children?: React.ReactNode;
}) {
  const [connections, setConnections] = useState<ConnectionsSnapshot>({
    downloadTotal: 0,
    uploadTotal: 0,
    connections: [],
  });
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [trafficNow, setTrafficNow] = useState<TrafficSample>({
    up: 0,
    down: 0,
    proxy_up: 0,
    proxy_down: 0,
    direct_up: 0,
    direct_down: 0,
    active_connections: 0,
  });
  const lastTrayTooltipAtRef = useRef(0);
  const trayTooltipBaseRef = useRef(trayTooltipBase);
  trayTooltipBaseRef.current = trayTooltipBase;
  const isRunningRef = useRef(isRunning);
  isRunningRef.current = isRunning;
  const localeRef = useRef(locale);
  localeRef.current = locale;
  const [trafficHistory, setTrafficHistory] = useState<TrafficPoint[]>([]);
  const [isForeground, setIsForeground] = useState<boolean>(() =>
    typeof document === "undefined" ? true : document.visibilityState !== "hidden",
  );

  useEffect(() => {
    if (typeof document === "undefined" || typeof window === "undefined") return;
    const syncVisibility = () => setIsForeground(document.visibilityState !== "hidden");
    const onLifecycle = (evt: Event) => {
      const detail = (evt as CustomEvent<{ foreground?: boolean }>).detail;
      if (typeof detail?.foreground === "boolean") {
        setIsForeground(detail.foreground);
      }
    };
    const onPageHide = () => setIsForeground(false);
    const onPageShow = () => setIsForeground(document.visibilityState !== "hidden");

    document.addEventListener("visibilitychange", syncVisibility);
    window.addEventListener("prismray-app-lifecycle", onLifecycle as EventListener);
    window.addEventListener("pagehide", onPageHide);
    window.addEventListener("pageshow", onPageShow);
    return () => {
      document.removeEventListener("visibilitychange", syncVisibility);
      window.removeEventListener("prismray-app-lifecycle", onLifecycle as EventListener);
      window.removeEventListener("pagehide", onPageHide);
      window.removeEventListener("pageshow", onPageShow);
    };
  }, []);

  const mobileMode = isAndroidClient();
  const wantTraffic = unlocked && isForeground && (!mobileMode || activeTab === "overview");
  // Only keep the full /api/connections snapshot WebSocket open while viewing the Connections tab;
  // the sidebar active-connection count badge reads compact `active_connections` from /api/traffic.
  const wantConnections = unlocked && isForeground && activeTab === "connections";
  const wantLogs = unlocked && isForeground && activeTab === "settings";

  useEffect(() => {
    if (!wantTraffic) return;
    const unsubTraffic = subscribeStream("traffic", (evt) => {
      try {
        const frame = JSON.parse(evt.data) as TrafficSample;
        const hasSplit =
          frame.proxy_up !== undefined ||
          frame.proxy_down !== undefined ||
          frame.direct_up !== undefined ||
          frame.direct_down !== undefined;
        const up = Math.max(0, Number(frame.up) || 0);
        const down = Math.max(0, Number(frame.down) || 0);
        const proxyUp = hasSplit ? Math.max(0, Number(frame.proxy_up) || 0) : up;
        const proxyDown = hasSplit ? Math.max(0, Number(frame.proxy_down) || 0) : down;
        const directUp = hasSplit ? Math.max(0, Number(frame.direct_up) || 0) : 0;
        const directDown = hasSplit ? Math.max(0, Number(frame.direct_down) || 0) : 0;
        setTrafficNow({
          up,
          down,
          proxy_up: proxyUp,
          proxy_down: proxyDown,
          direct_up: directUp,
          direct_down: directDown,
          active_connections: Math.max(0, Number(frame.active_connections) || 0),
          timestamp: frame.timestamp,
        });
        if (isDesktop && !isAndroidClient() && isRunningRef.current) {
          const nowMs = Date.now();
          if (nowMs - lastTrayTooltipAtRef.current >= 3000) {
            lastTrayTooltipAtRef.current = nowMs;
            const isEn = localeRef.current === "en-US";
            const speedLine = isEn
              ? `Proxy ↑${formatRate(proxyUp)} ↓${formatRate(proxyDown)} · Direct ↑${formatRate(directUp)} ↓${formatRate(directDown)}`
              : `代理 ↑${formatRate(proxyUp)} ↓${formatRate(proxyDown)} · 直连 ↑${formatRate(directUp)} ↓${formatRate(directDown)}`;
            void updateNativeTrayTooltip(`${trayTooltipBaseRef.current}\n${speedLine}`);
          }
        }
        const nowLabel = new Date().toLocaleTimeString([], {
          hour: "2-digit",
          minute: "2-digit",
          second: "2-digit",
        });
        setTrafficHistory((prev) => {
          const next = [
            ...prev,
            {
              time: nowLabel,
              upKB: Number((up / 1024).toFixed(1)),
              downKB: Number((down / 1024).toFixed(1)),
              proxyUpKB: Number((proxyUp / 1024).toFixed(1)),
              proxyDownKB: Number((proxyDown / 1024).toFixed(1)),
              directUpKB: Number((directUp / 1024).toFixed(1)),
              directDownKB: Number((directDown / 1024).toFixed(1)),
            },
          ];
          return next.length > 36 ? next.slice(next.length - 36) : next;
        });
      } catch {
        // Ignore malformed telemetry frame.
      }
    });
    return () => unsubTraffic();
  }, [wantTraffic]);

  useEffect(() => {
    if (!wantConnections) return;
    const unsubConnections = subscribeStream("connections", (evt) => {
      try {
        const snap = JSON.parse(evt.data) as ConnectionsSnapshot;
        setConnections({
          downloadTotal: Number(snap.downloadTotal) || 0,
          uploadTotal: Number(snap.uploadTotal) || 0,
          memory: snap.memory,
          connections: Array.isArray(snap.connections) ? snap.connections : [],
        });
      } catch {
        // Ignore malformed snapshot.
      }
    });
    return () => unsubConnections();
  }, [wantConnections]);

  useEffect(() => {
    if (!wantLogs) return;
    // Batch rapid log WebSocket bursts (150ms flush window) so log floods never stall UI frame budget.
    let pendingLogs: LogEntry[] = [];
    let flushTimer: ReturnType<typeof setTimeout> | null = null;
    const flushLogs = () => {
      flushTimer = null;
      if (pendingLogs.length === 0) return;
      const batch = pendingLogs;
      pendingLogs = [];
      setLogs((prev) => mergeLogBatch(prev, batch, 500));
    };

    const unsubLogs = subscribeStream("logs", (evt) => {
      try {
        const entry = JSON.parse(evt.data) as LogEntry;
        pendingLogs.push(entry);
        if (flushTimer === null) {
          flushTimer = setTimeout(flushLogs, 150);
        }
      } catch {
        // Ignore malformed log line.
      }
    });

    return () => {
      if (flushTimer !== null) {
        clearTimeout(flushTimer);
        flushTimer = null;
      }
      pendingLogs = [];
      unsubLogs();
    };
  }, [wantLogs]);

  const trafficValue = useMemo<TrafficTelemetryValue>(
    () => ({ trafficNow, trafficHistory }),
    [trafficNow, trafficHistory],
  );
  const connectionsValue = useMemo<ConnectionsTelemetryValue>(
    () => ({ connections }),
    [connections],
  );
  const logsValue = useMemo<LogsTelemetryValue>(
    () => ({ logs }),
    [logs],
  );

  return React.createElement(
    TrafficTelemetryContext.Provider,
    { value: trafficValue },
    React.createElement(
      ConnectionsTelemetryContext.Provider,
      { value: connectionsValue },
      React.createElement(LogsTelemetryContext.Provider, { value: logsValue }, children),
    ),
  );
}

export function AppStoreProvider({ children }: { children: React.ReactNode }) {
  const [activeTab, setActiveTabState] = useState<NavTab>("overview");
  const [pendingAnchor, setPendingAnchor] = useState<string | null>(null);
  const [pendingAction, setPendingAction] = useState<string | null>(null);
  const unsavedGuardsRef = useRef<Partial<Record<NavTab, UnsavedTabGuard>>>({});
  const [pendingTabSwitch, setPendingTabSwitch] = useState<NavTab | null>(null);
  const [savingPendingTabSwitch, setSavingPendingTabSwitch] = useState(false);

  const registerUnsavedGuard = useCallback((tab: NavTab, guard: UnsavedTabGuard | null) => {
    if (guard) {
      unsavedGuardsRef.current[tab] = guard;
    } else {
      delete unsavedGuardsRef.current[tab];
    }
  }, []);

  const setActiveTab = useCallback(
    (nextTab: NavTab) => {
      if (nextTab === activeTab) return;
      const guard = unsavedGuardsRef.current[activeTab];
      if (guard && guard.isDirty()) {
        setPendingTabSwitch(nextTab);
        return;
      }
      setPendingTabSwitch(null);
      setActiveTabState(nextTab);
    },
    [activeTab],
  );

  const navigateTo = useCallback(
    (tab: NavTab, anchorId?: string) => {
      if (anchorId) {
        setPendingAnchor(anchorId);
      }
      if (tab === activeTab) return;
      const guard = unsavedGuardsRef.current[activeTab];
      if (guard && guard.isDirty()) {
        setPendingTabSwitch(tab);
        return;
      }
      setPendingTabSwitch(null);
      setActiveTabState(tab);
    },
    [activeTab],
  );

  const consumePendingAnchor = useCallback(
    (expectedAnchor?: string) => {
      if (!pendingAnchor) return null;
      if (expectedAnchor && pendingAnchor !== expectedAnchor) return null;
      const value = pendingAnchor;
      setPendingAnchor(null);
      return value;
    },
    [pendingAnchor],
  );

  const dispatchTabAction = useCallback(
    (tab: NavTab, action: string, anchorId?: string) => {
      setPendingAction(action);
      if (anchorId) {
        setPendingAnchor(anchorId);
      }
      if (tab === activeTab) return;
      const guard = unsavedGuardsRef.current[activeTab];
      if (guard && guard.isDirty()) {
        setPendingTabSwitch(tab);
        return;
      }
      setPendingTabSwitch(null);
      setActiveTabState(tab);
    },
    [activeTab],
  );

  const consumePendingAction = useCallback(
    (expectedPrefix?: string) => {
      if (!pendingAction) return null;
      if (expectedPrefix && !pendingAction.startsWith(expectedPrefix)) return null;
      const value = pendingAction;
      setPendingAction(null);
      return value;
    },
    [pendingAction],
  );

  const confirmTabSwitchDiscard = useCallback(() => {
    if (!pendingTabSwitch || savingPendingTabSwitch) return;
    unsavedGuardsRef.current[activeTab]?.discard?.();
    setActiveTabState(pendingTabSwitch);
    setPendingTabSwitch(null);
  }, [activeTab, pendingTabSwitch, savingPendingTabSwitch]);

  const cancelTabSwitch = useCallback(() => {
    if (savingPendingTabSwitch) return;
    setPendingTabSwitch(null);
    setPendingAnchor(null);
    setPendingAction(null);
  }, [savingPendingTabSwitch]);

  const confirmTabSwitchSave = useCallback(async () => {
    if (!pendingTabSwitch || savingPendingTabSwitch) return;
    const guard = unsavedGuardsRef.current[activeTab];
    const target = pendingTabSwitch;
    if (!guard || !guard.isDirty()) {
      setPendingTabSwitch(null);
      setActiveTabState(target);
      return;
    }
    setSavingPendingTabSwitch(true);
    try {
      const ok = await guard.save();
      if (ok) {
        setPendingTabSwitch(null);
        setActiveTabState(target);
      }
    } finally {
      setSavingPendingTabSwitch(false);
    }
  }, [activeTab, pendingTabSwitch, savingPendingTabSwitch]);
  const [locale, setLocaleState] = useState<Locale>(() => getStoredLocale());
  const [themeMode, setThemeModeState] = useState<ThemeMode>(() => getStoredThemeMode());
  const [resolvedTheme, setResolvedTheme] = useState<"light" | "dark">(() =>
    applyThemeMode(getStoredThemeMode(), false),
  );
  const [nodeViewMode, setNodeViewModeState] = useState<NodeViewMode>(() => getStoredNodeViewMode());
  const [sidebarCollapsed, setSidebarCollapsedState] = useState<boolean>(() => getStoredSidebarCollapsed());
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);
  const [recentTargetKeys, setRecentTargetKeys] = useState<string[]>(() => getStoredRecentTargets());
  const [connectionColumns, setConnectionColumnsState] = useState<ConnectionColumnId[]>(() =>
    getStoredConnectionColumns(),
  );
  const [customNodeTabs, setCustomNodeTabs] = useState<string[]>([]);
  const [notice, setNotice] = useState<ToastNotice | null>(null);
  const noticeSeqRef = useRef(0);
  const [authStatus, setAuthStatus] = useState<AuthStatus | null>(null);

  const [status, setStatus] = useState<ProcessStatus | null>(null);
  const [androidVpnActive, setAndroidVpnActive] = useState<boolean>(() =>
    androidBridge.available() ? Boolean(androidBridge.getVpnStatus()?.active) : false,
  );
  const [nodes, setNodes] = useState<NodeConfig[]>([]);
  const [groups, setGroups] = useState<GroupConfig[]>([]);
  const [listeners, setListeners] = useState<ListenConfig[]>([]);
  const [routingSnapshot, setRoutingSnapshot] = useState<RoutingSnapshot>({
    routing: null, profiles: [], activeProfileId: "default", loadingRoutingProfile: false,
  });
  const { routing, profiles, activeProfileId, loadingRoutingProfile } = routingSnapshot;
  const [ruleSets, setRuleSets] = useState<RuleSetSpec[]>([]);
  const [subscriptions, setSubscriptions] = useState<SubscriptionRecord[]>([]);
  const [tunState, setTunState] = useState<TUNState | null>(null);
  const [cores, setCores] = useState<CoresStatus | null>(null);
  const [healthSettings, setHealthSettings] = useState<HealthSettings | null>(null);
  const [systemProxyEnabled, setSystemProxyEnabled] = useState(false);
  const [tailscaleEnabled, setTailscaleEnabled] = useState<boolean>(() => {
    try {
      return typeof window !== "undefined" && window.localStorage.getItem("prismray-tailscale-enabled") === "1";
    } catch {
      return false;
    }
  });
  const [tailscaleDetourId, setTailscaleDetourId] = useState<string>();
  const [tailscaleState, setTailscaleState] = useState("");
  const [storeRevision, setStoreRevision] = useState(0);
  const [lastImportDiagnostic, setLastImportDiagnostic] = useState<SubscriptionImportResult | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (typeof document !== "undefined") {
      document.documentElement.lang = locale;
    }
  }, [locale]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const onLanguageChange = () => {
      try {
        if (!window.localStorage.getItem("prismray-locale")) {
          setLocaleState(getStoredLocale());
        }
      } catch {
        setLocaleState(getStoredLocale());
      }
    };
    window.addEventListener("languagechange", onLanguageChange);
    return () => window.removeEventListener("languagechange", onLanguageChange);
  }, []);

  useEffect(() => {
    return subscribeThemeChanges((mode, resolved) => {
      setThemeModeState(mode);
      setResolvedTheme(resolved);
    });
  }, []);

  const setLocale = useCallback((next: Locale) => {
    setLocaleState(next);
    setStoredLocale(next);
  }, []);

  const setThemeMode = useCallback((next: ThemeMode) => {
    setThemeModeState(next);
    setResolvedTheme(applyThemeMode(next, true));
  }, []);

  const setNodeViewMode = useCallback((next: NodeViewMode) => {
    setNodeViewModeState(next);
    if (typeof window !== "undefined") {
      try {
        window.localStorage.setItem(NODE_VIEW_STORAGE_KEY, next);
      } catch {
        // Ignore storage failures.
      }
    }
  }, []);

  const setSidebarCollapsed = useCallback((collapsed: boolean) => {
    setSidebarCollapsedState(collapsed);
    if (typeof window !== "undefined") {
      try {
        window.localStorage.setItem(SIDEBAR_COLLAPSED_KEY, collapsed ? "1" : "0");
      } catch {
        // Ignore storage failures.
      }
    }
  }, []);

  const recordRecentTarget = useCallback((key: string) => {
    if (!key) return;
    setRecentTargetKeys((prev) => {
      const next = [key, ...prev.filter((item) => item !== key)].slice(0, 5);
      if (typeof window !== "undefined") {
        try {
          window.localStorage.setItem(RECENT_TARGETS_KEY, JSON.stringify(next));
        } catch {
          // Ignore storage failures.
        }
      }
      return next;
    });
  }, []);

  const setConnectionColumns = useCallback((cols: ConnectionColumnId[]) => {
    const valid = ALL_CONNECTION_COLUMNS.filter((c) => cols.includes(c));
    const next = valid.length > 0 ? valid : DEFAULT_CONNECTION_COLUMNS;
    setConnectionColumnsState(next);
    if (typeof window !== "undefined") {
      try {
        window.localStorage.setItem(CONN_COLS_STORAGE_KEY, JSON.stringify(next));
      } catch {
        // Ignore storage failures.
      }
    }
  }, []);

  const tr = useCallback(
    (key: TranslationKey, vars?: Record<string, string | number>) => t(locale, key, vars),
    [locale],
  );

  const notify = useCallback((message: string, tone: "success" | "warning" | "error" = "success") => {
    noticeSeqRef.current += 1;
    setNotice({
      id: noticeSeqRef.current,
      message,
      tone,
      durationSec: tone === "error" ? 6 : tone === "warning" ? 5 : 4,
    });
  }, []);

  const clearNotice = useCallback(() => setNotice(null), []);

  const refreshSequence = useRef(0);
  const refreshAll = useCallback(async () => {
    const sequence = ++refreshSequence.current;
    const results = await Promise.allSettled([
      api.getStatus(),
      api.listNodes(),
      api.listGroups(),
      api.listListeners(),
      api.getRouting(),
      api.listRuleSets(),
      api.listSubscriptions(),
      api.getTUN(),
      api.getCores(),
      api.getSystemProxy(),
      api.getNodeTabs(),
      api.getHealthSettings(),
      api.getTailscale(),
      api.listProfiles(),
    ]);

    if (sequence !== refreshSequence.current) return;
    const [stRes, ndRes, grRes, lsRes, rtRes, rsRes, sbRes, tunRes, coreRes, spRes, tabsRes, hsRes, tsRes, profRes] = results;
    if (stRes.status === "fulfilled") {
      setStatus(stRes.value);
      if (typeof stRes.value.system_proxy_enabled === "boolean") {
        setSystemProxyEnabled(stRes.value.system_proxy_enabled);
      }
    }
    if (ndRes.status === "fulfilled") setNodes(ndRes.value || []);
    if (grRes.status === "fulfilled") setGroups(grRes.value || []);
    if (lsRes.status === "fulfilled") setListeners(lsRes.value || []);
    setRoutingSnapshot((current) => pairRoutingSnapshot(
      current,
      profRes.status === "fulfilled" ? profRes.value : undefined,
      rtRes.status === "fulfilled" ? rtRes.value : undefined,
    ));
    if (rsRes.status === "fulfilled") setRuleSets(rsRes.value || []);
    if (sbRes.status === "fulfilled") setSubscriptions(sbRes.value || []);
    if (tunRes.status === "fulfilled") setTunState(tunRes.value);
    if (coreRes.status === "fulfilled") setCores(coreRes.value);
    if (spRes.status === "fulfilled") {
      setSystemProxyEnabled(
        stRes.status === "fulfilled" && typeof stRes.value.system_proxy_enabled === "boolean"
          ? stRes.value.system_proxy_enabled
          : Boolean(spRes.value.enabled),
      );
    }
    if (tabsRes.status === "fulfilled") {
      setCustomNodeTabs(Array.isArray(tabsRes.value?.tabs) ? tabsRes.value.tabs : []);
    }
    if (hsRes.status === "fulfilled") {
      setHealthSettings(hsRes.value);
    }
    if (tsRes.status === "fulfilled") {
      const enabled = Boolean(tsRes.value?.config?.enabled);
      setTailscaleEnabled(enabled);
      setTailscaleDetourId(tsRes.value?.config?.detour_id ?? "");
      setTailscaleState(tsRes.value?.status?.state || "");
      try {
        window.localStorage.setItem("prismray-tailscale-enabled", enabled ? "1" : "0");
      } catch {
        // Ignore storage errors.
      }
    }
    if (androidBridge.available()) {
      setAndroidVpnActive(Boolean(androidBridge.getVpnStatus()?.active));
    }
    setStoreRevision((r) => r + 1);
  }, []);

  const refreshAfterProfileChange = useCallback(async (id: string) => {
    setRoutingSnapshot((current) => ({
      ...current, routing: null, expectedProfileId: id, loadingRoutingProfile: true,
    }));
    await refreshAll();
  }, [refreshAll]);

  const isProxyRunning = androidBridge.available()
    ? Boolean(status?.running && status?.android_vpn_active && androidVpnActive)
    : Boolean(status?.running);
  const isTunActive = androidBridge.available() ? isProxyRunning : Boolean(tunState?.enabled);

  const highLatencyMs =
    healthSettings?.high_latency_ms && healthSettings.high_latency_ms > 0
      ? healthSettings.high_latency_ms
      : DEFAULT_HIGH_LATENCY_MS;

  const updateHighLatencyMs = useCallback(
    async (ms: number) => {
      const clamped = Math.min(10000, Math.max(100, Math.round(ms)));
      const base: HealthSettings = healthSettings || {
        url: "https://www.gstatic.com/generate_204",
        speed_down_url: "https://speed.cloudflare.com/__down?bytes=10000000",
        speed_up_url: "https://speed.cloudflare.com/__up",
        interval_seconds: 120,
        tolerance_ms: 50,
        high_latency_ms: DEFAULT_HIGH_LATENCY_MS,
        priority_rule: "latency_first",
        failover: true,
        recover: true,
      };
      const saved = await api.saveHealthSettings({ ...base, high_latency_ms: clamped });
      setHealthSettings(saved);
    },
    [healthSettings],
  );

  const saveCustomNodeTabs = useCallback(
    async (tabs: string[]) => {
      const saved = await api.saveNodeTabs(tabs);
      setCustomNodeTabs(saved.tabs || []);
    },
    [],
  );

  const unlocked = Boolean(
    authStatus &&
      authStatus.initialized &&
      (!authStatus.authentication || (authStatus.authenticated && authStatus.unlocked && !authStatus.ui_locked)),
  );

  const refreshStatus = useCallback(async () => {
    try {
      const next = await api.getStatus();
      setStatus(next);
      if (typeof next.system_proxy_enabled === "boolean") {
        setSystemProxyEnabled(next.system_proxy_enabled);
      }
    } catch {
      // Ignore transient poll errors.
    }
  }, []);

  const syncRuntimeStatus = useCallback(async () => {
    const [stRes, tunRes, spRes] = await Promise.allSettled([
      api.getStatus(),
      api.getTUN(),
      api.getSystemProxy(),
    ]);
    if (stRes.status === "fulfilled") {
      setStatus(stRes.value);
      if (typeof stRes.value.system_proxy_enabled === "boolean") {
        setSystemProxyEnabled(stRes.value.system_proxy_enabled);
      }
    }
    if (tunRes.status === "fulfilled") setTunState(tunRes.value);
    if (spRes.status === "fulfilled") {
      setSystemProxyEnabled(
        stRes.status === "fulfilled" && typeof stRes.value.system_proxy_enabled === "boolean"
          ? stRes.value.system_proxy_enabled
          : Boolean(spRes.value.enabled),
      );
    }
    if (androidBridge.available()) {
      setAndroidVpnActive(Boolean(androidBridge.getVpnStatus()?.active));
    }
  }, []);

  const pendingTimersRef = useRef<Set<number>>(new Set());
  const scheduleManagedTimeout = useCallback((fn: () => void, ms: number) => {
    const id = window.setTimeout(() => {
      pendingTimersRef.current.delete(id);
      fn();
    }, ms);
    pendingTimersRef.current.add(id);
    return id;
  }, []);

  useEffect(() => {
    const timers = pendingTimersRef.current;
    return () => {
      for (const id of timers) {
        window.clearTimeout(id);
      }
      timers.clear();
    };
  }, []);

  useEffect(() => {
    if (!unlocked) return;
    void refreshAll();
    // On desktop, sync lightweight runtime/TUN/system-proxy state once after boot so async
    // RestoreLastSession is reflected without re-fetching nodes/groups/rulesets multiple times.
    // On Android, RestoreLastSession does not auto-start VPN, so no redundant boot timer is needed.
    let bootTimer: number | undefined;
    if (!androidBridge.available()) {
      bootTimer = window.setTimeout(() => void syncRuntimeStatus(), 1200);
    }

    const onAndroidChanged = (ev: Event) => {
      const detail = (ev as CustomEvent<{ running?: boolean; approved?: boolean; error?: string }>).detail;
      if (detail?.error) {
        notify(detail.error, "error");
      }
      if (typeof detail?.running === "boolean") {
        setAndroidVpnActive(detail.running);
      } else if (androidBridge.available()) {
        setAndroidVpnActive(Boolean(androidBridge.getVpnStatus()?.active));
      }
      void syncRuntimeStatus();
      scheduleManagedTimeout(() => {
        void syncRuntimeStatus();
      }, 600);
    };
    const onAppLifecycle = (ev: Event) => {
      const detail = (ev as CustomEvent<{ foreground?: boolean }>).detail;
      if (detail?.foreground) {
        void syncRuntimeStatus();
      }
    };
    window.addEventListener("prismray-vpn-changed", onAndroidChanged);
    window.addEventListener("prismray-app-lifecycle", onAppLifecycle);

    return () => {
      if (bootTimer !== undefined) window.clearTimeout(bootTimer);
      window.removeEventListener("prismray-vpn-changed", onAndroidChanged);
      window.removeEventListener("prismray-app-lifecycle", onAppLifecycle);
    };
  }, [unlocked, refreshAll, syncRuntimeStatus, notify, scheduleManagedTimeout]);

  const toggleConnect = useCallback(
    async (target?: { nodeId?: string; groupId?: string }) => {
      setBusy(true);
      try {
        if (androidBridge.available()) {
          if (isProxyRunning && !target) {
            androidBridge.stopVpn();
            setAndroidVpnActive(false);
            await api.stopAndroidVPN().catch(() => {});
            await api.stopProcess().catch(() => {});
            await refreshAll();
            return;
          }
          const groupId = target?.groupId ?? (target?.nodeId ? "" : status?.active_group_id ?? "");
          const nodeId =
            target?.nodeId ??
            (target?.groupId ? "" : status?.active_node_id ?? (groupId ? "" : nodes[0]?.id ?? ""));
          // If Android VpnService (tun0) is already active and the user is switching nodes/groups,
          // hot-switch sing-box's Clash API selector directly instead of tearing down tun0!
          if (isProxyRunning && (target?.nodeId || target?.groupId)) {
            if (groupId) recordRecentTarget(`group:${groupId}`);
            else if (nodeId) recordRecentTarget(`node:${nodeId}`);
            const nextStatus = await api.connectProcess({
              node_id: nodeId || undefined,
              group_id: groupId || undefined,
            });
            setStatus(nextStatus);
            const grpName =
              nextStatus.active_group_name?.trim() ||
              (nextStatus.active_group_id
                ? groups.find((g) => g.id === nextStatus.active_group_id)?.name?.trim() || ""
                : "");
            const resolvedName = nextStatus.active_resolved_node_name?.trim() || "";
            const nodeName =
              nextStatus.active_node_name?.trim() ||
              (nextStatus.active_node_id
                ? (() => {
                    const nd = nodes.find((item) => item.id === nextStatus.active_node_id);
                    return nd ? (nd.user_alias || nd.name || "").trim() : "";
                  })()
                : "");
            const nextLabel = grpName
              ? resolvedName && resolvedName !== grpName
                ? `${grpName} → ${resolvedName}`
                : grpName
              : nodeName;
            androidBridge.refreshVpnNotification(nextLabel);
            await refreshAll();
            return;
          }
          const res = androidBridge.prepareAndStartVpn({
            per_app_mode: routing?.per_app_mode || "all",
            per_app_packages: routing?.per_app_packages || [],
            active_node_id: nodeId,
            active_group_id: groupId,
          });
          if (res.status === "error" || res.status === "unavailable") {
            notify(
              res.error ||
                (locale === "zh-CN" ? "Android VPN 桥接不可用" : "Android VPN bridge unavailable"),
              "error",
            );
            return;
          }
          if (res.status === "starting") {
            notify(locale === "zh-CN" ? "正在启动 Android VPN…" : "Starting Android VPN…");
          }
          scheduleManagedTimeout(() => void refreshAll(), 700);
          scheduleManagedTimeout(() => void refreshAll(), 2000);
          return;
        }

        if (status?.running && !target) {
          await api.stopProcess();
        } else if (target?.nodeId || target?.groupId) {
          if (target.groupId) recordRecentTarget(`group:${target.groupId}`);
          else if (target.nodeId) recordRecentTarget(`node:${target.nodeId}`);
          await api.connectProcess({
            node_id: target.nodeId,
            group_id: target.groupId,
          });
        } else {
          const fallbackGroupId = status?.active_group_id || undefined;
          const fallbackNodeId = fallbackGroupId
            ? undefined
            : status?.active_node_id || nodes[0]?.id || undefined;
          if (fallbackGroupId) recordRecentTarget(`group:${fallbackGroupId}`);
          else if (fallbackNodeId) recordRecentTarget(`node:${fallbackNodeId}`);
          await api.connectProcess({
            node_id: fallbackNodeId,
            group_id: fallbackGroupId,
          });
        }
        await refreshAll();
      } catch (err) {
        notify(formatApiError(err), "error");
      } finally {
        setBusy(false);
      }
    },
    [status, isProxyRunning, nodes, groups, routing, locale, refreshAll, notify, recordRecentTarget, scheduleManagedTimeout],
  );

  const lastAndroidNotifLabelRef = useRef("");
  useEffect(() => {
    if (!androidBridge.available()) return;
    if (!isProxyRunning || !status) {
      lastAndroidNotifLabelRef.current = "";
      return;
    }
    const grpName =
      status.active_group_name?.trim() ||
      (status.active_group_id ? groups.find((g) => g.id === status.active_group_id)?.name?.trim() || "" : "");
    const resolvedName = status.active_resolved_node_name?.trim() || "";
    const nodeName =
      status.active_node_name?.trim() ||
      (status.active_node_id
        ? (() => {
            const nd = nodes.find((item) => item.id === status.active_node_id);
            return nd ? (nd.user_alias || nd.name || "").trim() : "";
          })()
        : "");
    const nextLabel = grpName
      ? resolvedName && resolvedName !== grpName
        ? `${grpName} → ${resolvedName}`
        : grpName
      : nodeName;
    if (nextLabel && nextLabel !== lastAndroidNotifLabelRef.current) {
      lastAndroidNotifLabelRef.current = nextLabel;
      androidBridge.refreshVpnNotification(nextLabel);
    }
  }, [isProxyRunning, status, nodes, groups]);

  const toggleTUN = useCallback(
    async (enabled: boolean) => {
      setBusy(true);
      try {
        if (androidBridge.available()) {
          if (enabled) {
            const groupId = status?.active_group_id || "";
            const nodeId = status?.active_node_id || (groupId ? "" : nodes[0]?.id || "");
            const res = androidBridge.prepareAndStartVpn({
              per_app_mode: routing?.per_app_mode || "all",
              per_app_packages: routing?.per_app_packages || [],
              active_node_id: nodeId,
              active_group_id: groupId,
            });
            if (res.status === "error" || res.status === "unavailable") {
              notify(
                res.error ||
                  (locale === "zh-CN" ? "Android VPN 桥接不可用" : "Android VPN bridge unavailable"),
                "error",
              );
              return;
            }
          } else {
            androidBridge.stopVpn();
            setAndroidVpnActive(false);
            await api.stopAndroidVPN().catch(() => {});
          }
          scheduleManagedTimeout(() => void refreshAll(), 700);
          scheduleManagedTimeout(() => void refreshAll(), 2000);
          return;
        }
        const tunGroupId = status?.active_group_id || undefined;
        const tunNodeId = tunGroupId
          ? undefined
          : status?.active_node_id || nodes[0]?.id || undefined;
        await api.setTUN({
          enabled,
          node_id: tunNodeId,
          group_id: tunGroupId,
          stack: tunState?.stack || undefined,
        });
        await refreshAll();
      } catch (err) {
        notify(formatApiError(err), "error");
      } finally {
        setBusy(false);
      }
    },
    [routing, status, nodes, tunState, locale, refreshAll, notify, scheduleManagedTimeout],
  );

  const toggleSystemProxy = useCallback(
    async (enabled: boolean) => {
      setBusy(true);
      try {
        await api.setSystemProxy(enabled);
        await refreshAll();
      } catch (err) {
        notify(formatApiError(err), "error");
      } finally {
        setBusy(false);
      }
    },
    [refreshAll, notify],
  );

  // Activation changes the destination of every whole-profile PUT. Reserve
  // the writer synchronously, including the time spent waiting for a refresh.
  const routingWriter = useRef(false);
  const [routingWritePending, setRoutingWritePending] = useState(false);
  const withRoutingWrite = useCallback(async <T>(write: () => Promise<T>) => {
    if (routingWriter.current) return;
    routingWriter.current = true;
    setRoutingWritePending(true);
    try {
      return await write();
    } finally {
      routingWriter.current = false;
      setRoutingWritePending(false);
    }
  }, []);

  const updateRoutingPatch = useCallback(async (patch: Partial<RoutingProfile>, message: string) => {
    if (!routing || loadingRoutingProfile) {
      notify(tr("routing.awaitingProfile"), "warning");
      return;
    }
    const guard = unsavedGuardsRef.current.routing;
    if (guard?.isDirty() || guard?.isBusy?.()) {
      notify(tr(patch.mode ? "routing.modeChangeBlocked" : "routing.quickChangeBlocked"), "warning");
      return;
    }
    await withRoutingWrite(async () => {
      try {
        const saved = await api.saveRouting({ ...routing, ...patch });
        // Keep the confirmed write even if the following GET fails.
        setRoutingSnapshot((current) => current.activeProfileId === activeProfileId && current.routing
          ? { ...current, routing: saved } : current);
        await refreshAll();
        notify(message);
      } catch (err) {
        notify(formatApiError(err), "error");
      }
    });
  }, [routing, loadingRoutingProfile, activeProfileId, withRoutingWrite, refreshAll, tr, notify]);

  const switchRoutingMode = useCallback(async (mode: "rule" | "global" | "direct") => {
    if (routing?.mode === mode) return;
    const label = mode === "rule" ? tr("routing.modeRule")
      : mode === "global" ? tr("routing.modeGlobal") : tr("routing.modeDirect");
    await updateRoutingPatch({ mode }, locale === "zh-CN" ? `路由模式已切换为 ${label}` : `Routing mode switched to ${label}`);
  }, [routing, updateRoutingPatch, tr, locale]);

  // Keep native desktop tray icon (5 states), tooltip, and interactive menu synchronized.
  const lastTraySigRef = useRef<string>("");
  const syncNativeTray = useCallback(() => {
    const emitIfChanged = (payload: Parameters<typeof updateNativeTray>[0]) => {
      const sig = JSON.stringify(payload);
      if (sig === lastTraySigRef.current) return;
      lastTraySigRef.current = sig;
      void updateNativeTray(payload);
    };

    if (!unlocked) {
      emitIfChanged({
        running: false,
        tunEnabled: false,
        systemProxyEnabled: false,
        mode: "rule",
        activeLabel: "",
        locale,
        tailscaleEnabled: false,
        tailscaleState: "",
        recentTargets: [],
      });
      return;
    }
    const activeNode = nodes.find((n) => n.id === status?.active_node_id);
    const activeGroup = groups.find((g) => g.id === status?.active_group_id);
    const activeLabel = activeGroup
      ? activeGroup.name
      : activeNode
        ? activeNode.user_alias || activeNode.name
        : "";
    const groupPrefix = locale === "en-US" ? "[Group]" : "[组]";
    const targetMap = new Map<string, TrayTargetItem>();
    for (const g of groups) {
      targetMap.set(`group:${g.id}`, {
        actionId: `group:${g.id}`,
        label: `${groupPrefix} ${g.name}`,
        active: Boolean(status?.running) && status?.active_group_id === g.id,
      });
    }
    for (const n of nodes) {
      targetMap.set(`node:${n.id}`, {
        actionId: `node:${n.id}`,
        label: n.user_alias || n.name,
        active: Boolean(status?.running) && !status?.active_group_id && status?.active_node_id === n.id,
      });
    }
    const orderedKeys: string[] = [];
    const pushKey = (key: string) => {
      if (targetMap.has(key) && !orderedKeys.includes(key)) {
        orderedKeys.push(key);
      }
    };
    if (status?.active_group_id) pushKey(`group:${status.active_group_id}`);
    else if (status?.active_node_id) pushKey(`node:${status.active_node_id}`);
    for (const key of recentTargetKeys) pushKey(key);
    for (const g of groups) pushKey(`group:${g.id}`);
    for (const n of nodes) pushKey(`node:${n.id}`);

    const recentTargets = orderedKeys
      .slice(0, 5)
      .map((key) => targetMap.get(key)!)
      .filter(Boolean);

    emitIfChanged({
      running: isProxyRunning,
      tunEnabled: isTunActive,
      systemProxyEnabled,
      mode: routing?.mode || "rule",
      activeLabel,
      locale,
      tailscaleEnabled,
      tailscaleState,
      recentTargets,
    });
  }, [
    unlocked,
    status?.running,
    status?.active_group_id,
    status?.active_node_id,
    isProxyRunning,
    isTunActive,
    systemProxyEnabled,
    tailscaleEnabled,
    tailscaleState,
    routing?.mode,
    groups,
    nodes,
    recentTargetKeys,
    locale,
  ]);

  useEffect(() => {
    syncNativeTray();
  }, [syncNativeTray]);

  const trayActionHandlerRef = useRef<(action: string) => Promise<void>>(async () => {});
  trayActionHandlerRef.current = async (action: string) => {
    if (!unlocked) return;
    try {
      if (action === "connect") {
        if (!isProxyRunning) await toggleConnect();
        return;
      }
      if (action === "disconnect") {
        if (isProxyRunning) await toggleConnect();
        return;
      }
      if (action === "toggle:tun") {
        await toggleTUN(!isTunActive);
        return;
      }
      if (action === "toggle:sysproxy") {
        await toggleSystemProxy(!systemProxyEnabled);
        return;
      }
      if (action === "toggle:tailscale") {
        const current = await api.getTailscale();
        const nextEnabled = !current.config.enabled;
        const payload = { ...current.config, enabled: nextEnabled };
        delete payload.auth_key;
        delete payload.has_auth_key;
        delete payload.clear_auth_key;
        const saved = await api.saveTailscale(payload);
        setTailscaleEnabled(Boolean(saved.config?.enabled));
        setTailscaleState(saved.status?.state || "");
        await refreshAll();
        return;
      }
      if (action.startsWith("mode:") && routing) {
        const nextMode = action.slice("mode:".length);
        if (nextMode === "rule" || nextMode === "global" || nextMode === "direct") {
          await switchRoutingMode(nextMode);
        }
        return;
      }
      if (action.startsWith("group:")) {
        const groupId = action.slice("group:".length);
        if (groupId) {
          await toggleConnect({ groupId });
        }
        return;
      }
      if (action.startsWith("node:")) {
        const nodeId = action.slice("node:".length);
        if (nodeId) {
          await toggleConnect({ nodeId });
        }
      }
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      syncNativeTray();
    }
  };

  useEffect(() => {
    const isTauri =
      typeof window !== "undefined" &&
      ("__TAURI_INTERNALS__" in window || "__TAURI__" in window) &&
      !androidBridge.available();
    if (!isTauri) return;

    let cancelled = false;
    const unsubs: Array<() => void> = [];
    void import("@tauri-apps/api/event")
      .then(async ({ listen }) => {
        if (cancelled) return;
        const u1 = await listen("proxy-disconnect", () => {
          void trayActionHandlerRef.current("disconnect");
        });
        const u2 = await listen<string>("proxy-tray-action", (evt) => {
          if (typeof evt.payload === "string") {
            void trayActionHandlerRef.current(evt.payload);
          }
        });
        if (cancelled) {
          u1();
          u2();
        } else {
          unsubs.push(u1, u2);
        }
      })
      .catch(() => {
        // Non-Tauri web runtime.
      });

    return () => {
      cancelled = true;
      for (const unsub of unsubs) {
        try {
          unsub();
        } catch {
          // Ignore teardown error.
        }
      }
    };
  }, []);

  const value = useMemo<AppStoreValue>(
    () => ({
      activeTab,
      setActiveTab,
      pendingAnchor,
      navigateTo,
      consumePendingAnchor,
      pendingAction,
      dispatchTabAction,
      consumePendingAction,
      registerUnsavedGuard,
      pendingTabSwitch,
      savingPendingTabSwitch,
      confirmTabSwitchSave,
      confirmTabSwitchDiscard,
      cancelTabSwitch,
      locale,
      setLocale,
      tr,
      themeMode,
      resolvedTheme,
      setThemeMode,
      nodeViewMode,
      setNodeViewMode,
      sidebarCollapsed,
      setSidebarCollapsed,
      commandPaletteOpen,
      setCommandPaletteOpen,
      connectionColumns,
      setConnectionColumns,
      customNodeTabs,
      saveCustomNodeTabs,
      notice,
      notify,
      clearNotice,
      authStatus,
      status,
      isProxyRunning,
      isTunActive,
      nodes,
      groups,
      listeners,
      routing,
      routingWritePending,
      withRoutingWrite,
      updateRoutingPatch,
      loadingRoutingProfile,
      refreshAfterProfileChange,
      switchRoutingMode,
      profiles,
      activeProfileId,
      ruleSets,
      subscriptions,
      tunState,
      cores,
      healthSettings,
      highLatencyMs,
      updateHighLatencyMs,
      systemProxyEnabled,
      tailscaleEnabled,
      tailscaleState,
      tailscaleDetourId,
      storeRevision,
      lastImportDiagnostic,
      setLastImportDiagnostic,
      busy,
      refreshAll,
      refreshStatus,
      toggleConnect,
      toggleTUN,
      toggleSystemProxy,
      setAuthStatus,
    }),
    [
      activeTab,
      setActiveTab,
      pendingAnchor,
      navigateTo,
      consumePendingAnchor,
      pendingAction,
      dispatchTabAction,
      consumePendingAction,
      registerUnsavedGuard,
      pendingTabSwitch,
      savingPendingTabSwitch,
      confirmTabSwitchSave,
      confirmTabSwitchDiscard,
      cancelTabSwitch,
      locale,
      setLocale,
      tr,
      themeMode,
      resolvedTheme,
      setThemeMode,
      nodeViewMode,
      setNodeViewMode,
      sidebarCollapsed,
      setSidebarCollapsed,
      commandPaletteOpen,
      setCommandPaletteOpen,
      connectionColumns,
      setConnectionColumns,
      customNodeTabs,
      saveCustomNodeTabs,
      notice,
      notify,
      clearNotice,
      authStatus,
      status,
      isProxyRunning,
      isTunActive,
      nodes,
      groups,
      listeners,
      routing,
      routingWritePending,
      withRoutingWrite,
      updateRoutingPatch,
      loadingRoutingProfile,
      refreshAfterProfileChange,
      switchRoutingMode,
      profiles,
      activeProfileId,
      ruleSets,
      subscriptions,
      tunState,
      cores,
      healthSettings,
      highLatencyMs,
      updateHighLatencyMs,
      systemProxyEnabled,
      tailscaleEnabled,
      tailscaleState,
      tailscaleDetourId,
      storeRevision,
      lastImportDiagnostic,
      busy,
      refreshAll,
      refreshStatus,
      toggleConnect,
      toggleTUN,
      toggleSystemProxy,
    ],
  );

  const trayTooltipBase = useMemo(() => {
    const isEn = locale === "en-US";
    if (!unlocked) return isEn ? "PrismRay · Locked" : "PrismRay · 已锁定";
    if (!isProxyRunning) return isEn ? "PrismRay · Disconnected" : "PrismRay · 已断开";
    const channels: string[] = [];
    if (isTunActive) channels.push("TUN");
    if (systemProxyEnabled) channels.push(isEn ? "System Proxy" : "系统代理");
    if (tailscaleEnabled) channels.push("Tailscale");
    if (channels.length === 0) channels.push(isEn ? "Proxy Port" : "端口监听");
    const activeGroup = groups.find((g) => g.id === status?.active_group_id);
    const activeNode = nodes.find((n) => n.id === status?.active_node_id);
    const target = activeGroup
      ? activeGroup.name
      : activeNode
        ? activeNode.user_alias || activeNode.name
        : isEn
          ? "Connected"
          : "已连接";
    return `PrismRay · ${channels.join(" + ")} · ${target}`;
  }, [unlocked, isProxyRunning, isTunActive, systemProxyEnabled, tailscaleEnabled, groups, nodes, status, locale]);

  return React.createElement(
    AppStoreContext.Provider,
    { value },
    React.createElement(
      AppTelemetryProvider,
      { unlocked, activeTab, trayTooltipBase, isRunning: isProxyRunning, locale },
      children,
    ),
  );
}

export function useAppStore(): AppStoreValue {
  const ctx = useContext(AppStoreContext);
  if (!ctx) {
    throw new Error("useAppStore must be used inside AppStoreProvider");
  }
  return ctx;
}

export function useTrafficTelemetry(): TrafficTelemetryValue {
  const ctx = useContext(TrafficTelemetryContext);
  if (!ctx) {
    throw new Error("useTrafficTelemetry must be used inside AppStoreProvider");
  }
  return ctx;
}

export function useConnectionsTelemetry(): ConnectionsTelemetryValue {
  const ctx = useContext(ConnectionsTelemetryContext);
  if (!ctx) {
    throw new Error("useConnectionsTelemetry must be used inside AppStoreProvider");
  }
  return ctx;
}

export function useLogsTelemetry(): LogsTelemetryValue {
  const ctx = useContext(LogsTelemetryContext);
  if (!ctx) {
    throw new Error("useLogsTelemetry must be used inside AppStoreProvider");
  }
  return ctx;
}

export function useTelemetry(): AppTelemetryValue {
  const { trafficNow, trafficHistory } = useTrafficTelemetry();
  const { connections } = useConnectionsTelemetry();
  const { logs } = useLogsTelemetry();
  return useMemo(
    () => ({ trafficNow, trafficHistory, connections, logs }),
    [trafficNow, trafficHistory, connections, logs],
  );
}
