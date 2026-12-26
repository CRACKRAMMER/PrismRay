// SPDX-License-Identifier: MPL-2.0

import { copyTextSafe } from "../lib/clipboard.ts";
import { InlineButton } from "@/components/ui/inline.tsx";
import { Suspense, lazy, memo, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ChevronDown,
  Copy,
  Globe,
  KeyRound,
  Network,
  Power,
  RefreshCw,
  Send,
  Shield,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  SlidersHorizontal,
} from "lucide-react";
import {
  androidBridge,
  api,
  formatApiError,
  isAndroidClient,
  type ListenConfig,
  type RouterTProxyConfig,
  type RouterTProxyStatus,
  type RouterTransparentMode,
  type SystemTailscaleInfo,
  type TailscaleConfig,
  type TailscalePeerStatus,
  type TailscalePingResult,
  type TailscaleRuntimeStatus,
  type TrafficHistoryResponse,
} from "../lib/api.ts";
import { computeLoadBalancePool, formatBytes, formatHostPort, formatRate } from "../lib/helpers.ts";
import { useAppStore, useTrafficTelemetry } from "../store/appStore.ts";
import { ProfileSwitcher } from "../components/ProfileSwitcher.tsx";
import { SudoPasswordModal } from "../components/SudoPasswordModal.tsx";
import { formatListenerPolicySummary } from "../components/ListenerRoutingModal.tsx";
import { Button } from "../components/ui/button.tsx";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "../components/ui/card.tsx";
import { Select } from "../components/ui/select.tsx";
import { Switch } from "../components/ui/switch.tsx";

const LiveTrafficChart = lazy(() => import("../components/LiveTrafficChart.tsx"));
const TrafficHistoryChart = lazy(() => import("../components/TrafficHistoryChart.tsx"));

const TAILSCALE_PEERS_EXPANDED_KEY = "prismray-overview-tailscale-peers-expanded";
const TAILSCALE_ENABLED_HINT_KEY = "prismray-tailscale-enabled";

let cachedTailscaleOverview: {
  config: TailscaleConfig | null;
  stateInit: boolean;
  status: TailscaleRuntimeStatus | null;
  sysTailscale: SystemTailscaleInfo | null;
} = {
  config: null,
  stateInit: false,
  status: null,
  sysTailscale: null,
};

function persistTailscaleEnabledHint(enabled: boolean) {
  try {
    window.localStorage.setItem(TAILSCALE_ENABLED_HINT_KEY, enabled ? "1" : "0");
  } catch {
    // Ignore storage errors.
  }
}

const LiveTrafficTelemetryBody = memo(function LiveTrafficTelemetryBody({
  trafficFilter,
  labels,
  tr,
}: {
  trafficFilter: "all" | "proxy" | "direct";
  labels: {
    proxyDownload: string;
    proxyUpload: string;
    directDownload: string;
    directUpload: string;
  };
  tr: ReturnType<typeof useAppStore>["tr"];
}) {
  const { trafficNow, trafficHistory } = useTrafficTelemetry();
  return (
    <>
      <div className="grid gap-2 sm:grid-cols-2">
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-[10px] border border-primary/20 bg-primary/5 px-3 py-2 text-xs mono-num">
          <span className="inline-flex items-center gap-1.5 font-semibold text-primary">
            <span className="h-2 w-2 rounded-full bg-primary" aria-hidden="true" />
            {tr("overview.proxyTraffic")}
          </span>
          <div className="flex items-center gap-3.5">
            <span className="inline-flex items-center gap-1" title={tr("overview.proxyUpload")}>
              <ArrowUp className="h-3.5 w-3.5 text-primary/70" aria-hidden="true" />
              <strong className="text-foreground">{formatRate(trafficNow.proxy_up ?? 0)}</strong>
            </span>
            <span className="inline-flex items-center gap-1" title={tr("overview.proxyDownload")}>
              <ArrowDown className="h-3.5 w-3.5 text-primary" aria-hidden="true" />
              <strong className="text-foreground">{formatRate(trafficNow.proxy_down ?? 0)}</strong>
            </span>
          </div>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-[10px] border border-emerald-500/20 bg-emerald-500/5 px-3 py-2 text-xs mono-num">
          <span className="inline-flex items-center gap-1.5 font-semibold text-emerald-500">
            <span className="h-2 w-2 rounded-full bg-emerald-500" aria-hidden="true" />
            {tr("overview.directTraffic")}
          </span>
          <div className="flex items-center gap-3.5">
            <span className="inline-flex items-center gap-1" title={tr("overview.directUpload")}>
              <ArrowUp className="h-3.5 w-3.5 text-emerald-500/70" aria-hidden="true" />
              <strong className="text-foreground">{formatRate(trafficNow.direct_up ?? 0)}</strong>
            </span>
            <span className="inline-flex items-center gap-1" title={tr("overview.directDownload")}>
              <ArrowDown className="h-3.5 w-3.5 text-emerald-500" aria-hidden="true" />
              <strong className="text-foreground">{formatRate(trafficNow.direct_down ?? 0)}</strong>
            </span>
          </div>
        </div>
      </div>
      <div className="mt-3 h-52 w-full min-w-0">
        <Suspense
          fallback={
            <div className="flex h-full items-center justify-center text-xs text-muted-foreground">…</div>
          }
        >
          <LiveTrafficChart data={trafficHistory} trafficFilter={trafficFilter} labels={labels} />
        </Suspense>
      </div>
    </>
  );
});

const OverviewTrafficCard = memo(function OverviewTrafficCard({
  isActive,
  tr,
  notify,
}: {
  isActive: boolean;
  tr: ReturnType<typeof useAppStore>["tr"];
  notify: ReturnType<typeof useAppStore>["notify"];
}) {
  const [trafficFilter, setTrafficFilter] = useState<"all" | "proxy" | "direct">("all");
  const [trafficRange, setTrafficRange] = useState<"live" | "24h" | "7d" | "30d">("live");
  const [historyData, setHistoryData] = useState<TrafficHistoryResponse | null>(null);
  const [historyLoading, setHistoryLoading] = useState(false);

  useEffect(() => {
    if (!isActive || trafficRange === "live") return;
    let cancelled = false;
    setHistoryLoading(true);
    api
      .getTrafficHistory(trafficRange)
      .then((res) => {
        if (!cancelled) setHistoryData(res);
      })
      .catch(() => {})
      .finally(() => {
        if (!cancelled) setHistoryLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [isActive, trafficRange]);

  const handleClearTrafficHistory = async () => {
    try {
      await api.clearTrafficHistory();
      if (trafficRange !== "live") {
        const res = await api.getTrafficHistory(trafficRange);
        setHistoryData(res);
      }
      notify(tr("overview.trafficHistoryCleared"));
    } catch (err) {
      notify(formatApiError(err), "error");
    }
  };

  const chartLabels = useMemo(
    () => ({
      proxyDownload: tr("overview.proxyDownload"),
      proxyUpload: tr("overview.proxyUpload"),
      directDownload: tr("overview.directDownload"),
      directUpload: tr("overview.directUpload"),
    }),
    [tr],
  );

  return (
    <Card>
      <CardHeader className="space-y-3 pb-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Activity className="h-5 w-5 text-primary" aria-hidden="true" />
            <CardTitle className="text-base">{tr("overview.trafficChart")}</CardTitle>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex items-center rounded-[8px] border border-border bg-muted/40 p-0.5 text-xs">
              {(
                [
                  { id: "live", label: tr("overview.trafficLive") },
                  { id: "24h", label: tr("overview.traffic24h") },
                  { id: "7d", label: tr("overview.traffic7d") },
                  { id: "30d", label: tr("overview.traffic30d") },
                ] as const
              ).map((opt) => (
                <InlineButton
                  key={opt.id}
                  type="button"
                  onClick={() => setTrafficRange(opt.id)}
                  className={[
                    "rounded-[6px] px-2 py-1 text-[11px] font-medium transition-colors",
                    trafficRange === opt.id
                      ? "bg-background text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground",
                  ].join(" ")}
                >
                  {opt.label}
                </InlineButton>
              ))}
            </div>
            <div className="inline-flex items-center rounded-[8px] border border-border bg-muted/40 p-0.5 text-xs">
              {(
                [
                  { id: "all", label: tr("overview.trafficFilterAll") },
                  { id: "proxy", label: tr("overview.trafficFilterProxy") },
                  { id: "direct", label: tr("overview.trafficFilterDirect") },
                ] as const
              ).map((opt) => (
                <InlineButton
                  key={opt.id}
                  type="button"
                  onClick={() => setTrafficFilter(opt.id)}
                  className={[
                    "rounded-[6px] px-2.5 py-1 text-[11px] font-medium transition-colors",
                    trafficFilter === opt.id
                      ? "bg-background text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground",
                  ].join(" ")}
                >
                  {opt.label}
                </InlineButton>
              ))}
            </div>
            {trafficRange !== "live" ? (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-7 px-2 text-[11px] text-muted-foreground hover:text-destructive"
                onClick={() => void handleClearTrafficHistory()}
              >
                {tr("overview.trafficClearHistory")}
              </Button>
            ) : null}
          </div>
        </div>
      </CardHeader>
      <CardContent>
        {trafficRange === "live" ? (
          isActive ? (
            <LiveTrafficTelemetryBody trafficFilter={trafficFilter} labels={chartLabels} tr={tr} />
          ) : (
            <div className="h-52 w-full min-w-0" />
          )
        ) : (
          <>
            <div className="grid gap-2 sm:grid-cols-2">
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-[10px] border border-primary/20 bg-primary/5 px-3 py-2 text-xs mono-num">
                <span className="inline-flex items-center gap-1.5 font-semibold text-primary">
                  <span className="h-2 w-2 rounded-full bg-primary" aria-hidden="true" />
                  {tr("overview.proxyTraffic")}
                  <span className="text-[10px] font-normal text-muted-foreground">({tr("overview.trafficHistoryTotal")})</span>
                </span>
                <div className="flex items-center gap-3.5">
                  <span className="inline-flex items-center gap-1" title={tr("overview.proxyUpload")}>
                    <ArrowUp className="h-3.5 w-3.5 text-primary/70" aria-hidden="true" />
                    <strong className="text-foreground">{formatBytes(historyData?.totals?.proxy_up ?? 0)}</strong>
                  </span>
                  <span className="inline-flex items-center gap-1" title={tr("overview.proxyDownload")}>
                    <ArrowDown className="h-3.5 w-3.5 text-primary" aria-hidden="true" />
                    <strong className="text-foreground">{formatBytes(historyData?.totals?.proxy_down ?? 0)}</strong>
                  </span>
                </div>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-[10px] border border-emerald-500/20 bg-emerald-500/5 px-3 py-2 text-xs mono-num">
                <span className="inline-flex items-center gap-1.5 font-semibold text-emerald-500">
                  <span className="h-2 w-2 rounded-full bg-emerald-500" aria-hidden="true" />
                  {tr("overview.directTraffic")}
                  <span className="text-[10px] font-normal text-muted-foreground">({tr("overview.trafficHistoryTotal")})</span>
                </span>
                <div className="flex items-center gap-3.5">
                  <span className="inline-flex items-center gap-1" title={tr("overview.directUpload")}>
                    <ArrowUp className="h-3.5 w-3.5 text-emerald-500/70" aria-hidden="true" />
                    <strong className="text-foreground">{formatBytes(historyData?.totals?.direct_up ?? 0)}</strong>
                  </span>
                  <span className="inline-flex items-center gap-1" title={tr("overview.directDownload")}>
                    <ArrowDown className="h-3.5 w-3.5 text-emerald-500" aria-hidden="true" />
                    <strong className="text-foreground">{formatBytes(historyData?.totals?.direct_down ?? 0)}</strong>
                  </span>
                </div>
              </div>
            </div>
            <div className="mt-3 h-52 w-full min-w-0">
              {isActive ? (
                <Suspense
                  fallback={
                    <div className="flex h-full items-center justify-center text-xs text-muted-foreground">…</div>
                  }
                >
                  {historyLoading ? (
                    <div className="flex h-full items-center justify-center text-xs text-muted-foreground">…</div>
                  ) : (
                    <TrafficHistoryChart
                      buckets={historyData?.buckets || []}
                      granularity={historyData?.granularity || "hour"}
                      trafficFilter={trafficFilter}
                      labels={chartLabels}
                    />
                  )}
                </Suspense>
              ) : null}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
});

export function OverviewView({ isActive = true }: { isActive?: boolean } = {}) {
  const {
    tr,
    locale,
    status,
    isProxyRunning,
    isTunActive,
    nodes,
    groups,
    listeners,
    routing,
    routingWritePending,
    loadingRoutingProfile,
    storeRevision,
    switchRoutingMode,
    updateRoutingPatch,
    tunState,
    systemProxyEnabled,
    tailscaleEnabled,
    tailscaleState,
    busy,
    toggleConnect,
    toggleTUN,
    toggleSystemProxy,
    refreshAll,
    refreshStatus,
    notify,
    navigateTo,
  } = useAppStore();

  const [authorizing, setAuthorizing] = useState(false);
  const [routerTProxyCfg, setRouterTProxyCfg] = useState<RouterTProxyConfig | null>(null);
  const [routerTProxyStatus, setRouterTProxyStatus] = useState<RouterTProxyStatus | null>(null);
  const [routerTProxyBusy, setRouterTProxyBusy] = useState(false);
  const [tsConfig, setTsConfig] = useState<TailscaleConfig | null>(() => cachedTailscaleOverview.config);
  const [tsStateInit, setTsStateInit] = useState<boolean>(() => cachedTailscaleOverview.stateInit);
  const [tsStatus, setTsStatus] = useState<TailscaleRuntimeStatus | null>(() => cachedTailscaleOverview.status);
  const [sysTailscale, setSysTailscale] = useState<SystemTailscaleInfo | null>(() => cachedTailscaleOverview.sysTailscale);
  const [tsPeersExpanded, setTsPeersExpanded] = useState<boolean>(() => {
    try {
      return typeof window !== "undefined" && window.localStorage.getItem(TAILSCALE_PEERS_EXPANDED_KEY) === "1";
    } catch {
      return false;
    }
  });
  const [tsBusy, setTsBusy] = useState(false);
  const [tsRefreshing, setTsRefreshing] = useState(false);
  const [exitNodeBusyId, setExitNodeBusyId] = useState<string | null>(null);
  const [taildropBusyId, setTaildropBusyId] = useState<string | null>(null);
  const taildropPeerRef = useRef<string>("");
  const taildropInputRef = useRef<HTMLInputElement | null>(null);
  const [peerPings, setPeerPings] = useState<Record<string, { busy?: boolean; result?: TailscalePingResult; err?: string }>>({});
  const [outageNowMs, setOutageNowMs] = useState(() => Date.now());

  const outageInProgress = Boolean(status?.outage_active || status?.kill_switch_tripped);

  useEffect(() => {
    if (!isActive || (!isProxyRunning && !outageInProgress)) return;
    const intervalMs = outageInProgress ? 5000 : 15000;
    const id = window.setInterval(() => {
      if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
      void refreshStatus();
    }, intervalMs);
    return () => window.clearInterval(id);
  }, [isActive, isProxyRunning, outageInProgress, refreshStatus]);

  useEffect(() => {
    if (!isActive || !outageInProgress) return;
    setOutageNowMs(Date.now());
    const id = window.setInterval(() => {
      if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
      setOutageNowMs(Date.now());
    }, 1000);
    return () => window.clearInterval(id);
  }, [isActive, outageInProgress]);

  const handlePingTailscalePeer = async (ip: string) => {
    if (!ip) return;
    setPeerPings((prev) => ({ ...prev, [ip]: { busy: true } }));
    try {
      const res = await api.pingTailscalePeer(ip, 3);
      setPeerPings((prev) => ({ ...prev, [ip]: { busy: false, result: res, err: res.error || undefined } }));
    } catch (err) {
      setPeerPings((prev) => ({ ...prev, [ip]: { busy: false, err: formatApiError(err) } }));
    }
  };

  const copyText = async (value: string) => {
    const clean = value.trim();
    if (!clean) return;
    if (await copyTextSafe(clean)) notify(tr("toast.copied"));
    else notify(tr("toast.copyFailed"), "error");
  };

  const applyTailscaleSnapshot = (res: {
    config: TailscaleConfig;
    state_initialized?: boolean;
    status?: TailscaleRuntimeStatus | null;
    system_tailscale?: SystemTailscaleInfo | null;
  }) => {
    const nextStateInit = Boolean(res.state_initialized);
    const nextStatus = res.status || null;
    const nextSys = res.system_tailscale || null;
    cachedTailscaleOverview = {
      config: res.config,
      stateInit: nextStateInit,
      status: nextStatus,
      sysTailscale: nextSys,
    };
    setTsConfig(res.config);
    setTsStateInit(nextStateInit);
    setTsStatus(nextStatus);
    setSysTailscale(nextSys);
    persistTailscaleEnabledHint(Boolean(res.config?.enabled));
  };

  const toggleTsPeersExpanded = () => {
    setTsPeersExpanded((prev) => {
      const next = !prev;
      try {
        window.localStorage.setItem(TAILSCALE_PEERS_EXPANDED_KEY, next ? "1" : "0");
      } catch {
        // Ignore storage errors.
      }
      return next;
    });
  };

  const refreshTailscaleNow = async () => {
    setTsRefreshing(true);
    try {
      const res = await api.getTailscale();
      applyTailscaleSnapshot(res);
    } catch {
      // Ignore transient errors.
    } finally {
      setTsRefreshing(false);
    }
  };

  const handleQuickTogglePeerExitNode = async (peer: TailscalePeerStatus) => {
    const stableId = peer.stable_id || "";
    if (!stableId) return;
    const isCurrentExit = Boolean(peer.exit_node || (tsStatus?.active_exit_node_id && tsStatus.active_exit_node_id === stableId));
    setExitNodeBusyId(stableId);
    try {
      const nextId = isCurrentExit ? "" : stableId;
      const nextVal = isCurrentExit ? "" : peer.ipv4 || peer.dns_name || peer.hostname || "";
      const res = await api.setTailscaleExitNode({ stable_id: nextId, exit_node: nextVal });
      applyTailscaleSnapshot({
        config: res.config,
        state_initialized: tsStateInit,
        status: res.status || tsStatus,
        system_tailscale: sysTailscale,
      });
      notify(isCurrentExit ? tr("tailscale.exitNodeCleared") : tr("tailscale.exitNodeSwitched"));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setExitNodeBusyId(null);
    }
  };

  const handleOpenPeerTaildrop = (peerStableId: string) => {
    if (!peerStableId) return;
    taildropPeerRef.current = peerStableId;
    if (taildropInputRef.current) {
      taildropInputRef.current.value = "";
      taildropInputRef.current.click();
    }
  };

  const handlePeerTaildropFileSelected = async (file: File | undefined) => {
    const peerId = taildropPeerRef.current;
    if (!file || !peerId) return;
    setTaildropBusyId(peerId);
    try {
      const res = await api.sendTaildropFile(peerId, file);
      notify(tr("tailscale.taildropSent", { name: res.file_name || file.name }));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setTaildropBusyId(null);
      taildropPeerRef.current = "";
    }
  };

  useEffect(() => {
    if (!isActive) return;
    let cancelled = false;
    const fetchTs = () => {
      api
        .getTailscale()
        .then((res) => {
          if (cancelled) return;
          applyTailscaleSnapshot(res);
        })
        .catch(() => {
          // Ignore transient fetch errors while locked.
        });
    };
    fetchTs();
    if (!tsConfig?.enabled) {
      return () => {
        cancelled = true;
      };
    }
    const pollMs =
      tsStatus?.state === "connecting" || tsStatus?.state === "needs_auth" ? 3000 : 10000;
    const timer = window.setInterval(() => {
      if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
      fetchTs();
    }, pollMs);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [isActive, status?.running, tsConfig?.enabled, tsStatus?.state]);

  const handleToggleTailscale = async (enabled: boolean) => {
    const base: TailscaleConfig = tsConfig || {
      enabled: false,
      accept_routes: true,
      magic_dns: true,
      udp_timeout: "5m",
    };
    if (enabled && !base.has_auth_key && !tsStateInit) {
      notify(tr("overview.tailscaleNeedSetup"), "warning");
      navigateTo("routing", "routing-tailscale");
      return;
    }
    setTsBusy(true);
    try {
      const payload: TailscaleConfig = { ...base, enabled };
      delete payload.auth_key;
      delete payload.has_auth_key;
      delete payload.clear_auth_key;
      const res = await api.saveTailscale(payload);
      applyTailscaleSnapshot({
        config: res.config,
        state_initialized: res.state_initialized,
        status: res.status || null,
        system_tailscale: sysTailscale,
      });
      if (androidBridge.available()) {
        androidBridge.refreshQuickTiles();
        if (androidBridge.getVpnStatus()?.active && routing?.allow_lan_broadcast) {
          androidBridge.prepareAndStartVpn({
            per_app_mode: routing?.per_app_mode || "all",
            per_app_packages: routing?.per_app_packages || [],
            bypass_lan: routing?.bypass_lan,
            allow_lan_broadcast: routing?.allow_lan_broadcast,
          });
        }
      }
      await refreshAll();
      notify(enabled ? tr("overview.tailscaleEnabledToast") : tr("overview.tailscaleDisabledToast"));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setTsBusy(false);
    }
  };

  const isAndroid = isAndroidClient();
  const caps = status?.capabilities;
  const routerTProxySupported = !isAndroid && Boolean(caps?.router_tproxy?.supported);
  const tunUnsupported = !isAndroid && (caps?.tun?.supported === false || tunState?.supported === false);
  const tunUnsupportedReason = caps?.tun?.reason || tunState?.unsupported_reason || "";
  const sysProxyUnsupported = !isAndroid && caps?.system_proxy?.supported === false;
  const sysProxyUnsupportedReason = caps?.system_proxy?.reason || "";
  const tailscaleUnsupported = caps?.tailscale?.supported === false;
  const tailscaleUnsupportedReason = caps?.tailscale?.reason || "";

  useEffect(() => {
    if (!isActive || !routerTProxySupported) return;
    let cancelled = false;
    api
      .getRouterTProxy()
      .then((res) => {
        if (cancelled) return;
        setRouterTProxyCfg(res.config);
        setRouterTProxyStatus(res.status);
      })
      .catch(() => {
        // Ignore transient fetch errors while locked.
      });
    return () => {
      cancelled = true;
    };
  }, [isActive, routerTProxySupported, status?.running, status?.tproxy_enabled, status?.tproxy_mode]);

  const handleToggleRouterTProxy = async (enabled: boolean) => {
    setRouterTProxyBusy(true);
    try {
      const res = await api.toggleRouterTProxy(enabled);
      setRouterTProxyCfg(res.config);
      setRouterTProxyStatus(res.status);
      await refreshAll();
      notify(enabled ? tr("overview.tproxyEnabledToast") : tr("overview.tproxyDisabledToast"));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setRouterTProxyBusy(false);
    }
  };

  const handleSwitchRouterMode = async (nextMode: RouterTransparentMode) => {
    const curMode = (routerTProxyCfg?.mode || routerTProxyStatus?.mode || status?.tproxy_mode || "tproxy") as RouterTransparentMode;
    if (curMode === nextMode) return;
    setRouterTProxyBusy(true);
    try {
      const baseCfg = routerTProxyCfg || (await api.getRouterTProxy()).config;
      const res = await api.saveRouterTProxy({ ...baseCfg, mode: nextMode });
      setRouterTProxyCfg(res.config);
      setRouterTProxyStatus(res.status);
      await refreshAll();
      const label =
        nextMode === "tun-gvisor"
          ? "TUN · gVisor"
          : nextMode === "tun-system"
            ? "TUN · system"
            : nextMode === "tun-mixed"
              ? "TUN · mixed"
              : "TPROXY";
      notify(tr("overview.tproxyModeSwitched", { mode: label }));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setRouterTProxyBusy(false);
    }
  };

  const [tunStackBusy, setTunStackBusy] = useState(false);
  const handleSwitchDesktopTunStack = async (stack: "system" | "gvisor" | "mixed") => {
    if ((tunState?.stack || "mixed") === stack) return;
    setTunStackBusy(true);
    try {
      await api.setTUN({ enabled: isTunActive, stack });
      await refreshAll();
      notify(tr("overview.tunStackSwitched", { stack }));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setTunStackBusy(false);
    }
  };
  const effectiveTsEnabled = tailscaleUnsupported
    ? false
    : tsConfig !== null
      ? Boolean(tsConfig.enabled)
      : tailscaleEnabled;
  const effectiveTsState = tsStatus?.state || tailscaleState;

  const tsDotClass = (() => {
    if (!effectiveTsEnabled) return "bg-muted-foreground/50";
    switch (effectiveTsState) {
      case "connected":
        return "bg-emerald-500 status-radar-dot";
      case "connecting":
      case "needs_auth":
        return "bg-amber-500 animate-pulse";
      case "error":
        return "bg-destructive";
      default:
        return "bg-muted-foreground";
    }
  })();

  const tsSummaryText = (() => {
    if (!effectiveTsEnabled) return tr("overview.tailscaleOff");
    switch (effectiveTsState) {
      case "connected":
        if (tsStatus?.ipv4 && (tsStatus.peers_total ?? 0) > 0) {
          return tr("overview.tailscaleConnectedPeers", {
            ip: tsStatus.ipv4,
            online: tsStatus.peers_online ?? 0,
            total: tsStatus.peers_total ?? 0,
          });
        }
        if (tsStatus?.ipv4) {
          return `${tr("tailscale.statusConnected")} · ${tsStatus.ipv4}`;
        }
        return tsStatus?.hostname?.trim()
          ? tr("overview.tailscaleOn", { name: tsStatus.hostname.trim() })
          : tr("tailscale.statusConnected");
      case "connecting":
        return tr("overview.tailscaleConnecting");
      case "needs_auth":
        return tr("overview.tailscaleNeedsAuth");
      case "error":
        return tr("overview.tailscaleError");
      case "stopped":
        return tr("overview.tailscaleStandby");
      default:
        return tsConfig?.hostname?.trim()
          ? tr("overview.tailscaleOn", { name: tsConfig.hostname.trim() })
          : tr("overview.tailscaleOnDefault");
    }
  })();

  const nodeMap = useMemo(() => {
    const m = new Map<string, (typeof nodes)[number]>();
    for (const n of nodes) {
      if (n.id) m.set(n.id, n);
    }
    return m;
  }, [nodes]);
  const groupMap = useMemo(() => {
    const m = new Map<string, (typeof groups)[number]>();
    for (const g of groups) {
      if (g.id) m.set(g.id, g);
    }
    return m;
  }, [groups]);

  const activeGroup = status?.active_group_id ? groupMap.get(status.active_group_id) : undefined;
  const activeNode = status?.active_node_id ? nodeMap.get(status.active_node_id) : undefined;
  const resolvedGroupMember =
    activeNode || (activeGroup?.selected_node_id ? nodeMap.get(activeGroup.selected_node_id) : undefined);

  const strategyLabel = (strategy?: string) => {
    const s = (strategy || "").trim().toLowerCase();
    if (s === "urltest") return tr("overview.exitStrategyUrlTest");
    if (s === "failover") return tr("overview.exitStrategyFailover");
    if (s === "loadbalance" || s === "load-balance" || s === "hash") return tr("overview.exitStrategyLoadBalance");
    return tr("overview.exitStrategySelector");
  };

  const isLoadBalanceGroup = (strategy?: string) => {
    const s = (strategy || "").trim().toLowerCase();
    return s === "loadbalance" || s === "load-balance" || s === "hash";
  };

  const activeLabel = activeGroup
    ? `[${tr("overview.exitTypeGroup")}] ${activeGroup.name}`
    : activeNode
      ? `[${tr("overview.exitTypeNode")}] ${activeNode.user_alias || activeNode.name}`
      : status?.active_tag || tr("overview.noneSelected");

  const currentMode = routing?.mode || status?.mode || "rule";
  const currentWebRTC = routing?.webrtc_mode || "block";

  const [sudoModalOpen, setSudoModalOpen] = useState(false);
  const [pendingTunEnableAfterSudo, setPendingTunEnableAfterSudo] = useState(false);

  const handleToggleTunWithPrivilege = (checked: boolean) => {
    if (
      checked &&
      !isAndroid &&
      tunState?.privilege?.os === "darwin" &&
      !tunState.privilege.ready_without_password &&
      !tunState.sudo_cached
    ) {
      setPendingTunEnableAfterSudo(true);
      setSudoModalOpen(true);
      return;
    }
    void toggleTUN(checked);
  };

  const handleAuthorizeTun = async () => {
    setAuthorizing(true);
    try {
      await api.authorizeTUN();
      await refreshAll();
      notify(locale === "zh-CN" ? "TUN 权限状态已更新" : "TUN authorization updated");
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setAuthorizing(false);
    }
  };

  const currentOutagePolicy: "kill_switch" | "keep_retrying" | "direct_fallback" = (() => {
    const raw = (routing?.outage_policy || status?.outage_policy || "").trim().toLowerCase();
    if (raw === "keep_retrying" || raw === "direct_fallback" || raw === "kill_switch") {
      return raw;
    }
    const ks = routing ? routing.kill_switch !== false : status?.kill_switch_enabled !== false;
    return ks ? "kill_switch" : "keep_retrying";
  })();

  const routingDisabled = busy || routingWritePending || loadingRoutingProfile || !routing;

  const handleChangeOutagePolicy = async (policy: "kill_switch" | "keep_retrying" | "direct_fallback") => {
    await updateRoutingPatch(
      { outage_policy: policy, kill_switch: policy === "kill_switch" },
      tr("overview.outagePolicyUpdated"),
    );
  };

  const resolveInboundTarget = (l: ListenConfig) => {
    const raw = (l.target_outbound || "").trim().toLowerCase();
    if (raw === "direct") {
      return tr("settings.targetDirect");
    }
    if (l.target_group_id) {
      const grp = groupMap.get(l.target_group_id);
      return `${tr("settings.targetGroupPrefix")}: ${grp?.name || l.target_group_id}`;
    }
    if (l.node_ids && l.node_ids.length > 0) {
      const names = l.node_ids.map((id) => {
        const nd = nodeMap.get(id);
        return nd ? nd.user_alias || nd.name : id;
      });
      if (names.length > 1) {
        return `${tr("settings.targetNodePrefix")} (${names.length}): ${names.join(", ")}`;
      }
      return `${tr("settings.targetNodePrefix")}: ${names[0]}`;
    }
    return `${tr("settings.targetDefaultProxy")} · ${activeLabel}`;
  };

  return (
    <div className="space-y-6">
      {!routing && storeRevision > 0 && !loadingRoutingProfile && !routingWritePending && (
        <div role="status" className="flex flex-wrap items-center gap-2 text-sm">
          {tr("routing.awaitingProfile")}
          <Button size="sm" variant="outline" onClick={() => void refreshAll()}>{tr("action.refresh")}</Button>
        </div>
      )}
      {/* Hero Control Card */}
      <Card className={`prism-hero-surface border-border ${isProxyRunning ? "is-running" : ""}`}>
        <CardContent className="flex flex-col gap-4 p-5 lg:flex-row lg:items-center lg:justify-between lg:gap-5">
          <div className="min-w-0 shrink-0 space-y-2 lg:max-w-[23rem]">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={[
                  "inline-flex min-h-8 items-center gap-1.5 overflow-hidden badge-radius border px-2.5 py-1 text-xs font-semibold leading-normal tabular-nums",
                  isProxyRunning
                    ? "border-primary/30 bg-primary/15 text-primary"
                    : "border-border bg-muted text-muted-foreground",
                ].join(" ")}
              >
                <span
                  className={[
                    "h-1.5 w-1.5 shrink-0 rounded-full",
                    isProxyRunning ? "bg-primary status-radar-dot" : "bg-muted-foreground",
                  ].join(" ")}
                  aria-hidden="true"
                />
                <span className="inline-flex items-center">{busy ? tr("status.connecting") : isProxyRunning ? tr("status.running") : tr("status.stopped")}</span>
              </span>

              <span className="badge-radius inline-flex min-h-8 flex-wrap items-center gap-1.5 border border-border bg-muted/40 px-2.5 py-1 text-xs leading-normal text-muted-foreground tabular-nums">
                <span className="inline-flex items-center">{tr("overview.activeTarget")}:</span>
                {activeGroup ? (
                  <>
                    <span className="inline-flex h-5 items-center rounded bg-accent px-1.5 text-[11px] font-medium leading-none text-primary">
                      {tr("overview.exitTypeGroup")} · {strategyLabel(activeGroup.strategy)}
                    </span>
                    <strong className="inline-flex items-center font-semibold text-foreground">{activeGroup.name}</strong>
                    {isLoadBalanceGroup(activeGroup.strategy) ? (
                      <span className="inline-flex items-center gap-1.5 text-xs text-muted-foreground">
                        →{" "}
                        {(() => {
                          const pool = computeLoadBalancePool(
                            activeGroup.node_ids || [],
                            nodeMap,
                            activeGroup.load_balance_shards,
                            activeGroup.load_balance_mode,
                            status?.capabilities?.native_load_balance !== false,
                            status?.capabilities?.native_load_balance_v2 !== false,
                            isProxyRunning ? status?.live_lb_pools?.[activeGroup.id] : undefined,
                          );
                          const modeShort =
                            pool.mode === "round_robin"
                              ? tr("overview.lbModeShortRoundRobin")
                              : pool.mode === "random"
                                ? tr("overview.lbModeShortRandom")
                                : tr("overview.lbModeShortDomainHash");
                          const summary = pool.limitedTopN
                            ? tr("overview.lbTopNNodesSummary", {
                                mode: modeShort,
                                active: pool.activeCount,
                                total: pool.healthyCount > 0 ? pool.healthyCount : pool.totalCount,
                              })
                            : tr("overview.lbAllNodesSummary", {
                                mode: modeShort,
                                count: pool.activeCount,
                              });
                          return (
                            <>
                              <span>{summary}</span>
                              {pool.degradedLegacy ? (
                                <span className="rounded-full border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-medium leading-none text-amber-700 dark:text-amber-300">
                                  {tr("proxies.loadBalanceLegacyFallbackBadge")}
                                </span>
                              ) : null}
                            </>
                          );
                        })()}
                      </span>
                    ) : status?.active_resolved_node_name || resolvedGroupMember ? (
                      <span className="inline-flex items-center text-xs text-muted-foreground">
                        → {status?.active_resolved_node_name || resolvedGroupMember?.user_alias || resolvedGroupMember?.name}
                      </span>
                    ) : null}
                  </>
                ) : activeNode ? (
                  <>
                    <span className="inline-flex h-5 items-center rounded border border-border bg-background px-1.5 text-[11px] font-medium leading-none text-foreground">
                      {tr("overview.exitTypeNode")}
                    </span>
                    <strong className="inline-flex items-center font-semibold text-foreground">{activeNode.user_alias || activeNode.name}</strong>
                  </>
                ) : (
                  <strong className="inline-flex items-center font-semibold text-foreground">{activeLabel}</strong>
                )}
              </span>
            </div>

            <div>
              <h2 className="text-lg font-semibold tracking-tight text-foreground">{tr("overview.heroTitle")}</h2>
              <p className="text-xs text-muted-foreground">{tr("overview.heroSubtitle")}</p>
            </div>
          </div>

          <div className="flex min-w-0 flex-col gap-3 sm:flex-row sm:flex-wrap sm:items-end sm:justify-end lg:flex-1">
            {/* Group 1: Profile / Scene Switcher */}
            <div className="flex min-w-0 flex-col gap-1.5 sm:min-w-[16rem] sm:max-w-[20rem] sm:flex-1">
              <span className="text-[11px] font-medium text-muted-foreground">{tr("overview.heroColScene")}</span>
              <ProfileSwitcher compact fullWidth />
            </div>

            {/* Group 2: Routing Mode */}
            <div className="flex shrink-0 flex-col gap-1.5 sm:w-[10.5rem]">
              <span className="text-[11px] font-medium text-muted-foreground">{tr("overview.heroColMode")}</span>
              <div
                role="group"
                aria-label={tr("overview.mode")}
                className="grid h-9 w-full grid-cols-3 rounded-[6px] border border-border bg-background p-0.5 text-xs"
              >
                {(["rule", "global", "direct"] as const).map((m) => {
                  const selected = currentMode === m;
                  const fullLabel =
                    m === "rule" ? tr("routing.modeRule") : m === "global" ? tr("routing.modeGlobal") : tr("routing.modeDirect");
                  const shortLabel =
                    m === "rule"
                      ? tr("routing.modeRuleShort")
                      : m === "global"
                        ? tr("routing.modeGlobalShort")
                        : tr("routing.modeDirectShort");
                  return (
                    <InlineButton
                      key={m}
                      type="button"
                      disabled={routingDisabled}
                      aria-pressed={selected}
                      title={fullLabel}
                      onClick={() => void switchRoutingMode(m)}
                      className={[
                        "rounded-[4px] px-1.5 py-1 text-center font-medium transition-colors whitespace-nowrap truncate",
                        selected
                          ? "bg-primary text-primary-foreground"
                          : "text-muted-foreground hover:text-foreground",
                      ].join(" ")}
                    >
                      {shortLabel}
                    </InlineButton>
                  );
                })}
              </div>
            </div>

            {/* Group 3: Primary Connect / Disconnect CTA (strictly right-aligned across all viewports) */}
            <div className="flex shrink-0 flex-col items-end gap-1.5 self-end sm:ml-auto sm:items-stretch lg:ml-0">
              <span className="hidden text-[11px] font-medium text-muted-foreground sm:block">
                {tr("overview.heroColAction")}
              </span>
              <Button
                type="button"
                size="lg"
                variant={isProxyRunning ? "destructive" : "default"}
                disabled={busy}
                onClick={() => void toggleConnect()}
                className="h-9 min-w-[8.5rem] shrink-0 rounded-[6px] px-4"
              >
                <Power className="mr-2 h-4 w-4" aria-hidden="true" />
                {isProxyRunning ? tr("action.disconnect") : tr("action.connect")}
              </Button>
            </div>
          </div>
        </CardContent>

        {status?.last_error ? (
          <div className="border-t border-destructive/30 bg-destructive/10 px-6 py-3 text-xs text-destructive">
            {status.last_error}
          </div>
        ) : null}
      </Card>

      {/* Kill Switch / All-Node Outage Auto-Recovery Banner */}
      {status?.kill_switch_tripped || status?.outage_active ? (() => {
        const outagePolicyKey =
          status.outage_policy === "direct_fallback"
            ? "routing.outagePolicyDirectFallback"
            : status.outage_policy === "keep_retrying"
              ? "routing.outagePolicyKeepRetrying"
              : "routing.outagePolicyKillSwitch";
        const nextProbeLabel = (() => {
          if (!status.next_recovery_probe_at) return "--";
          const ts = Date.parse(status.next_recovery_probe_at);
          if (!Number.isFinite(ts)) return "--";
          const sec = Math.max(0, Math.ceil((ts - outageNowMs) / 1000));
          return sec <= 0 ? (locale === "zh-CN" ? "即将探测" : "now") : `${sec}s`;
        })();
        const isTripped = Boolean(status.kill_switch_tripped);
        return (
          <div
            role="alert"
            className={`flex items-start gap-3 rounded-[10px] border p-3.5 text-sm ${
              isTripped
                ? "border-destructive/40 bg-destructive/10 text-destructive"
                : "border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-200"
            }`}
          >
            {isTripped ? (
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            ) : (
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-500" aria-hidden="true" />
            )}
            <div className="space-y-0.5">
              <div className="font-semibold">
                {isTripped ? tr("overview.killSwitchTripped") : tr("overview.outageRecoveringTitle")}
              </div>
              {status.kill_switch_reason ? <div className="text-xs opacity-90">{status.kill_switch_reason}</div> : null}
              {status.outage_active ? (
                <div className="text-xs opacity-90">
                  {tr("overview.outageRecoveringDetail", {
                    policy: tr(outagePolicyKey),
                    attempt: status.recovery_attempt ?? 1,
                    next: nextProbeLabel,
                  })}
                </div>
              ) : null}
            </div>
          </div>
        );
      })() : null}

      {/* Skipped NaiveProxy warning */}
      {status?.skipped_naive && status.skipped_naive.length > 0 ? (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-[10px] border border-amber-500/40 bg-amber-500/10 p-3.5 text-sm text-foreground"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-500" aria-hidden="true" />
          <div className="space-y-1">
            <div className="font-medium">{tr("overview.naiveWarning")}</div>
            <div className="text-xs text-muted-foreground">{status.skipped_naive.join(", ")}</div>
          </div>
        </div>
      ) : null}

      {/* Quick Toggles Row: 3+2 balanced two-row layout on PC, 4-card grid on Android */}
      {(() => {
        const routerTProxyEnabled = Boolean(routerTProxyCfg?.enabled ?? status?.tproxy_enabled);
        const routerTProxyLiveActive = Boolean(routerTProxyStatus?.active);
        const hasBypassRange = Boolean(
          routerTProxyCfg?.bypass_start_ip?.trim() && routerTProxyCfg?.bypass_end_ip?.trim(),
        );
        const bypassRangeLabel = hasBypassRange
          ? `${routerTProxyCfg?.bypass_start_ip}–${routerTProxyCfg?.bypass_end_ip}`
          : "";

        const routerTProxyCard = (
          <Card
            className={`prism-surface h-full ${
              routerTProxyLiveActive
                ? "border-emerald-500/35"
                : routerTProxyEnabled
                  ? "border-amber-500/35"
                  : ""
            }`}
          >
            <CardHeader className="pb-3">
              <div className="flex items-center justify-between gap-3">
                <div className="flex min-w-0 items-center gap-2.5">
                  <Shield className="h-5 w-5 shrink-0 text-primary" aria-hidden="true" />
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span
                        className={`h-2 w-2 shrink-0 rounded-full ${
                          routerTProxyLiveActive
                            ? "bg-emerald-500 status-radar-dot"
                            : routerTProxyEnabled
                              ? "bg-amber-500 animate-pulse"
                              : "bg-muted-foreground/45"
                        }`}
                        aria-hidden="true"
                      />
                      <CardTitle className="text-sm font-semibold">
                        {routerTProxyStatus?.backend_type === "linux-desktop"
                          ? tr("overview.desktopTproxyTitle")
                          : tr("overview.tproxyTitle")}
                      </CardTitle>
                      <InlineButton
                        type="button"
                        onClick={() => navigateTo("settings", "settings-tproxy")}
                        className="text-[11px] font-medium text-primary hover:underline"
                      >
                        {tr("overview.tproxyConfigure")}
                      </InlineButton>
                    </div>
                    <CardDescription className="truncate text-xs tabular-nums">
                      {routerTProxyStatus?.backend_type === "linux-desktop"
                        ? routerTProxyLiveActive
                          ? tr("overview.desktopTproxyActiveDesc", {
                              mode: (routerTProxyCfg?.mode || routerTProxyStatus.mode || "tproxy").toUpperCase(),
                            })
                          : routerTProxyEnabled
                            ? tr("overview.tproxyWaitingDesc")
                            : tr("overview.desktopTproxyOffDesc")
                        : routerTProxyLiveActive
                          ? hasBypassRange
                            ? tr("overview.tproxyActiveDesc", { range: bypassRangeLabel })
                            : tr("overview.tproxyActiveAllDesc")
                          : routerTProxyEnabled
                            ? tr("overview.tproxyWaitingDesc")
                            : tr("overview.tproxyOffDesc")}
                    </CardDescription>
                  </div>
                </div>
                <Switch
                  aria-label={tr("overview.tproxyTitle")}
                  checked={routerTProxyEnabled}
                  disabled={busy || routerTProxyBusy}
                  onCheckedChange={(checked) => void handleToggleRouterTProxy(checked)}
                />
              </div>
            </CardHeader>
            {routerTProxyStatus ? (
              <CardContent className="space-y-2 pt-0 text-[10px]">
                {/* Direct 4-Engine Segmented Switcher (TPROXY / TUN system / gVisor / mixed) */}
                {(() => {
                  const activeMode = (
                    routerTProxyCfg?.mode ||
                    routerTProxyStatus.mode ||
                    status?.tproxy_mode ||
                    "tproxy"
                  ).toLowerCase() as RouterTransparentMode;
                  const tunDevReady = routerTProxyStatus.has_tun_device !== false;
                  const gvisorReady = routerTProxyStatus.has_gvisor !== false;
                  const engineOpts: Array<{
                    id: RouterTransparentMode;
                    label: string;
                    disabled: boolean;
                    hint: string;
                  }> = [
                    {
                      id: "tproxy",
                      label: "TPROXY",
                      disabled: false,
                      hint: tr("settings.tproxyCardTproxyDesc"),
                    },
                    {
                      id: "tun-system",
                      label: "system",
                      disabled: !tunDevReady,
                      hint: !tunDevReady
                        ? tr("settings.tproxyTunDeviceUnavailable")
                        : tr("settings.tproxyCardSystemDesc"),
                    },
                    {
                      id: "tun-gvisor",
                      label: "gVisor",
                      disabled: !tunDevReady || !gvisorReady,
                      hint: !tunDevReady
                        ? tr("settings.tproxyTunDeviceUnavailable")
                        : !gvisorReady
                          ? tr("settings.tproxyGvisorUnavailable")
                          : tr("settings.tproxyCardGvisorDesc"),
                    },
                    {
                      id: "tun-mixed",
                      label: "mixed",
                      disabled: !tunDevReady || !gvisorReady,
                      hint: !tunDevReady
                        ? tr("settings.tproxyTunDeviceUnavailable")
                        : !gvisorReady
                          ? tr("settings.tproxyGvisorUnavailable")
                          : tr("settings.tproxyCardMixedDesc"),
                    },
                  ];
                  return (
                    <div
                      role="radiogroup"
                      aria-label={tr("settings.tproxyModeLabel")}
                      className="grid grid-cols-4 gap-0.5 rounded-[7px] border border-border bg-muted/40 p-0.5"
                    >
                      {engineOpts.map((opt) => {
                        const selected = activeMode === opt.id;
                        return (
                          <InlineButton
                            key={opt.id}
                            type="button"
                            role="radio"
                            aria-checked={selected}
                            disabled={busy || routerTProxyBusy || opt.disabled}
                            title={opt.hint}
                            onClick={() => void handleSwitchRouterMode(opt.id)}
                            className={[
                              "min-h-6 truncate rounded-[5px] px-1 py-0.5 text-center font-mono text-[11px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-40",
                              selected
                                ? "bg-primary text-primary-foreground shadow-xs"
                                : "text-muted-foreground hover:bg-background/70 hover:text-foreground",
                            ].join(" ")}
                          >
                            {opt.label}
                          </InlineButton>
                        );
                      })}
                    </div>
                  );
                })()}

                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="badge-radius border border-border bg-muted/40 px-1.5 py-0.5 font-mono text-muted-foreground">
                    {(() => {
                      const m = (routerTProxyCfg?.mode || routerTProxyStatus.mode || status?.tproxy_mode || "tproxy").toLowerCase();
                      if (m.startsWith("tun-")) {
                        return `prismray0 ${routerTProxyStatus.tun_ready ? "UP" : "--"}`;
                      }
                      const pfx = routerTProxyStatus.backend_type === "linux-desktop" ? "nft :" : ":";
                      return `${pfx}${routerTProxyCfg?.tproxy_port || status?.tproxy_port || 12345}`;
                    })()}
                  </span>
                  {(routerTProxyStatus.backend_type !== "linux-desktop" || routerTProxyCfg?.lan_relay_enabled) &&
                  routerTProxyCfg?.dns_enabled !== false ? (
                    <span className="badge-radius border border-border bg-muted/40 px-1.5 py-0.5 font-mono text-muted-foreground">
                      DNS :{routerTProxyCfg?.dns_port || 1053}
                    </span>
                  ) : null}
                  {routerTProxyStatus.lan_relay_active || status?.lan_relay_active ? (
                    <span className="badge-radius border border-emerald-500/35 bg-emerald-500/10 px-1.5 py-0.5 font-medium text-emerald-700 dark:text-emerald-300">
                      {tr("settings.tproxyStatusLanRelay")}
                    </span>
                  ) : null}
                  {status?.default_interface_fallback ? (
                    <InlineButton
                      type="button"
                      onClick={() => navigateTo("settings", "settings-tproxy")}
                      className="badge-radius border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 font-mono font-medium text-amber-700 hover:bg-amber-500/20 dark:text-amber-300"
                    >
                      NIC {status.effective_default_interface || "auto"} · {tr("overview.nicFallbackBadge")}
                    </InlineButton>
                  ) : status?.effective_default_interface || status?.default_interface ? (
                    <InlineButton
                      type="button"
                      onClick={() => navigateTo("settings", "settings-tproxy")}
                      className={`badge-radius border px-1.5 py-0.5 font-mono ${
                        status.default_interface_auto_pinned
                          ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-700 hover:bg-emerald-500/20 dark:text-emerald-300"
                          : "border-border bg-muted/40 text-muted-foreground hover:bg-muted"
                      }`}
                    >
                      NIC {status.effective_default_interface || status.default_interface}
                      {status.default_interface_auto_pinned ? " · Auto" : ""}
                    </InlineButton>
                  ) : status?.multi_nic_detected ? (
                    <InlineButton
                      type="button"
                      onClick={() => navigateTo("settings", "settings-tproxy")}
                      className="badge-radius border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 font-medium text-amber-700 hover:bg-amber-500/20 dark:text-amber-300"
                    >
                      {tr("overview.multiNicBadge")} ({status.primary_default_interface || "auto"})
                    </InlineButton>
                  ) : null}
                  {routerTProxyStatus.hwnat_present ? (
                    <span
                      className={`badge-radius border px-1.5 py-0.5 font-medium ${
                        routerTProxyStatus.hwnat_enabled
                          ? "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300"
                          : "border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                      }`}
                    >
                      {routerTProxyStatus.hwnat_enabled
                        ? tr("overview.tproxyHwnatOnBadge")
                        : tr("overview.tproxyHwnatOffBadge")}
                    </span>
                  ) : null}
                </div>
                {routerTProxyStatus.backend_type === "linux-desktop" && !routerTProxyStatus.privilege_ready ? (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={authorizing}
                    onClick={() => void handleAuthorizeTun()}
                  >
                    <ShieldCheck className="mr-2 h-4 w-4" aria-hidden="true" />
                    {tr("overview.authorizeTun")}
                  </Button>
                ) : null}
              </CardContent>
            ) : null}
          </Card>
        );

        const tunCard = (
          <Card className={`prism-surface h-full ${tunUnsupported ? "opacity-80" : ""}`}>
            <CardHeader className="pb-3">
              <div className="flex items-center justify-between gap-3">
                <div className="flex min-w-0 items-center gap-2.5">
                  <Shield className={`h-5 w-5 shrink-0 ${tunUnsupported ? "text-muted-foreground" : "text-primary"}`} aria-hidden="true" />
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5">
                      <CardTitle className="text-sm font-semibold">{tr("overview.tunVpn")}</CardTitle>
                      {tunUnsupported ? (
                        <span className="badge-radius border border-border bg-muted px-1.5 py-0.5 text-[10px] font-medium text-muted-foreground">
                          {tr("overview.featureUnsupported")}
                        </span>
                      ) : null}
                    </div>
                    <CardDescription className="text-xs">
                      {isAndroid
                        ? "Android VpnService · Full TUN"
                        : tunState?.privilege?.os === "darwin"
                          ? `macOS utun · ${tunState?.stack || "mixed"}`
                          : `prismray0 · ${tunState?.stack || "mixed"}`}
                    </CardDescription>
                  </div>
                </div>
                <Switch
                  aria-label={tr("overview.tunVpn")}
                  checked={tunUnsupported ? false : isTunActive}
                  disabled={busy || tunUnsupported}
                  onCheckedChange={(checked) => handleToggleTunWithPrivilege(checked)}
                />
              </div>
            </CardHeader>
            {tunUnsupported ? (
              <CardContent className="pt-0">
                <p className="text-[11px] leading-snug text-amber-700 dark:text-amber-300">
                  {tunUnsupportedReason || tr("overview.featureUnsupported")}
                </p>
              </CardContent>
            ) : !isAndroid ? (
              <CardContent className="space-y-2 pt-0">
                <div
                  role="radiogroup"
                  aria-label="TUN stack"
                  className="grid grid-cols-3 gap-0.5 rounded-[7px] border border-border bg-muted/40 p-0.5"
                >
                  {(["system", "gvisor", "mixed"] as const).map((stk) => {
                    const selected = (tunState?.stack || "mixed") === stk;
                    return (
                      <InlineButton
                        key={stk}
                        type="button"
                        role="radio"
                        aria-checked={selected}
                        disabled={busy || tunStackBusy}
                        onClick={() => void handleSwitchDesktopTunStack(stk)}
                        className={[
                          "min-h-6 truncate rounded-[5px] px-1 py-0.5 text-center font-mono text-[11px] font-medium transition-colors disabled:opacity-40",
                          selected
                            ? "bg-primary text-primary-foreground shadow-xs"
                            : "text-muted-foreground hover:bg-background/70 hover:text-foreground",
                        ].join(" ")}
                      >
                        {stk === "gvisor" ? "gVisor" : stk}
                      </InlineButton>
                    );
                  })}
                </div>
                {tunState?.privilege?.os === "darwin" && !tunState.privilege.ready_without_password ? (
                  <div className="flex flex-wrap items-center gap-2">
                    {tunState.sudo_cached ? (
                      <span className="inline-flex items-center gap-1 badge-radius border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
                        <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                        {tr("overview.sudoCachedBadge")}
                      </span>
                    ) : (
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={authorizing}
                        onClick={() => {
                          setPendingTunEnableAfterSudo(false);
                          setSudoModalOpen(true);
                        }}
                      >
                        <KeyRound className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                        {tr("overview.authorizeSudoMac")}
                      </Button>
                    )}
                    {tunState.privilege.can_pkexec ? (
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        disabled={authorizing}
                        onClick={() => void handleAuthorizeTun()}
                      >
                        <ShieldAlert className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                        {tr("overview.revokeLegacySetuid")}
                      </Button>
                    ) : null}
                  </div>
                ) : tunState?.privilege?.os === "linux" &&
                  !tunState.privilege.ready_without_password &&
                  !tunState.sudo_cached ? (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={authorizing}
                    onClick={() => void handleAuthorizeTun()}
                  >
                    <ShieldCheck className="mr-2 h-4 w-4" aria-hidden="true" />
                    {tr("overview.authorizeTun")}
                  </Button>
                ) : null}
                {status?.default_interface_fallback ||
                status?.effective_default_interface ||
                status?.multi_nic_detected ? (
                  <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                    {status?.default_interface_fallback ? (
                      <InlineButton
                        type="button"
                        onClick={() => navigateTo("settings", "settings-security")}
                        className="badge-radius border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 font-mono font-medium text-amber-700 hover:bg-amber-500/20 dark:text-amber-300"
                      >
                        NIC {status.effective_default_interface || "auto"} · {tr("overview.nicFallbackBadge")}
                      </InlineButton>
                    ) : status?.effective_default_interface ? (
                      <InlineButton
                        type="button"
                        onClick={() => navigateTo("settings", "settings-security")}
                        className={`badge-radius border px-1.5 py-0.5 font-mono ${
                          status.default_interface_auto_pinned
                            ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-700 hover:bg-emerald-500/20 dark:text-emerald-300"
                            : "border-border bg-muted/40 text-muted-foreground hover:bg-muted"
                        }`}
                      >
                        NIC {status.effective_default_interface}
                        {status.default_interface_auto_pinned ? " · Auto" : ""}
                      </InlineButton>
                    ) : (
                      <InlineButton
                        type="button"
                        onClick={() => navigateTo("settings", "settings-security")}
                        className="badge-radius border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 font-medium text-amber-700 hover:bg-amber-500/20 dark:text-amber-300"
                      >
                        {tr("overview.multiNicBadge")} ({status?.primary_default_interface || "auto"})
                      </InlineButton>
                    )}
                  </div>
                ) : null}
                {tunState?.privilege?.os === "darwin" ? (
                  <p className="text-[11px] leading-snug text-muted-foreground">
                    {tr("overview.macosUtunHint")}
                  </p>
                ) : tunState?.privilege?.os === "windows" && !tunState.privilege.ready_without_password ? (
                  <p className="text-[11px] leading-snug text-amber-600 dark:text-amber-400">
                    {tr("overview.windowsAdminTunHint")}
                  </p>
                ) : null}
              </CardContent>
            ) : null}
          </Card>
        );

        const mixedListenDisplay =
          status?.mixed_listen && status.mixed_listen !== "127.0.0.1"
            ? formatHostPort(status.mixed_listen, status?.mixed_port || 10808)
            : `${tr("overview.mixedPort")}: ${status?.mixed_port || 10808}`;

        const sysProxyCard = (
          <Card className={`prism-surface h-full ${sysProxyUnsupported ? "opacity-80" : ""}`}>
            <CardHeader className="pb-3">
              <div className="flex items-center justify-between gap-3">
                <div className="flex min-w-0 items-center gap-2.5">
                  <Globe className={`h-5 w-5 shrink-0 ${sysProxyUnsupported ? "text-muted-foreground" : "text-primary"}`} aria-hidden="true" />
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5">
                      <CardTitle className="text-sm font-semibold">{tr("overview.systemProxy")}</CardTitle>
                      {sysProxyUnsupported ? (
                        <span className="badge-radius border border-border bg-muted px-1.5 py-0.5 text-[10px] font-medium text-muted-foreground">
                          {tr("overview.featureUnsupported")}
                        </span>
                      ) : null}
                    </div>
                    <CardDescription className="text-xs tabular-nums">
                      {mixedListenDisplay}
                    </CardDescription>
                  </div>
                </div>
                <Switch
                  aria-label={tr("overview.systemProxy")}
                  checked={sysProxyUnsupported ? false : systemProxyEnabled}
                  disabled={busy || sysProxyUnsupported}
                  onCheckedChange={(checked) => void toggleSystemProxy(checked)}
                />
              </div>
            </CardHeader>
            {sysProxyUnsupported ? (
              <CardContent className="pt-0">
                <p className="text-[11px] leading-snug text-amber-700 dark:text-amber-300">
                  {sysProxyUnsupportedReason || tr("overview.featureUnsupported")}
                </p>
              </CardContent>
            ) : isTunActive && systemProxyEnabled ? (
              <CardContent className="pt-0">
                <p className="text-[11px] leading-snug text-muted-foreground">
                  {tr("overview.tunAndSysProxyHint")}
                </p>
              </CardContent>
            ) : null}
          </Card>
        );

        const outagePolicyDesc =
          currentOutagePolicy === "keep_retrying"
            ? tr("overview.outageDescKeepRetrying")
            : currentOutagePolicy === "direct_fallback"
              ? tr("overview.outageDescDirectFallback")
              : tr("overview.outageDescKillSwitch");

        const killSwitchCard = (
          <Card
            className={`prism-surface h-full ${
              status?.kill_switch_tripped
                ? "border-destructive/50"
                : status?.outage_active
                  ? "border-amber-500/45"
                  : ""
            }`}
          >
            <CardHeader className="space-y-2.5 pb-3">
              <div className="flex items-center justify-between gap-3">
                <div className="flex min-w-0 items-center gap-2.5">
                  <ShieldAlert
                    className={`h-5 w-5 shrink-0 ${
                      status?.kill_switch_tripped
                        ? "text-destructive"
                        : status?.outage_active
                          ? "text-amber-500"
                          : "text-primary"
                    }`}
                    aria-hidden="true"
                  />
                  <CardTitle className="truncate text-sm font-semibold">{tr("overview.killSwitch")}</CardTitle>
                </div>
                <div className="w-44 shrink-0">
                  <Select
                    aria-label={tr("overview.killSwitch")}
                    size="sm"
                    value={currentOutagePolicy}
                    disabled={routingDisabled}
                    onChange={(e) =>
                      void handleChangeOutagePolicy(
                        e.target.value as "kill_switch" | "keep_retrying" | "direct_fallback",
                      )
                    }
                  >
                    <option value="kill_switch">{tr("routing.outagePolicyKillSwitch")}</option>
                    <option value="keep_retrying">{tr("routing.outagePolicyKeepRetrying")}</option>
                    <option value="direct_fallback">{tr("routing.outagePolicyDirectFallback")}</option>
                  </Select>
                </div>
              </div>
              {currentOutagePolicy === "direct_fallback" ? (
                <div className="flex items-start gap-2 rounded-[8px] border border-destructive/30 bg-destructive/10 px-2.5 py-1.5 text-[11px] leading-snug text-destructive">
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>{tr("routing.outageDirectWarning")}</span>
                </div>
              ) : (
                <CardDescription className="text-xs">{outagePolicyDesc}</CardDescription>
              )}
            </CardHeader>
          </Card>
        );

        const webrtcCard = (
          <Card className="prism-surface h-full">
            <CardHeader className="space-y-2.5 pb-3">
              <div className="flex items-center justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <ShieldBan className="h-5 w-5 shrink-0 text-primary" aria-hidden="true" />
                  <CardTitle className="text-sm font-semibold">{tr("overview.webrtcTitle")}</CardTitle>
                </div>
                <div className="w-44 shrink-0">
                  <Select
                    aria-label={tr("overview.webrtcTitle")}
                    size="sm"
                    value={currentWebRTC}
                    disabled={routingDisabled}
                    onChange={(e) => void updateRoutingPatch({ webrtc_mode: e.target.value as "block" | "proxy" | "direct" }, tr("overview.webrtcUpdated"))}
                  >
                    <option value="block">{tr("overview.webrtcBlock")}</option>
                    <option value="proxy">{tr("overview.webrtcProxy")}</option>
                    <option value="direct">{tr("overview.webrtcDirect")}</option>
                  </Select>
                </div>
              </div>
              {!isAndroid && !isTunActive && !routerTProxyLiveActive ? (
                <div className="flex items-start gap-2 rounded-[8px] border border-amber-500/25 bg-amber-500/8 px-2.5 py-1.5 text-[11px] leading-snug text-amber-700 dark:text-amber-300">
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>{tr("overview.webrtcNonTunCaveat")}</span>
                </div>
              ) : (
                <CardDescription className="text-xs">{tr("routing.webrtcDesc")}</CardDescription>
              )}
            </CardHeader>
          </Card>
        );

        const tailscaleCard = (
          <Card className={`prism-surface h-full ${tailscaleUnsupported ? "opacity-80" : tsStatus?.state === "error" ? "border-destructive/50" : tsStatus?.state === "connected" ? "border-emerald-500/35" : ""}`}>
            <CardHeader className="pb-3">
              <div className="flex items-center justify-between gap-3">
                <div className="flex min-w-0 items-center gap-2.5">
                  <Network className={`h-5 w-5 shrink-0 ${tailscaleUnsupported ? "text-muted-foreground" : "text-primary"}`} aria-hidden="true" />
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className={`h-2 w-2 shrink-0 rounded-full ${tailscaleUnsupported ? "bg-muted-foreground/40" : tsDotClass}`} aria-hidden="true" />
                      <CardTitle className="text-sm font-semibold">{tr("overview.tailscaleTitle")}</CardTitle>
                      {tailscaleUnsupported ? (
                        <span className="badge-radius border border-border bg-muted px-1.5 py-0.5 text-[10px] font-medium text-muted-foreground">
                          {tr("overview.featureUnsupported")}
                        </span>
                      ) : (
                        <InlineButton
                          type="button"
                          onClick={() => navigateTo("routing", "routing-tailscale")}
                          className="text-[11px] font-medium text-primary hover:underline"
                        >
                          {tr("overview.tailscaleConfigure")}
                        </InlineButton>
                      )}
                    </div>
                    <CardDescription
                      className={`truncate text-xs ${tailscaleUnsupported ? "" : tsStatus?.state === "error" ? "cursor-pointer text-destructive" : tsStatus?.state === "needs_auth" ? "cursor-pointer text-amber-600 dark:text-amber-400" : tsStatus?.ipv4 ? "font-mono" : ""}`}
                      onClick={
                        !tailscaleUnsupported && (tsStatus?.state === "error" || tsStatus?.state === "needs_auth")
                          ? () => navigateTo("routing", "routing-tailscale")
                          : undefined
                      }
                    >
                      {tailscaleUnsupported
                        ? tr("overview.tailscaleOff")
                        : !effectiveTsEnabled && sysTailscale?.detected && routing?.bypass_system_tailscale !== false
                          ? tr("overview.systemTailscaleBypassed", { iface: sysTailscale.interface || "tailscale0" })
                          : tsSummaryText}
                    </CardDescription>
                  </div>
                </div>
                <Switch
                  aria-label={tr("overview.tailscaleTitle")}
                  checked={tailscaleUnsupported ? false : effectiveTsEnabled}
                  disabled={busy || tsBusy || tailscaleUnsupported}
                  onCheckedChange={(checked) => void handleToggleTailscale(checked)}
                />
              </div>
            </CardHeader>
            {tailscaleUnsupported ? (
              <CardContent className="pt-0">
                <p className="text-[11px] leading-snug text-amber-700 dark:text-amber-300">
                  {tailscaleUnsupportedReason || tr("overview.featureUnsupported")}
                </p>
              </CardContent>
            ) : null}
          </Card>
        );

        const quickTogglesGrid = isAndroid ? (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-4">
            {tunCard}
            {killSwitchCard}
            {webrtcCard}
            {tailscaleCard}
          </div>
        ) : (
          <div className="space-y-4">
            <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
              {routerTProxySupported ? routerTProxyCard : tunCard}
              {sysProxyCard}
              {killSwitchCard}
            </div>
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              {webrtcCard}
              {tailscaleCard}
            </div>
          </div>
        );

        return (
          <div>
            {quickTogglesGrid}

            {/* Tailscale Network Devices Card: pre-rendered via cached enabled state & default-collapsed compact bar */}
            <div
              className="prism-collapsible"
              data-open={effectiveTsEnabled ? "true" : "false"}
              aria-hidden={!effectiveTsEnabled}
              inert={!effectiveTsEnabled}
            >
              <div className="prism-collapsible-inner">
                <div className="pt-6">
                  <Card className="overflow-hidden">
                    <CardHeader className="px-4 py-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                          <CardTitle className="text-sm font-semibold sm:text-base">
                            <InlineButton
                              type="button"
                              aria-expanded={tsPeersExpanded}
                              onClick={toggleTsPeersExpanded}
                              className="inline-flex items-center gap-2 text-left transition-colors hover:text-primary"
                            >
                              <Network className="h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
                              <span>{tr("overview.tailscalePeersTitle")}</span>
                            </InlineButton>
                          </CardTitle>
                          {(tsStatus?.peers_total ?? 0) > 0 ? (
                            <span className="badge-radius inline-flex items-center gap-1.5 border border-border bg-muted px-2 py-0.5 text-[11px] font-medium text-muted-foreground tabular-nums">
                              <span className={`h-1.5 w-1.5 rounded-full ${tsDotClass}`} aria-hidden="true" />
                              {tr("overview.tailscalePeersCount", {
                                online: tsStatus?.peers_online ?? 0,
                                total: tsStatus?.peers_total ?? 0,
                              })}
                            </span>
                          ) : !tsStatus ? (
                            <span className="badge-radius inline-flex items-center gap-1.5 border border-border bg-muted/60 px-2 py-0.5 text-[11px] font-medium text-muted-foreground">
                              <span className={`h-1.5 w-1.5 rounded-full ${tsDotClass}`} aria-hidden="true" />
                              {tr("overview.tailscalePeersLoading")}
                            </span>
                          ) : (
                            <span className="inline-flex items-center" aria-hidden="true">
                              <span className={`h-2 w-2 rounded-full ${tsDotClass}`} />
                            </span>
                          )}
                          {tsStatus?.ipv4 ? (
                            <InlineButton
                              type="button"
                              onClick={() => void copyText(tsStatus.ipv4 || "")}
                              title={tr("toast.clickToCopy")}
                              className="badge-radius inline-flex max-w-full min-w-0 items-center gap-1 border border-primary/25 bg-primary/5 px-2 py-0.5 font-mono text-[11px] text-foreground transition-colors hover:border-primary/50 hover:text-primary"
                            >
                              <span className="truncate font-medium">{tsStatus.ipv4}</span>
                              <Copy className="h-3 w-3 shrink-0 opacity-60" aria-hidden="true" />
                            </InlineButton>
                          ) : null}
                        </div>
                        <div className="flex shrink-0 items-center gap-1">
                          <Button
                            type="button"
                            variant="ghost"
                            size="sm"
                            className="h-7 px-2 text-xs"
                            disabled={tsRefreshing}
                            onClick={() => void refreshTailscaleNow()}
                            aria-label={tr("action.refresh")}
                          >
                            <RefreshCw className={`h-3.5 w-3.5 ${tsRefreshing ? "animate-spin" : ""}`} aria-hidden="true" />
                          </Button>
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            className="h-7 px-2.5 text-xs"
                            onClick={() => navigateTo("routing", "routing-tailscale")}
                          >
                            {tr("overview.tailscaleConfigure")}
                          </Button>
                          <Button
                            type="button"
                            variant="ghost"
                            size="sm"
                            className="h-7 w-7 p-0 text-muted-foreground hover:text-foreground"
                            aria-expanded={tsPeersExpanded}
                            aria-label={
                              tsPeersExpanded
                                ? tr("overview.tailscalePeersCollapse")
                                : tr("overview.tailscalePeersExpand")
                            }
                            onClick={toggleTsPeersExpanded}
                          >
                            <ChevronDown
                              className={`prism-collapsible-chevron h-4 w-4 ${tsPeersExpanded ? "rotate-180" : ""}`}
                              aria-hidden="true"
                            />
                          </Button>
                        </div>
                      </div>
                    </CardHeader>

                    <div
                      className="prism-collapsible"
                      data-open={tsPeersExpanded ? "true" : "false"}
                      aria-hidden={!tsPeersExpanded}
                      inert={!tsPeersExpanded}
                    >
                      <div className="prism-collapsible-inner">
                        <CardContent className="space-y-3 border-t border-border/60 pt-3 pb-4">
                          {tsStatus?.ipv4 || tsStatus?.dns_name ? (
                            <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 overflow-hidden rounded-[8px] border border-primary/25 bg-primary/5 px-2.5 py-2 text-xs">
                              <span className="badge-radius inline-flex shrink-0 items-center gap-1.5 border border-primary/30 bg-primary/15 px-1.5 py-0.5 text-[10px] font-semibold text-primary">
                                <span className={`h-1.5 w-1.5 rounded-full ${tsDotClass}`} aria-hidden="true" />
                                {tr("overview.tailscalePeerSelf")}
                              </span>
                              {tsStatus.hostname ? (
                                <span className="min-w-0 truncate font-medium text-foreground">{tsStatus.hostname}</span>
                              ) : null}
                              {tsStatus.ipv4 ? (
                                <InlineButton
                                  type="button"
                                  onClick={() => void copyText(tsStatus.ipv4 || "")}
                                  title={tr("toast.clickToCopy")}
                                  className="inline-flex max-w-full min-w-0 items-center gap-1 font-mono text-foreground hover:text-primary"
                                >
                                  <strong className="truncate">{tsStatus.ipv4}</strong>
                                  <Copy className="h-3 w-3 shrink-0 opacity-60" aria-hidden="true" />
                                </InlineButton>
                              ) : null}
                              {tsStatus.dns_name ? (
                                <InlineButton
                                  type="button"
                                  onClick={() => void copyText(tsStatus.dns_name || "")}
                                  title={`${tsStatus.dns_name} (${tr("toast.clickToCopy")})`}
                                  className="flex max-w-full min-w-0 items-center gap-1 overflow-hidden font-mono text-muted-foreground hover:text-primary"
                                >
                                  <span className="min-w-0 flex-1 truncate text-left">{tsStatus.dns_name}</span>
                                  <Copy className="h-3 w-3 shrink-0 opacity-60" aria-hidden="true" />
                                </InlineButton>
                              ) : null}
                            </div>
                          ) : null}

                          <input
                            ref={taildropInputRef}
                            type="file"
                            className="hidden"
                            onChange={(e) => void handlePeerTaildropFileSelected(e.target.files?.[0])}
                          />
                          {tsStatus?.peers && tsStatus.peers.length > 0 ? (
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {tsStatus.peers.map((peer, idx) => {
                  const ip = peer.ipv4 || peer.tailscale_ips?.[0] || "";
                  const name = peer.hostname || peer.dns_name || ip || `Peer #${idx + 1}`;
                  return (
                    <div
                      key={peer.stable_id || ip || `${name}-${idx}`}
                      className={[
                        "flex min-w-0 items-center justify-between gap-2 rounded-[8px] border px-3 py-2 text-xs transition-colors",
                        peer.online
                          ? "border-emerald-500/30 bg-emerald-500/5"
                          : "border-border/70 bg-muted/20 opacity-80",
                      ].join(" ")}
                    >
                      <div className="min-w-0 flex-1 space-y-0.5">
                        <div className="flex min-w-0 items-center gap-1.5">
                          <span
                            className={`h-2 w-2 shrink-0 rounded-full ${peer.online ? "bg-emerald-500" : "bg-muted-foreground/50"}`}
                            aria-hidden="true"
                          />
                          <span className="min-w-0 truncate font-semibold text-foreground" title={peer.dns_name || name}>
                            {name}
                          </span>
                          {peer.os ? (
                            <span className="shrink-0 rounded bg-muted px-1 py-0.5 text-[10px] text-muted-foreground">
                              {peer.os}
                            </span>
                          ) : null}
                          {peer.exit_node ? (
                            <span className="shrink-0 rounded border border-primary/30 bg-primary/10 px-1 py-0.5 text-[10px] font-medium text-primary">
                              {tr("overview.tailscalePeerExitNode")}
                            </span>
                          ) : null}
                        </div>
                        <div className="flex min-w-0 items-center justify-between gap-2 text-[11px] text-muted-foreground">
                          <div className="flex min-w-0 items-center gap-2">
                            <span className={peer.online ? "font-medium text-emerald-600 dark:text-emerald-400" : ""}>
                              {peer.online ? tr("overview.tailscalePeerOnline") : tr("overview.tailscalePeerOffline")}
                            </span>
                            {ip ? (
                              <InlineButton
                                type="button"
                                onClick={() => void copyText(ip)}
                                title={tr("toast.clickToCopy")}
                                className="inline-flex max-w-full min-w-0 items-center gap-1 font-mono text-foreground/90 hover:text-primary"
                              >
                                <span className="truncate">{ip}</span>
                                <Copy className="h-3 w-3 shrink-0 opacity-60" aria-hidden="true" />
                              </InlineButton>
                            ) : null}
                          </div>
                          <div className="flex shrink-0 items-center gap-1">
                            {peer.online && ip && tsStatus?.control_available ? (
                              <InlineButton
                                type="button"
                                disabled={peerPings[ip]?.busy}
                                onClick={() => void handlePingTailscalePeer(ip)}
                                className="shrink-0 rounded border border-border bg-background/80 px-1.5 py-0.5 text-[10px] font-medium text-foreground hover:border-primary/50 hover:text-primary disabled:opacity-50"
                              >
                                {peerPings[ip]?.busy ? "…" : tr("tailscale.pingBtn")}
                              </InlineButton>
                            ) : null}
                            {peer.stable_id && (peer.exit_node_option || peer.exit_node) && tsStatus?.control_available ? (
                              <InlineButton
                                type="button"
                                disabled={exitNodeBusyId === peer.stable_id}
                                onClick={() => void handleQuickTogglePeerExitNode(peer)}
                                className={[
                                  "shrink-0 rounded border px-1.5 py-0.5 text-[10px] font-medium transition-colors disabled:opacity-50",
                                  peer.exit_node
                                    ? "border-primary/50 bg-primary/15 text-primary hover:bg-primary/25"
                                    : "border-border bg-background/80 text-foreground hover:border-primary/50 hover:text-primary",
                                ].join(" ")}
                              >
                                {exitNodeBusyId === peer.stable_id
                                  ? "…"
                                  : peer.exit_node
                                    ? tr("tailscale.clearExitNodeShort")
                                    : tr("tailscale.useExitNodeShort")}
                              </InlineButton>
                            ) : null}
                            {peer.online && peer.stable_id && tsStatus?.can_share_files && tsStatus?.control_available ? (
                              <InlineButton
                                type="button"
                                disabled={taildropBusyId === peer.stable_id}
                                onClick={() => handleOpenPeerTaildrop(peer.stable_id!)}
                                title={tr("tailscale.taildropSend")}
                                className="inline-flex shrink-0 items-center gap-0.5 rounded border border-border bg-background/80 px-1.5 py-0.5 text-[10px] font-medium text-foreground hover:border-primary/50 hover:text-primary disabled:opacity-50"
                              >
                                <Send className="h-2.5 w-2.5" aria-hidden="true" />
                                {taildropBusyId === peer.stable_id ? "…" : tr("tailscale.sendShort")}
                              </InlineButton>
                            ) : null}
                          </div>
                        </div>
                        {ip && peerPings[ip] && !peerPings[ip].busy ? (
                          <div className="pt-0.5 text-[10px] mono-num">
                            {peerPings[ip].err ? (
                              <span className="text-destructive">{peerPings[ip].err}</span>
                            ) : peerPings[ip].result ? (
                              <span
                                className={
                                  peerPings[ip].result.is_direct
                                    ? "text-emerald-600 dark:text-emerald-400"
                                    : "text-amber-600 dark:text-amber-400"
                                }
                              >
                                {Math.round(peerPings[ip].result.avg_ms || peerPings[ip].result.latency_ms)} ms ·{" "}
                                {peerPings[ip].result.is_direct
                                  ? tr("tailscale.pingDirect")
                                  : `${tr("tailscale.pingDerp")}${
                                      peerPings[ip].result.derp_region_code
                                        ? `(${peerPings[ip].result.derp_region_code})`
                                        : ""
                                    }`}
                              </span>
                            ) : null}
                          </div>
                        ) : null}
                      </div>
                    </div>
                  );
                })}
              </div>
            ) : (
              <p className="text-xs text-muted-foreground">
                {tsStatus?.source === "log" && tsStatus.state === "connected"
                  ? tr("overview.tailscalePeersDesktopNote")
                  : tr("overview.tailscalePeersEmpty")}
              </p>
            )}
                        </CardContent>
                      </div>
                    </div>
                  </Card>
                </div>
              </div>
            </div>
          </div>
        );
      })()}

      {/* Live Traffic + History Chart */}
      <OverviewTrafficCard isActive={isActive} tr={tr} notify={notify} />

      {/* Primary Exit & Multi-Inbound Mapping Matrix */}
      {(() => {
        const defaultMixedEndpoint = formatHostPort(status?.mixed_listen, status?.mixed_port || 10808);
        const routerMode = (status?.tproxy_mode || routerTProxyCfg?.mode || "tproxy").toLowerCase();
        const defaultInboundProtocolLabel = status?.tproxy_enabled
          ? routerMode === "tun-gvisor"
            ? `TUN (gVisor) / mixed · ${defaultMixedEndpoint}`
            : routerMode === "tun-system"
              ? `TUN (system) / mixed · ${defaultMixedEndpoint}`
              : routerMode === "tun-mixed"
                ? `TUN (mixed) / mixed · ${defaultMixedEndpoint}`
                : `TPROXY :${status.tproxy_port || 12345} / mixed · ${defaultMixedEndpoint}`
          : isTunActive || isAndroid
            ? `TUN / mixed · ${defaultMixedEndpoint}`
            : `mixed · ${defaultMixedEndpoint}`;
        return (
      <Card>
        <CardHeader className="flex flex-col gap-2 pb-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <Network className="h-5 w-5 text-primary" aria-hidden="true" />
              {tr("overview.inboundMatrix")}
            </CardTitle>
            <CardDescription className="text-xs">{tr("overview.inboundMatrixDesc")}</CardDescription>
          </div>
          <Button type="button" variant="outline" size="sm" onClick={() => navigateTo("settings", "settings-listeners")}>
            <SlidersHorizontal className="mr-1.5 h-4 w-4" aria-hidden="true" />
            {tr("overview.manageInbounds")}
          </Button>
        </CardHeader>
        <CardContent>
          {/* Mobile Key-Value Stacked Cards (<768px) */}
          <div className="space-y-2.5 md:hidden">
            <div className="space-y-2 rounded-[10px] border border-primary/25 bg-accent/25 p-3 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-foreground">{tr("overview.defaultExit")}</span>
                <span
                  className={[
                    "shrink-0 whitespace-nowrap badge-radius border px-2 py-0.5 text-[11px] font-medium mono-num",
                    isProxyRunning
                      ? "border-primary/30 bg-primary/15 text-primary"
                      : "border-border bg-muted text-muted-foreground",
                  ].join(" ")}
                >
                  {isProxyRunning ? tr("status.running") : tr("status.stopped")}
                </span>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 border-t border-border/60 pt-2">
                <span className="shrink-0 text-muted-foreground">{tr("overview.portProtocol")}</span>
                <span className="mono-num text-right text-foreground break-all">
                  {defaultInboundProtocolLabel}
                </span>
              </div>
              <div className="flex items-center justify-between gap-3">
                <span className="shrink-0 text-muted-foreground">{tr("overview.bindTarget")}</span>
                <span className="inline-flex max-w-[68%] truncate items-center badge-radius border border-primary/30 bg-primary/15 px-2 py-0.5 font-medium text-primary">
                  {activeLabel}
                </span>
              </div>
            </div>

            {listeners.map((l) => {
              const policySummary = formatListenerPolicySummary(l, locale);
              return (
              <div key={l.id} className="space-y-2 rounded-[10px] border border-border bg-card p-3 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                    <span className="truncate font-semibold text-foreground">{l.name || l.id}</span>
                    {l.allow_lan ? (
                      <span className="shrink-0 badge-radius border border-border px-1 py-0.2 text-[10px] text-muted-foreground mono-num">
                        LAN
                      </span>
                    ) : null}
                    {policySummary ? (
                      <span className="shrink-0 badge-radius border border-sky-500/35 bg-sky-500/10 px-1.5 py-0.2 text-[10px] font-medium text-sky-700 dark:text-sky-300">
                        {policySummary}
                      </span>
                    ) : null}
                  </div>
                  <span
                    className={[
                      "shrink-0 whitespace-nowrap rounded-full px-2 py-0.5 text-[11px] font-medium",
                      l.enabled ? "bg-primary/15 text-primary" : "bg-muted text-muted-foreground",
                    ].join(" ")}
                  >
                    {l.enabled ? tr("status.active") : tr("status.stopped")}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-3 border-t border-border/60 pt-2">
                  <span className="shrink-0 text-muted-foreground">{tr("overview.portProtocol")}</span>
                  <span className="truncate mono-num text-right text-foreground">
                    {l.protocol} · {formatHostPort(l.address, l.port)}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-3">
                  <span className="shrink-0 text-muted-foreground">{tr("overview.bindTarget")}</span>
                  <span className="inline-flex max-w-[68%] truncate items-center badge-radius border border-border bg-background px-2 py-0.5 font-medium text-foreground">
                    {resolveInboundTarget(l)}
                  </span>
                </div>
              </div>
              );
            })}
          </div>

          {/* Desktop Horizontal Table (>=768px) */}
          <div className="hidden md:block overflow-x-auto rounded-[10px] border border-border">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-border bg-muted/40 text-muted-foreground">
                  <th className="px-3 py-2 font-semibold whitespace-nowrap">{tr("overview.inboundPorts")}</th>
                  <th className="px-3 py-2 font-semibold whitespace-nowrap">{tr("overview.portProtocol")}</th>
                  <th className="px-3 py-2 font-semibold whitespace-nowrap">{tr("overview.bindTarget")}</th>
                  <th className="px-3 py-2 font-semibold text-right whitespace-nowrap">{locale === "zh-CN" ? "状态" : "Status"}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                <tr className="bg-accent/25">
                  <td className="px-3 py-2 font-semibold text-foreground whitespace-nowrap">{tr("overview.defaultExit")}</td>
                  <td className="px-3 py-2 mono-num text-muted-foreground whitespace-nowrap">
                    {defaultInboundProtocolLabel}
                  </td>
                  <td className="px-3 py-2">
                    <span className="inline-flex items-center badge-radius border border-primary/30 bg-primary/15 px-2 py-0.5 font-medium text-primary whitespace-nowrap">
                      {activeLabel}
                    </span>
                  </td>
                  <td className="px-3 py-2 text-right whitespace-nowrap">
                    <span
                      className={[
                        "badge-radius border px-2 py-0.5 text-[11px] font-medium mono-num whitespace-nowrap",
                        isProxyRunning
                          ? "border-primary/30 bg-primary/15 text-primary"
                          : "border-border bg-muted text-muted-foreground",
                      ].join(" ")}
                    >
                      {isProxyRunning ? tr("status.running") : tr("status.stopped")}
                    </span>
                  </td>
                </tr>
                {listeners.map((l) => {
                  const policySummary = formatListenerPolicySummary(l, locale);
                  return (
                  <tr key={l.id} className="hover:bg-muted/30">
                    <td className="px-3 py-2 font-medium text-foreground">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span>{l.name || l.id}</span>
                        {l.allow_lan ? (
                          <span className="badge-radius border border-border px-1 py-0.2 text-[10px] text-muted-foreground mono-num">
                            LAN
                          </span>
                        ) : null}
                        {policySummary ? (
                          <span className="badge-radius border border-sky-500/35 bg-sky-500/10 px-1.5 py-0.2 text-[10px] font-medium text-sky-700 dark:text-sky-300">
                            {policySummary}
                          </span>
                        ) : null}
                      </div>
                    </td>
                    <td className="px-3 py-2 mono-num text-muted-foreground whitespace-nowrap">
                      {l.protocol} · {formatHostPort(l.address, l.port)}
                    </td>
                    <td className="px-3 py-2">
                      <span className="inline-flex items-center badge-radius border border-border bg-background px-2 py-0.5 font-medium text-foreground whitespace-nowrap">
                        {resolveInboundTarget(l)}
                      </span>
                    </td>
                    <td className="px-3.5 py-2.5 text-right whitespace-nowrap">
                      <span
                        className={[
                          "rounded-full px-2 py-0.5 text-[11px] font-medium whitespace-nowrap",
                          l.enabled ? "bg-primary/15 text-primary" : "bg-muted text-muted-foreground",
                        ].join(" ")}
                      >
                        {l.enabled ? tr("status.active") : tr("status.stopped")}
                      </span>
                    </td>
                  </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>
        );
      })()}
      <SudoPasswordModal
        open={sudoModalOpen}
        onClose={() => {
          setSudoModalOpen(false);
          setPendingTunEnableAfterSudo(false);
        }}
        os={tunState?.privilege?.os}
        sudoCached={Boolean(tunState?.sudo_cached)}
        autoEnableTun={pendingTunEnableAfterSudo}
        onSuccess={async () => {
          const shouldEnableTun = pendingTunEnableAfterSudo;
          setPendingTunEnableAfterSudo(false);
          await refreshAll();
          if (shouldEnableTun) {
            await toggleTUN(true);
          }
        }}
      />
    </div>
  );
}
