// SPDX-License-Identifier: MPL-2.0

import React, { useEffect, useId, useMemo, useRef, useState } from "react";
import {
  BookOpen,
  Check,
  Code2,
  Copy,
  Cpu,
  Download,
  FileArchive,
  Fingerprint,
  Gauge,
  Image as ImageIcon,
  KeyRound,
  Lock,
  LogOut,
  Monitor,
  Network,
  Palette,
  Plus,
  QrCode,
  RefreshCw,
  RotateCcw,
  Route,
  Save,
  ScrollText,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import {
  androidBridge,
  type AppSettings,
  type AutostartStatus,
  type BiometricStatus,
  type GpuStatus,
  type HealthSettings,
  type ListenConfig,
  type ListenerRoutingPolicy,
  type NetworkInterfaceInfo,
  type RouterTProxyConfig,
  type RouterTProxyStatus,
  type RouterTransparentMode,
  type SessionPolicy,
  api,
  clearAndroidBiometricKey,
  enrollAndroidBiometricKey,
  formatApiError,
  getBiometricStatus,
  getGpuStatus,
  isDesktop,
  setGpuMode,
} from "../lib/api.ts";
import {
  ACCENT_PRESETS,
  BACKGROUND_PRESETS,
  DEFAULT_APPEARANCE,
  type AppearanceConfig,
  type BackgroundPresetId,
  clearWallpaperDataUrl,
  compressWallpaperFile,
  loadAppearanceConfig,
  loadWallpaperDataUrl,
  saveAppearanceConfig,
  saveWallpaperDataUrl,
} from "../lib/appearance.ts";
import {
  type DurationUnit,
  joinToMilliseconds,
  joinToSeconds,
  splitMilliseconds,
  splitSeconds,
} from "../lib/duration.ts";
import { computeIPv4RangeCIDRs, formatBytes } from "../lib/helpers.ts";
import { type TranslationKey } from "../lib/i18n.ts";
import { RULE_SET_CATALOG, type RuleSetCatalogEntry } from "../lib/ruleSetCatalog.ts";
import { ALL_CONNECTION_COLUMNS, type ConnectionColumnId, useAppStore, useLogsTelemetry } from "../store/appStore.ts";
import { ListenerRoutingModal, formatListenerPolicySummary } from "../components/ListenerRoutingModal.tsx";
import { ColorWheelPicker } from "../components/ColorWheelPicker.tsx";
import { DurationInput } from "../components/DurationInput.tsx";
import { AppUpdateCard } from "../components/AppUpdateCard.tsx";
import { HelpTip } from "../components/HelpTip.tsx";
import { SudoPasswordModal } from "../components/SudoPasswordModal.tsx";
import { type ListenerExitValue, NodeMultiSelectDropdown } from "../components/NodeMultiSelectDropdown.tsx";
import { RoutingQrModal } from "../components/RoutingQrModal.tsx";
import { SectionAnchorBar, scrollToAnchorElement } from "../components/SectionAnchorBar.tsx";
import { Button } from "../components/ui/button.tsx";
import { Card, CardContent, CardHeader, CardTitle } from "../components/ui/card.tsx";
import { Checkbox } from "../components/ui/checkbox.tsx";
import { Input } from "../components/ui/input.tsx";
import { ModalDialog } from "../components/ui/modal-dialog.tsx";
import { Select } from "../components/ui/select.tsx";
import { Slider } from "../components/ui/slider.tsx";
import { Switch } from "../components/ui/switch.tsx";

export function SettingsLogsView({ isActive = true }: { isActive?: boolean } = {}) {
  const {
    tr,
    locale,
    setLocale,
    themeMode,
    resolvedTheme,
    setThemeMode,
    nodeViewMode,
    setNodeViewMode,
    connectionColumns,
    setConnectionColumns,
    nodes,
    groups,
    subscriptions,
    customNodeTabs,
    routing,
    status,
    authStatus,
    setAuthStatus,
    listeners,
    cores,
    ruleSets,
    registerUnsavedGuard,
    tunState,
    isTunActive,
    pendingAnchor,
    consumePendingAnchor,
    storeRevision,
    refreshAll,
    notify,
  } = useAppStore();
  const { logs } = useLogsTelemetry();
  const idPrefix = useId();

  const [lisName, setLisName] = useState("Local Mixed");
  const [lisProto, setLisProto] = useState("mixed");
  const [lisAddr, setLisAddr] = useState("127.0.0.1");
  const [lisPort, setLisPort] = useState(2081);
  const [lisAllowLan, setLisAllowLan] = useState(false);
  const [lisUsername, setLisUsername] = useState("");
  const [lisPassword, setLisPassword] = useState("");
  const [lisExit, setLisExit] = useState<ListenerExitValue>({ kind: "default" });
  const [editingPolicyListener, setEditingPolicyListener] = useState<ListenConfig | null>(null);

  const [gpuStatus, setGpuStatus] = useState<GpuStatus | null>(null);
  const [savingGpu, setSavingGpu] = useState(false);
  const [biometricStatus, setBiometricStatus] = useState<BiometricStatus | null>(null);
  const [savingBiometric, setSavingBiometric] = useState(false);
  const [routingQrOpen, setRoutingQrOpen] = useState(false);
  const [routingQrTab, setRoutingQrTab] = useState<"export" | "import">("export");
  const [backupModules, setBackupModules] = useState<Record<string, boolean>>({
    nodes: true,
    groups: true,
    subscriptions: true,
    routing: true,
    listeners: true,
    settings: true,
  });

  const [healthDraft, setHealthDraft] = useState<HealthSettings>({
    url: "https://www.gstatic.com/generate_204",
    speed_down_url: "https://speed.cloudflare.com/__down?bytes=10000000",
    speed_up_url: "https://speed.cloudflare.com/__up",
    interval_seconds: 60,
    tolerance_ms: 80,
    high_latency_ms: 800,
    connect_timeout_seconds: 5,
    priority_rule: "latency_first",
    failover: true,
    recover: true,
  });
  const [healthBaseline, setHealthBaseline] = useState<HealthSettings | null>(null);
  const [savingHealth, setSavingHealth] = useState(false);

  const [settingsDraft, setSettingsDraft] = useState<AppSettings | null>(null);
  const [settingsBaseline, setSettingsBaseline] = useState<AppSettings | null>(null);
  const [savingSettings, setSavingSettings] = useState(false);
  const [networkInterfaces, setNetworkInterfaces] = useState<NetworkInterfaceInfo[]>([]);
  const [loadingInterfaces, setLoadingInterfaces] = useState(false);
  const [autostartState, setAutostartState] = useState<AutostartStatus | null>(null);
  const [savingAutostart, setSavingAutostart] = useState(false);
  const isAndroid = androidBridge.available();
  const [androidBootAutostart, setAndroidBootAutostart] = useState<boolean>(() =>
    androidBridge.available() ? androidBridge.getBootAutostart() : false,
  );
  const [androidVpnNotification, setAndroidVpnNotification] = useState<boolean>(() =>
    androidBridge.available() ? androidBridge.getVpnNotificationEnabled() : true,
  );

  const [lockPassword, setLockPassword] = useState("");
  const [lockCurrentPassword, setLockCurrentPassword] = useState("");
  const [allowLanFetch, setAllowLanFetch] = useState(false);
  const [savingLanFetch, setSavingLanFetch] = useState(false);
  const [sessionPolicy, setSessionPolicy] = useState<SessionPolicy>(() => ({
    idle_lock_minutes: authStatus?.idle_lock_minutes ?? 15,
    auto_start_proxy_when_locked: authStatus?.auto_start_proxy_when_locked ?? false,
    biometric_auto_prompt: authStatus?.biometric_auto_prompt ?? true,
  }));
  const [savingSessionPolicy, setSavingSessionPolicy] = useState(false);
  const [appliancePwOpen, setAppliancePwOpen] = useState(false);
  const [appliancePw, setAppliancePw] = useState("");
  const [savingAppliance, setSavingAppliance] = useState(false);

  const routerTProxySupported = !isAndroid && Boolean(status?.capabilities?.router_tproxy?.supported);
  const [tproxyDraft, setTproxyDraft] = useState<RouterTProxyConfig | null>(null);
  const [tproxyStatus, setTproxyStatus] = useState<RouterTProxyStatus | null>(null);
  const [tproxyExtraSrcText, setTproxyExtraSrcText] = useState("");
  const [tproxyExtraDstText, setTproxyExtraDstText] = useState("");
  const [savingTProxy, setSavingTProxy] = useState(false);
  const [reloadingTProxy, setReloadingTProxy] = useState(false);
  const [togglingHwnat, setTogglingHwnat] = useState(false);
  const [backupPassphrase, setBackupPassphrase] = useState("");
  const [pendingEncryptedImport, setPendingEncryptedImport] = useState<{
    mode: "restore" | "merge";
    payload: Record<string, unknown>;
  } | null>(null);
  const [importPassphrase, setImportPassphrase] = useState("");
  const [rsTag, setRsTag] = useState("");
  const [rsUrl, setRsUrl] = useState("");
  const [rsFormat, setRsFormat] = useState<"binary" | "source">("binary");
  const [rsInterval, setRsInterval] = useState("24h");
  const [savingRuleSet, setSavingRuleSet] = useState(false);
  const [restoringRuleSets, setRestoringRuleSets] = useState(false);
  const [logLevelFilter, setLogLevelFilter] = useState("all");
  const [logSearch, setLogSearch] = useState("");
  const [syncingRulesets, setSyncingRulesets] = useState(false);
  const [ensuringCores, setEnsuringCores] = useState(false);
  const [catalogOpen, setCatalogOpen] = useState(false);
  const [addingCatalogId, setAddingCatalogId] = useState<string | null>(null);
  const [savingNetworkPolicy, setSavingNetworkPolicy] = useState(false);
  const [savingCoreLogLevel, setSavingCoreLogLevel] = useState(false);
  const [changePwOpen, setChangePwOpen] = useState(false);
  const [changePwCurrent, setChangePwCurrent] = useState("");
  const [changePwNew, setChangePwNew] = useState("");
  const [changePwConfirm, setChangePwConfirm] = useState("");
  const [changingPw, setChangingPw] = useState(false);
  const [compiledConfigModal, setCompiledConfigModal] = useState<{
    open: boolean;
    loading: boolean;
    engine: string;
    activeTag: string;
    redacted: boolean;
    config: string;
  }>({
    open: false,
    loading: false,
    engine: "",
    activeTag: "",
    redacted: true,
    config: "",
  });

  const [appearance, setAppearance] = useState<AppearanceConfig>(() => loadAppearanceConfig());
  const [wallpaperPreview, setWallpaperPreview] = useState<string | null>(null);
  const [uploadingWallpaper, setUploadingWallpaper] = useState(false);

  const [healthIntervalVal, setHealthIntervalVal] = useState(1);
  const [healthIntervalUnit, setHealthIntervalUnit] = useState<DurationUnit>("m");
  const [healthToleranceVal, setHealthToleranceVal] = useState(50);
  const [healthToleranceUnit, setHealthToleranceUnit] = useState<DurationUnit>("ms");

  useEffect(() => {
    void loadWallpaperDataUrl().then(setWallpaperPreview);
  }, []);

  const updateAppearance = (patch: Partial<AppearanceConfig>) => {
    const next = saveAppearanceConfig({ ...appearance, ...patch });
    setAppearance(next);
  };

  const handleUploadWallpaper = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    if (!file.type.startsWith("image/")) {
      notify(tr("settings.bgInvalidImage"), "error");
      return;
    }
    setUploadingWallpaper(true);
    try {
      const dataUrl = await compressWallpaperFile(file, 1920);
      await saveWallpaperDataUrl(dataUrl);
      setWallpaperPreview(dataUrl);
      const next = saveAppearanceConfig({ ...appearance, bgPreset: "custom" });
      setAppearance(next);
      notify(tr("settings.bgUploaded"), "success");
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setUploadingWallpaper(false);
    }
  };

  const handleRemoveWallpaper = async () => {
    await clearWallpaperDataUrl();
    setWallpaperPreview(null);
    if (appearance.bgPreset === "custom") {
      const next = saveAppearanceConfig({ ...appearance, bgPreset: "none" });
      setAppearance(next);
    }
  };

  const handleResetAppearance = async () => {
    await clearWallpaperDataUrl();
    setWallpaperPreview(null);
    const next = saveAppearanceConfig({ ...DEFAULT_APPEARANCE });
    setAppearance(next);
    notify(tr("settings.appearanceResetDone"), "success");
  };

  const refreshNetworkInterfaces = async () => {
    if (isAndroid) return;
    setLoadingInterfaces(true);
    try {
      const list = await api.getNetworkInterfaces();
      setNetworkInterfaces(list);
    } catch {
      // Ignore transient network interface lookup errors.
    } finally {
      setLoadingInterfaces(false);
    }
  };

  useEffect(() => {
    void api
      .getSettings()
      .then((s) => {
        setSettingsDraft(s);
        setSettingsBaseline(s);
      })
      .catch(() => {});
    if (!isAndroid) {
      void api
        .getNetworkInterfaces()
        .then(setNetworkInterfaces)
        .catch(() => {});
    }
    void api
      .getHealthSettings()
      .then((h) => {
        const normalized: HealthSettings = {
          ...h,
          priority_rule: h.priority_rule === "speed_first" ? "speed_first" : "latency_first",
        };
        setHealthDraft(normalized);
        setHealthBaseline(normalized);
        const intParts = splitSeconds(h.interval_seconds || 60, ["s", "m", "h", "d"], "m");
        setHealthIntervalVal(intParts.value);
        setHealthIntervalUnit(intParts.unit);
        const tolParts = splitMilliseconds(h.tolerance_ms ?? 50, ["ms", "s", "m"], "ms");
        setHealthToleranceVal(tolParts.value);
        setHealthToleranceUnit(tolParts.unit);
      })
      .catch(() => {});
    void api
      .getSecurityPolicy()
      .then((p) => setAllowLanFetch(Boolean(p.allow_lan_subscription_fetch)))
      .catch(() => {});
    void api
      .getSessionPolicy()
      .then((p) => setSessionPolicy(p))
      .catch(() => {});
    if (androidBridge.available()) {
      setAndroidBootAutostart(androidBridge.getBootAutostart());
      setAndroidVpnNotification(androidBridge.getVpnNotificationEnabled());
      void getBiometricStatus()
        .then(setBiometricStatus)
        .catch(() => {});
    } else if (isDesktop) {
      void api
        .getAutostart()
        .then(setAutostartState)
        .catch(() => {});
      void getGpuStatus()
        .then(setGpuStatus)
        .catch(() => {});
      void getBiometricStatus()
        .then(setBiometricStatus)
        .catch(() => {});
    }
  }, []);

  useEffect(() => {
    if (!routerTProxySupported) return;
    let cancelled = false;
    api
      .getRouterTProxy()
      .then((res) => {
        if (cancelled) return;
        setTproxyDraft(res.config);
        setTproxyStatus(res.status);
        setTproxyExtraSrcText((res.config.extra_bypass_src || []).join(", "));
        setTproxyExtraDstText((res.config.extra_bypass_dst || []).join(", "));
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [routerTProxySupported, storeRevision]);

  const stripAnsiCodes = (raw: string): string =>
    raw
      .replace(/\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))/g, "")
      .replace(/\[(?:\d{1,3}(?:;\d{1,3})*)m/g, "");

  const formatLogTimeLocal = (raw: string): string => {
    const d = new Date(raw);
    if (Number.isNaN(d.getTime())) {
      return raw.replace(/^.*T/, "").replace(/[Z+].*$/, "");
    }
    return d.toLocaleTimeString([], {
      hour12: false,
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  };

  const formatLogFullLocal = (raw: string): string => {
    const d = new Date(raw);
    if (Number.isNaN(d.getTime())) return raw;
    const pad = (n: number) => String(n).padStart(2, "0");
    const offMin = -d.getTimezoneOffset();
    const sign = offMin >= 0 ? "+" : "-";
    const absMin = Math.abs(offMin);
    const tz = `${sign}${pad(Math.floor(absMin / 60))}:${pad(absMin % 60)}`;
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())} ${tz}`;
  };

  const handleCopyLogLine = async (text: string) => {
    try {
      if (window.PrismRayAndroid?.copyToClipboard?.(text)) {
        notify(tr("settings.logCopied"));
        return;
      }
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(text);
        notify(tr("settings.logCopied"));
        return;
      }
    } catch {
      // Fallback below.
    }
    try {
      const el = document.createElement("textarea");
      el.value = text;
      el.setAttribute("readonly", "");
      el.style.position = "fixed";
      el.style.opacity = "0";
      document.body.appendChild(el);
      el.select();
      document.execCommand("copy");
      document.body.removeChild(el);
      notify(tr("settings.logCopied"));
    } catch {
      // Ignore clipboard restriction.
    }
  };

  useEffect(() => {
    if (!isActive || !pendingAnchor || !pendingAnchor.startsWith("settings-")) return;
    let cancelled = false;
    let attempts = 0;
    let retryTimer: number | undefined;
    const tryJump = () => {
      if (cancelled) return;
      if (document.getElementById(pendingAnchor)) {
        const anchor = consumePendingAnchor(pendingAnchor);
        if (anchor) {
          window.requestAnimationFrame(() => scrollToAnchorElement(anchor, true));
        }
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
  }, [isActive, pendingAnchor, consumePendingAnchor, tproxyDraft, settingsDraft]);

  useEffect(() => {
    if (!compiledConfigModal.open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setCompiledConfigModal((m) => ({ ...m, open: false }));
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [compiledConfigModal.open]);

  const showDebugFilter = useMemo(
    () =>
      (routing?.log_level || "warn").toLowerCase() === "debug" ||
      logs.some((entry) => entry.level.toLowerCase() === "debug"),
    [routing?.log_level, logs],
  );

  useEffect(() => {
    if (!showDebugFilter && logLevelFilter === "debug") {
      setLogLevelFilter("all");
    }
  }, [showDebugFilter, logLevelFilter]);

  const filteredLogs = useMemo(() => {
    const q = logSearch.trim().toLowerCase();
    return logs
      .filter((entry) => {
        if (logLevelFilter !== "all" && entry.level.toLowerCase() !== logLevelFilter) return false;
        if (!q) return true;
        return (
          entry.message.toLowerCase().includes(q) ||
          entry.core.toLowerCase().includes(q)
        );
      })
      .slice(-200);
  }, [logs, logLevelFilter, logSearch]);

  const decodeListenerExit = (l: ListenConfig): ListenerExitValue => {
    if ((l.target_outbound || "").trim().toLowerCase() === "direct") return { kind: "direct" };
    if (l.target_group_id) return { kind: "group", groupId: l.target_group_id };
    if (l.node_ids && l.node_ids.length > 0) return { kind: "nodes", nodeIds: l.node_ids };
    return { kind: "default" };
  };

  const encodeListenerExit = (
    exitVal: ListenerExitValue,
  ): { target_outbound: string; target_group_id: string; node_ids: string[] } => {
    if (exitVal.kind === "direct") {
      return { target_outbound: "direct", target_group_id: "", node_ids: [] };
    }
    if (exitVal.kind === "group") {
      return { target_outbound: "", target_group_id: exitVal.groupId, node_ids: [] };
    }
    if (exitVal.kind === "nodes" && exitVal.nodeIds.length > 0) {
      return { target_outbound: "", target_group_id: "", node_ids: exitVal.nodeIds };
    }
    return { target_outbound: "", target_group_id: "", node_ids: [] };
  };

  const handleToggleAddAllowLan = (checked: boolean) => {
    setLisAllowLan(checked);
    const trimmed = lisAddr.trim();
    if (checked && (!trimmed || trimmed === "127.0.0.1" || trimmed === "::1")) {
      setLisAddr("0.0.0.0");
    } else if (!checked && trimmed === "0.0.0.0") {
      setLisAddr("127.0.0.1");
    }
  };

  const handleAddListener = async (e: React.FormEvent) => {
    e.preventDefault();
    const encoded = encodeListenerExit(lisExit);
    try {
      await api.addListener({
        name: lisName.trim() || lisProto,
        protocol: lisProto,
        address: lisAddr.trim() || "127.0.0.1",
        port: Number(lisPort),
        allow_lan: lisAllowLan,
        username: lisUsername.trim() || undefined,
        password: lisPassword.trim() || undefined,
        target_outbound: encoded.target_outbound,
        target_group_id: encoded.target_group_id,
        node_ids: encoded.node_ids,
        enabled: true,
      });
      setLisUsername("");
      setLisPassword("");
      setLisExit({ kind: "default" });
      await refreshAll();
    } catch (err) {
      notify(formatApiError(err), "error");
    }
  };

  const handleUpdateListenerTarget = async (l: ListenConfig, exitVal: ListenerExitValue) => {
    const encoded = encodeListenerExit(exitVal);
    try {
      await api.updateListener(l.id, {
        ...l,
        target_outbound: encoded.target_outbound,
        target_group_id: encoded.target_group_id,
        node_ids: encoded.node_ids,
      });
      await refreshAll();
      notify(locale === "zh-CN" ? "入站绑定出口已更新" : "Listener exit target updated");
    } catch (err) {
      notify(formatApiError(err), "error");
    }
  };

  const handleSaveListenerPolicy = async (policy: ListenerRoutingPolicy | undefined) => {
    if (!editingPolicyListener) return;
    try {
      await api.updateListener(editingPolicyListener.id, {
        ...editingPolicyListener,
        routing_policy: policy,
      });
      await refreshAll();
      notify(tr("settings.listenerPolicySaved"));
    } catch (err) {
      notify(formatApiError(err), "error");
      throw err;
    }
  };

  const handleGpuModeChange = async (mode: "auto" | "on" | "off") => {
    setSavingGpu(true);
    try {
      const next = await setGpuMode(mode);
      if (next) setGpuStatus(next);
      notify(tr("settings.gpuSaved"));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setSavingGpu(false);
    }
  };

  const saveHealthSettingsNow = async (): Promise<boolean> => {
    setSavingHealth(true);
    try {
      const saved = await api.saveHealthSettings(healthDraft);
      setHealthDraft(saved);
      setHealthBaseline(saved);
      await refreshAll();
      notify(tr("settings.healthSaved"));
      return true;
    } catch (err) {
      notify(formatApiError(err), "error");
      return false;
    } finally {
      setSavingHealth(false);
    }
  };

  const handleSaveHealthSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    await saveHealthSettingsNow();
  };

  const handleDeleteListener = async (id: string) => {
    try {
      await api.deleteListener(id);
      await refreshAll();
    } catch (err) {
      notify(formatApiError(err), "error");
    }
  };

  const handleApplyListeners = async () => {
    try {
      await api.applyListeners();
      await refreshAll();
      notify(locale === "zh-CN" ? "入站监听端口已应用" : "Listeners applied");
    } catch (err) {
      notify(formatApiError(err), "error");
    }
  };

  const handleEnsureCores = async () => {
    setEnsuringCores(true);
    try {
      const res = await api.ensureCores();
      await refreshAll();
      if (res?.xray_skipped) {
        notify(
          locale === "zh-CN"
            ? "主核 sing-box 已就绪（单核模式跳过自动下载 Xray）"
            : "Primary sing-box core ready (Xray skipped in single-core mode)",
        );
      } else {
        notify(locale === "zh-CN" ? "核心校验/补齐完成" : "Dual cores verified");
      }
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setEnsuringCores(false);
    }
  };

  const handleInstallCore = async (core: "sing-box" | "xray") => {
    setEnsuringCores(true);
    try {
      await api.installCore({ core, download: true });
      await refreshAll();
      notify(`${core} installed`);
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setEnsuringCores(false);
    }
  };

  const handleSyncRuleSets = async () => {
    setSyncingRulesets(true);
    try {
      const res = await api.syncRuleSets();
      await refreshAll();
      const errEntries = Object.entries(res.errors || {});
      const syncedCount = res.synced_count ?? res.rule_sets.filter((r) => r.synced).length;
      if (errEntries.length > 0 && syncedCount === 0) {
        const firstErr = `${errEntries[0][0]}: ${errEntries[0][1]}`;
        notify(
          locale === "zh-CN"
            ? `.srs 规则集同步失败 (${errEntries.length} 项): ${firstErr}`
            : `Rule set sync failed (${errEntries.length}): ${firstErr}`,
          "error",
        );
      } else if (errEntries.length > 0) {
        notify(
          tr("settings.rulesetsSyncPartial", { count: syncedCount, failed: errEntries.length }),
          "warning",
        );
      } else if (res.reloaded) {
        notify(tr("settings.rulesetsSyncedReloaded", { count: syncedCount }));
      } else {
        notify(locale === "zh-CN" ? `已同步 ${syncedCount} 个 .srs 规则集` : `Synced ${syncedCount} rule sets`);
      }
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setSyncingRulesets(false);
    }
  };

  const handleTogglePasswordLock = async (enable: boolean) => {
    const newPw = lockPassword;
    try {
      await api.setPasswordLock({
        enabled: enable,
        password: newPw,
        current_password: lockCurrentPassword || undefined,
      });
      if (!enable && isAndroid) {
        clearAndroidBiometricKey();
      }
      let autoBioBound = false;
      // Automatically bind OS biometric unlock when enabling password lock on capable native hosts.
      if (enable && (isDesktop || isAndroid) && biometricStatus?.available && newPw.length >= 8) {
        try {
          if (isAndroid) {
            const res = await api.setBiometricUnlock({
              enabled: true,
              current_password: newPw,
              hardware_wrap: true,
            });
            if (res.biometric_kek) {
              try {
                await enrollAndroidBiometricKey(
                  res.biometric_kek,
                  locale === "zh-CN"
                    ? "验证指纹/面容以自动开启生物信息解锁"
                    : "Verify biometrics to enable automatic biometric unlock",
                );
                autoBioBound = true;
              } catch {
                await api.setBiometricUnlock({ enabled: false }).catch(() => {});
                clearAndroidBiometricKey();
              }
            }
          } else {
            await api.setBiometricUnlock({
              enabled: true,
              current_password: newPw,
            });
            autoBioBound = true;
          }
        } catch {
          // Non-fatal: password lock succeeded; user can still enable biometric manually.
        }
      }
      setLockPassword("");
      setLockCurrentPassword("");
      const nextAuth = await api.getAuthStatus();
      setAuthStatus(nextAuth);
      notify(
        autoBioBound
          ? tr("settings.biometricAutoEnrolledToast")
          : locale === "zh-CN"
            ? "启动密码锁设置已更新"
            : "Password lock updated",
      );
    } catch (err) {
      notify(formatApiError(err), "error");
    }
  };

  const handleUpdateSessionPolicy = async (patch: Partial<SessionPolicy>) => {
    setSavingSessionPolicy(true);
    try {
      const next = await api.saveSessionPolicy({ ...sessionPolicy, ...patch });
      setSessionPolicy(next);
      const nextAuth = await api.getAuthStatus();
      setAuthStatus(nextAuth);
      notify(tr("settings.sessionPolicySaved"));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setSavingSessionPolicy(false);
    }
  };

  const handleToggleApplianceAutoUnlock = async (enable: boolean) => {
    if (enable) {
      setAppliancePw("");
      setAppliancePwOpen(true);
      return;
    }
    setSavingAppliance(true);
    try {
      await api.setApplianceAutoUnlock({ enabled: false });
      const [nextAuth, nextPolicy] = await Promise.all([api.getAuthStatus(), api.getSessionPolicy()]);
      setAuthStatus(nextAuth);
      setSessionPolicy(nextPolicy);
      notify(tr("settings.applianceDisabledToast"));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setSavingAppliance(false);
    }
  };

  const handleConfirmApplianceAutoUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!appliancePw.trim()) return;
    setSavingAppliance(true);
    try {
      await api.setApplianceAutoUnlock({ enabled: true, current_password: appliancePw });
      setAppliancePw("");
      setAppliancePwOpen(false);
      const [nextAuth, nextPolicy] = await Promise.all([api.getAuthStatus(), api.getSessionPolicy()]);
      setAuthStatus(nextAuth);
      setSessionPolicy(nextPolicy);
      notify(tr("settings.applianceEnabledToast"));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setSavingAppliance(false);
    }
  };

  const splitTokenList = (raw: string): string[] =>
    raw
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);

  const handleSaveRouterTProxy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!tproxyDraft) return;
    setSavingTProxy(true);
    try {
      const payload: RouterTProxyConfig = {
        ...tproxyDraft,
        extra_bypass_src: splitTokenList(tproxyExtraSrcText),
        extra_bypass_dst: splitTokenList(tproxyExtraDstText),
      };
      const res = await api.saveRouterTProxy(payload);
      setTproxyDraft(res.config);
      setTproxyStatus(res.status);
      setTproxyExtraSrcText((res.config.extra_bypass_src || []).join(", "));
      setTproxyExtraDstText((res.config.extra_bypass_dst || []).join(", "));
      await refreshAll();
      notify(tr("settings.tproxySaved"));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setSavingTProxy(false);
    }
  };

  const handleToggleRouterTProxyEnabled = async (enabled: boolean) => {
    setSavingTProxy(true);
    try {
      const res = await api.toggleRouterTProxy(enabled);
      setTproxyDraft(res.config);
      setTproxyStatus(res.status);
      await refreshAll();
      notify(enabled ? tr("overview.tproxyEnabledToast") : tr("overview.tproxyDisabledToast"));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setSavingTProxy(false);
    }
  };

  const handleReloadRouterTProxy = async () => {
    setReloadingTProxy(true);
    try {
      const res = await api.reloadRouterTProxy();
      setTproxyStatus(res.status);
      notify(tr("settings.tproxyReloaded"));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setReloadingTProxy(false);
    }
  };

  const handleToggleRouterHWNAT = async (enabled: boolean) => {
    setTogglingHwnat(true);
    try {
      const res = await api.setRouterHWNAT(enabled);
      setTproxyStatus(res.status);
      notify(tr("settings.tproxyHwnatUpdated"));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setTogglingHwnat(false);
    }
  };

  const [authorizingDesktopTProxy, setAuthorizingDesktopTProxy] = useState(false);
  const [sudoModalOpen, setSudoModalOpen] = useState(false);
  const [clearingSudo, setClearingSudo] = useState(false);
  const handleClearCachedSudo = async () => {
    setClearingSudo(true);
    try {
      await api.clearSudo();
      await refreshAll();
      notify(tr("settings.sudoCleared"));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setClearingSudo(false);
    }
  };
  const handleAuthorizeDesktopTProxy = async () => {
    setAuthorizingDesktopTProxy(true);
    try {
      await api.authorizeTUN();
      const tp = await api.getRouterTProxy().catch(() => null);
      if (tp) {
        setTproxyDraft(tp.config);
        setTproxyStatus(tp.status);
      }
      await refreshAll();
      notify(locale === "zh-CN" ? "sing-box 网络权限授权成功" : "sing-box network privileges authorized");
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setAuthorizingDesktopTProxy(false);
    }
  };

  const handleQuickDefaultInterfaceChange = async (nextIface: string) => {
    if (!settingsDraft) return;
    const nextSettings: AppSettings = {
      ...settingsDraft,
      sing_box: {
        ...settingsDraft.sing_box,
        default_interface: nextIface,
      },
    };
    setSettingsDraft(nextSettings);
    setSavingSettings(true);
    try {
      const res = await api.saveSettings(nextSettings);
      setSettingsDraft(res.saved);
      setSettingsBaseline(res.saved);
      await refreshAll();
      notify(res.applied_live ? tr("settings.appliedLiveNotice") : tr("action.save"));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setSavingSettings(false);
    }
  };

  const handleToggleBiometric = async (enable: boolean) => {
    if (enable && !lockCurrentPassword.trim()) {
      notify(tr("settings.biometricNeedPassword"), "error");
      return;
    }
    setSavingBiometric(true);
    try {
      if (isAndroid) {
        if (enable) {
          const res = await api.setBiometricUnlock({
            enabled: true,
            current_password: lockCurrentPassword,
            hardware_wrap: true,
          });
          if (!res.biometric_kek) {
            await api.setBiometricUnlock({ enabled: false }).catch(() => {});
            throw new Error(
              locale === "zh-CN"
                ? "未收到硬件生物密钥，请重试"
                : "Missing hardware biometric key material",
            );
          }
          try {
            await enrollAndroidBiometricKey(
              res.biometric_kek,
              locale === "zh-CN"
                ? "验证指纹/面容以在 Android Keystore 中安全封装解锁密钥"
                : "Verify biometrics to seal the unlock key in Android Keystore",
            );
          } catch (enrollErr) {
            await api.setBiometricUnlock({ enabled: false }).catch(() => {});
            clearAndroidBiometricKey();
            throw enrollErr;
          }
        } else {
          await api.setBiometricUnlock({ enabled: false });
          clearAndroidBiometricKey();
        }
      } else {
        await api.setBiometricUnlock({
          enabled: enable,
          current_password: enable ? lockCurrentPassword : undefined,
        });
      }
      setLockCurrentPassword("");
      const nextAuth = await api.getAuthStatus();
      setAuthStatus(nextAuth);
      notify(
        enable
          ? locale === "zh-CN"
            ? "系统生物信息解锁已启用"
            : "Biometric unlock enabled"
          : locale === "zh-CN"
            ? "系统生物信息解锁已关闭"
            : "Biometric unlock disabled",
      );
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setSavingBiometric(false);
    }
  };

  const handleExportRoutingJson = async () => {
    try {
      const profile = routing || (await api.getRouting());
      const blob = new Blob([JSON.stringify(profile, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `prismray-routing-profile-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1500);
    } catch (err) {
      notify(formatApiError(err), "error");
    }
  };

  const selectedBackupKeys = Object.entries(backupModules)
    .filter(([, checked]) => checked)
    .map(([key]) => key);

  const handleToggleAllowLanFetch = async (checked: boolean) => {
    setSavingLanFetch(true);
    try {
      const saved = await api.saveSecurityPolicy(checked);
      setAllowLanFetch(Boolean(saved.allow_lan_subscription_fetch));
      notify(tr("action.save"));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setSavingLanFetch(false);
    }
  };

  const handleToggleDisableIpv6 = async (checked: boolean) => {
    setSavingNetworkPolicy(true);
    try {
      const base = routing || (await api.getRouting());
      const curStrat = (base.domain_strategy || "").trim().toLowerCase();
      const nextStrat = checked
        ? "ipv4_only"
        : curStrat === "ipv4_only" || !curStrat
          ? "prefer_ipv4"
          : base.domain_strategy;
      await api.saveRouting({
        ...base,
        disable_ipv6: checked,
        domain_strategy: nextStrat,
      });
      await refreshAll();
      notify(tr("action.save"));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setSavingNetworkPolicy(false);
    }
  };

  const handleToggleBypassSystemTailscale = async (checked: boolean) => {
    setSavingNetworkPolicy(true);
    try {
      const base = routing || (await api.getRouting());
      await api.saveRouting({
        ...base,
        bypass_system_tailscale: checked,
      });
      await refreshAll();
      notify(tr("action.save"));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setSavingNetworkPolicy(false);
    }
  };

  const handleChangeTunStack = async (stack: string) => {
    setSavingNetworkPolicy(true);
    try {
      await api.setTUN({ enabled: isTunActive, stack });
      await refreshAll();
      notify(tr("settings.tunStackSaved", { stack }));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setSavingNetworkPolicy(false);
    }
  };

  const handleUpdateCoreLogLevel = async (level: string) => {
    setSavingCoreLogLevel(true);
    try {
      const base = routing || (await api.getRouting());
      await api.saveRouting({ ...base, log_level: level });
      await refreshAll();
      notify(tr("settings.coreLogLevelSaved", { level: level.toUpperCase() }));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setSavingCoreLogLevel(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!changePwCurrent.trim()) return;
    if (changePwNew.length < 8) {
      notify(tr("settings.backupPassphraseShort"), "error");
      return;
    }
    if (changePwNew !== changePwConfirm) {
      notify(tr("auth.passwordMismatch"), "error");
      return;
    }
    setChangingPw(true);
    try {
      await api.setPasswordLock({
        enabled: true,
        current_password: changePwCurrent,
        password: changePwNew,
      });
      setChangePwCurrent("");
      setChangePwNew("");
      setChangePwConfirm("");
      setChangePwOpen(false);
      const nextAuth = await api.getAuthStatus();
      setAuthStatus(nextAuth);
      notify(tr("settings.passwordChanged"));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setChangingPw(false);
    }
  };

  const handleOpenCompiledConfig = async () => {
    setCompiledConfigModal({
      open: true,
      loading: true,
      engine: "",
      activeTag: "",
      redacted: true,
      config: "",
    });
    try {
      const res = await api.getCompiledConfig();
      setCompiledConfigModal({
        open: true,
        loading: false,
        engine: res.engine,
        activeTag: res.active_tag,
        redacted: res.redacted,
        config: res.config,
      });
    } catch (err) {
      setCompiledConfigModal((m) => ({ ...m, open: false, loading: false }));
      notify(formatApiError(err), "error");
    }
  };

  const handleAddCatalogRuleSet = async (entry: RuleSetCatalogEntry) => {
    setAddingCatalogId(entry.id);
    try {
      await api.saveRuleSet({
        id: entry.id,
        tag: entry.tag,
        format: entry.format,
        source_type: "remote",
        url: entry.url,
        update_interval: entry.update_interval,
        enabled: true,
      });
      try {
        await api.syncRuleSets([entry.id]);
      } catch {
        // Non-fatal: rule-set saved, user can retry sync later.
      }
      await refreshAll();
      notify(tr("settings.rulesetAdded"));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setAddingCatalogId(null);
    }
  };

  const handleAddCustomRuleSet = async (e: React.FormEvent) => {
    e.preventDefault();
    const tag = rsTag.trim();
    const url = rsUrl.trim();
    if (!tag || !url) return;
    setSavingRuleSet(true);
    try {
      await api.saveRuleSet({
        id: tag,
        tag,
        format: rsFormat,
        source_type: "remote",
        url,
        update_interval: rsInterval,
        enabled: true,
      });
      setRsTag("");
      setRsUrl("");
      await refreshAll();
      notify(tr("settings.rulesetAdded"));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setSavingRuleSet(false);
    }
  };

  const handleDeleteCustomRuleSet = async (id: string) => {
    try {
      await api.deleteRuleSet(id);
      await refreshAll();
      notify(tr("settings.rulesetDeleted"));
    } catch (err) {
      notify(formatApiError(err), "error");
    }
  };

  const handleRestoreBuiltinRuleSets = async () => {
    setRestoringRuleSets(true);
    try {
      await api.restoreBuiltinRuleSets();
      await refreshAll();
      notify(tr("settings.rulesetRestored"));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setRestoringRuleSets(false);
    }
  };

  const hasMissingBuiltinRuleSets = [
    "builtin-geosite-cn",
    "builtin-geoip-cn",
    "builtin-geosite-not-cn",
    "builtin-geosite-gfw",
    "builtin-geosite-ads",
  ].some((id) => !ruleSets.some((rs) => rs.id === id));

  const handleExportBackup = async (plaintext = false) => {
    if (selectedBackupKeys.length === 0) {
      notify(locale === "zh-CN" ? "请至少勾选一个要导出的配置模块" : "Select at least one module to export", "error");
      return;
    }
    if (!plaintext && backupPassphrase.length < 8) {
      notify(tr("settings.backupPassphraseShort"), "error");
      return;
    }
    try {
      const data = plaintext
        ? await api.exportBackup(selectedBackupKeys)
        : await api.exportEncryptedBackup({
            passphrase: backupPassphrase,
            include: selectedBackupKeys,
          });
      const jsonText = JSON.stringify(data, null, 2);
      const dateStr = new Date().toISOString().slice(0, 10);
      const fileName = plaintext ? `prismray-backup-v4-${dateStr}.json` : `prismray-backup-v5-${dateStr}.enc.json`;
      if (androidBridge.available() && androidBridge.exportTextFile(fileName, jsonText, "application/json")) {
        if (!plaintext) setBackupPassphrase("");
        return;
      }
      const blob = new Blob([jsonText], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = fileName;
      a.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1500);
      if (!plaintext) setBackupPassphrase("");
    } catch (err) {
      notify(formatApiError(err), "error");
    }
  };

  const executeBackupImport = async (mode: "restore" | "merge", parsed: Record<string, unknown>, passphrase?: string) => {
    if (mode === "restore") {
      await api.restoreBackup(parsed, passphrase);
      await refreshAll();
      if (isAndroid && androidBridge.getVpnStatus()?.active) {
        const latestRouting = await api.getRouting().catch(() => null);
        if (latestRouting) {
          androidBridge.prepareAndStartVpn({
            per_app_mode: latestRouting.per_app_mode || "all",
            per_app_packages: latestRouting.per_app_packages || [],
            bypass_lan: latestRouting.bypass_lan,
            allow_lan_broadcast: Boolean(latestRouting.bypass_lan && latestRouting.allow_lan_broadcast),
          });
        }
      }
      notify(locale === "zh-CN" ? "备份恢复成功" : "Backup restored");
    } else {
      const res = await api.mergeBackup(parsed, passphrase);
      await refreshAll();
      notify(
        locale === "zh-CN"
          ? `合并导入成功（节点 ${res.nodes} / 分组 ${res.groups} / 规则 ${res.custom_rules}）`
          : `Merged bundle (${res.nodes} nodes, ${res.groups} groups, ${res.custom_rules} rules)`,
      );
    }
  };

  const handleConfirmEncryptedImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pendingEncryptedImport || !importPassphrase) return;
    try {
      await executeBackupImport(pendingEncryptedImport.mode, pendingEncryptedImport.payload, importPassphrase);
      setPendingEncryptedImport(null);
      setImportPassphrase("");
    } catch (err) {
      notify(formatApiError(err), "error");
    }
  };

  const handleRestoreBackup = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as Record<string, unknown>;
      if (parsed.format === "prismray-encrypted-backup") {
        setPendingEncryptedImport({ mode: "restore", payload: parsed });
        setImportPassphrase("");
        return;
      }
      await executeBackupImport("restore", parsed);
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      e.target.value = "";
    }
  };

  const handleMergeBackup = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as Record<string, unknown>;
      if (parsed.format === "prismray-encrypted-backup") {
        setPendingEncryptedImport({ mode: "merge", payload: parsed });
        setImportPassphrase("");
        return;
      }
      await executeBackupImport("merge", parsed);
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      e.target.value = "";
    }
  };

  const saveCoreSettingsNow = async (): Promise<boolean> => {
    if (!settingsDraft) return true;
    setSavingSettings(true);
    try {
      const res = await api.saveSettings(settingsDraft);
      setSettingsDraft(res.saved);
      setSettingsBaseline(res.saved);
      if (res.applied_live) {
        void refreshAll();
        notify(tr("settings.appliedLiveNotice"));
      } else {
        notify(res.restart_required ? tr("settings.restartNotice") : tr("action.save"));
      }
      return true;
    } catch (err) {
      notify(formatApiError(err), "error");
      return false;
    } finally {
      setSavingSettings(false);
    }
  };

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    await saveCoreSettingsNow();
  };

  const healthDirty = Boolean(healthBaseline && JSON.stringify(healthDraft) !== JSON.stringify(healthBaseline));
  const settingsPortsDirty = Boolean(
    !isAndroid &&
      settingsDraft &&
      settingsBaseline &&
      JSON.stringify(settingsDraft) !== JSON.stringify(settingsBaseline),
  );
  const settingsUnsavedRef = useRef({
    healthDirty,
    settingsPortsDirty,
    saveHealthSettingsNow,
    saveCoreSettingsNow,
  });
  settingsUnsavedRef.current = {
    healthDirty,
    settingsPortsDirty,
    saveHealthSettingsNow,
    saveCoreSettingsNow,
  };

  useEffect(() => {
    if (!isActive || storeRevision === 0) return;
    if (!settingsUnsavedRef.current.settingsPortsDirty) {
      void api
        .getSettings()
        .then((s) => {
          setSettingsDraft(s);
          setSettingsBaseline(s);
        })
        .catch(() => {});
    }
    if (!settingsUnsavedRef.current.healthDirty) {
      void api
        .getHealthSettings()
        .then((h) => {
          setHealthDraft(h);
          setHealthBaseline(h);
          const intParts = splitSeconds(h.interval_seconds || 60, ["s", "m", "h", "d"], "m");
          setHealthIntervalVal(intParts.value);
          setHealthIntervalUnit(intParts.unit);
          const tolParts = splitMilliseconds(h.tolerance_ms ?? 50, ["ms", "s", "m"], "ms");
          setHealthToleranceVal(tolParts.value);
          setHealthToleranceUnit(tolParts.unit);
        })
        .catch(() => {});
    }
    void api
      .getSecurityPolicy()
      .then((p) => setAllowLanFetch(Boolean(p.allow_lan_subscription_fetch)))
      .catch(() => {});
  }, [storeRevision, isActive]);

  useEffect(() => {
    registerUnsavedGuard("settings", {
      isDirty: () => settingsUnsavedRef.current.healthDirty || settingsUnsavedRef.current.settingsPortsDirty,
      save: async () => {
        const cur = settingsUnsavedRef.current;
        if (cur.healthDirty) {
          const ok = await cur.saveHealthSettingsNow();
          if (!ok) return false;
        }
        if (cur.settingsPortsDirty) {
          const ok = await cur.saveCoreSettingsNow();
          if (!ok) return false;
        }
        return true;
      },
    });
    return () => registerUnsavedGuard("settings", null);
  }, [registerUnsavedGuard]);

  const handleAutostartUpdate = async (enabled: boolean, minimized: boolean) => {
    setSavingAutostart(true);
    try {
      const next = await api.setAutostart({ enabled, minimized });
      setAutostartState(next);
      notify(tr("settings.autostartSaved"));
    } catch (err) {
      notify(formatApiError(err), "error");
    } finally {
      setSavingAutostart(false);
    }
  };

  const handleExportLogs = async () => {
    try {
      const text = await api.fetchLogsText();
      const fileName = `prismray-logs-${new Date().toISOString().slice(0, 10)}.txt`;
      if (androidBridge.available()) {
        if (androidBridge.exportTextFile(fileName, text, "text/plain")) {
          return;
        }
        if (androidBridge.copyToClipboard(text)) {
          notify(tr("settings.logCopied"));
          return;
        }
      }
      const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = fileName;
      a.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1500);
    } catch (err) {
      notify(formatApiError(err), "error");
    }
  };

  const handleLockOrLogout = async (logout: boolean) => {
    try {
      if (logout) await api.logoutAuth();
      else await api.lockSession();
      const next = await api.getAuthStatus();
      setAuthStatus(next);
    } catch (err) {
      notify(formatApiError(err), "error");
    }
  };

  const currentThemeWord = resolvedTheme === "dark" ? tr("settings.themeDark") : tr("settings.themeLight");

  const anchorItems = [
    { id: "settings-appearance", label: tr("settings.anchorAppearance") },
    ...(routerTProxySupported ? [{ id: "settings-tproxy", label: tr("settings.anchorTproxy") }] : []),
    { id: "settings-listeners", label: tr("settings.anchorListeners") },
    { id: "settings-health", label: tr("settings.healthAnchor") },
    { id: "settings-cores", label: tr("settings.anchorCores") },
    { id: "settings-backup", label: tr("settings.anchorBackup") },
    { id: "settings-security", label: tr("settings.anchorSecurity") },
    ...(!isAndroid ? [{ id: "settings-ports", label: tr("settings.anchorPorts") }] : []),
    { id: "settings-logs", label: tr("settings.anchorLogs") },
  ];

  const CONN_COL_LABELS: Record<ConnectionColumnId, TranslationKey> = {
    target: "conns.colTarget",
    network: "conns.colNetwork",
    outboundNode: "conns.colOutboundNode",
    engine: "conns.colEngine",
    group: "conns.colGroup",
    rule: "conns.colRule",
    process: "conns.colProcess",
    traffic: "conns.colTraffic",
    duration: "conns.colDuration",
    source: "conns.colSource",
    action: "conns.colAction",
  };

  const toggleDefaultConnCol = (colId: ConnectionColumnId) => {
    if (connectionColumns.includes(colId)) {
      if (connectionColumns.length <= 2) return;
      setConnectionColumns(connectionColumns.filter((c) => c !== colId));
    } else {
      setConnectionColumns([...connectionColumns, colId]);
    }
  };

  return (
    <div className="space-y-6">
      <h2 className="text-lg font-semibold text-foreground">{tr("settings.title")}</h2>

      <SectionAnchorBar ariaLabel={tr("settings.anchorNav")} items={anchorItems} />

      {/* Appearance & Language & Default Node View */}
      <section id="settings-appearance" tabIndex={-1} className="scroll-mt-20 outline-none">
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-base">
              <Palette className="h-5 w-5 text-primary" aria-hidden="true" />
              {tr("settings.appearance")}
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex flex-wrap items-center gap-2" role="group" aria-label={tr("settings.appearance")}>
                {(
                  [
                    { id: "light", label: tr("settings.themeLight") },
                    { id: "dark", label: tr("settings.themeDark") },
                    { id: "system", label: tr("settings.themeSystem", { current: currentThemeWord }) },
                  ] as const
                ).map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    aria-pressed={themeMode === opt.id}
                    onClick={() => setThemeMode(opt.id)}
                    className={[
                      "rounded-[6px] border px-3 py-1.5 max-md:min-h-[var(--m-btn-sm-h)] text-xs font-medium transition-colors",
                      themeMode === opt.id
                        ? "border-primary bg-primary/15 text-primary"
                        : "border-border bg-background text-muted-foreground hover:text-foreground",
                    ].join(" ")}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>

              <div className="flex items-center gap-2">
                <span className="whitespace-nowrap text-xs text-muted-foreground">{tr("settings.language")}:</span>
                <div className="w-32 shrink-0">
                  <Select
                    aria-label={tr("settings.language")}
                    size="sm"
                    value={locale}
                    onChange={(e) => setLocale(e.target.value as "zh-CN" | "en-US")}
                  >
                    <option value="zh-CN">简体中文</option>
                    <option value="en-US">English</option>
                  </Select>
                </div>
              </div>
            </div>

            {/* Mobile / Touch Control & Icon Density */}
            <div className="flex flex-col gap-2 border-t border-border pt-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-center gap-1.5">
                <span className="text-xs font-medium text-foreground">{tr("settings.uiDensity")}</span>
                <HelpTip ariaLabel={tr("settings.uiDensity")} text={tr("settings.uiDensityHint")} />
              </div>
              <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label={tr("settings.uiDensity")}>
                {(
                  [
                    { id: "ultra", label: tr("settings.uiDensityUltra") },
                    { id: "compact", label: tr("settings.uiDensityCompact") },
                    { id: "comfortable", label: tr("settings.uiDensityComfortable") },
                  ] as const
                ).map((opt) => {
                  const selected = (appearance.uiDensity || "compact") === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      aria-pressed={selected}
                      onClick={() => updateAppearance({ uiDensity: opt.id })}
                      className={[
                        "rounded-[6px] border px-2.5 py-1 max-md:min-h-[var(--m-btn-sm-h)] text-xs font-medium transition-colors",
                        selected
                          ? "border-primary bg-primary/15 text-primary"
                          : "border-border bg-background text-muted-foreground hover:text-foreground",
                      ].join(" ")}
                    >
                      {opt.label}
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Custom Theme Accent Color */}
            <div className="space-y-2.5 border-t border-border pt-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5">
                  <span className="text-xs font-medium text-foreground">{tr("settings.accentColor")}</span>
                  <HelpTip ariaLabel={tr("settings.accentColor")} text={tr("settings.accentColorHint")} />
                </div>
                {(appearance.accentHex || appearance.bgPreset !== "none" || wallpaperPreview) ? (
                  <Button type="button" variant="ghost" size="sm" onClick={() => void handleResetAppearance()}>
                    <RotateCcw className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
                    {tr("settings.resetAppearance")}
                  </Button>
                ) : null}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {ACCENT_PRESETS.map((preset) => {
                  const selected = appearance.accentHex.toLowerCase() === preset.hex.toLowerCase();
                  const swatchColor = preset.hex || (resolvedTheme === "dark" ? "#5e6ad2" : "#4f46e5");
                  const label = locale === "zh-CN" ? preset.labelZh : preset.labelEn;
                  return (
                    <button
                      key={preset.id}
                      type="button"
                      aria-pressed={selected}
                      title={label}
                      onClick={() => updateAppearance({ accentHex: preset.hex })}
                      className={[
                        "inline-flex items-center gap-1.5 rounded-[6px] border px-2.5 py-1 text-xs font-medium transition-colors",
                        selected
                          ? "border-primary bg-primary/15 text-primary"
                          : "border-border bg-background text-muted-foreground hover:text-foreground",
                      ].join(" ")}
                    >
                      <span
                        className="color-swatch-chip h-3.5 w-3.5 shrink-0 rounded-full border border-black/15 dark:border-white/20"
                        style={{ backgroundColor: swatchColor }}
                        aria-hidden="true"
                      />
                      <span>{label}</span>
                    </button>
                  );
                })}

                <ColorWheelPicker
                  value={appearance.accentHex || (resolvedTheme === "dark" ? "#5e6ad2" : "#4f46e5")}
                  selected={Boolean(
                    appearance.accentHex &&
                      !ACCENT_PRESETS.some((p) => p.hex.toLowerCase() === appearance.accentHex.toLowerCase()),
                  )}
                  label={tr("settings.customAccentPicker")}
                  title={tr("settings.colorWheelTitle")}
                  onChange={(hex) => updateAppearance({ accentHex: hex })}
                />
              </div>
            </div>

            {/* Custom Background & Frosted Glass Controls */}
            <div className="space-y-3 border-t border-border pt-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5">
                  <ImageIcon className="h-3.5 w-3.5 text-primary" aria-hidden="true" />
                  <span className="text-xs font-medium text-foreground">{tr("settings.bgWallpaper")}</span>
                  <HelpTip ariaLabel={tr("settings.bgWallpaper")} text={tr("settings.bgWallpaperHint")} />
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <div className="relative inline-flex items-center">
                    <input
                      id={`${idPrefix}-upload-wallpaper`}
                      type="file"
                      accept="image/*"
                      disabled={uploadingWallpaper}
                      className="visually-hidden peer"
                      onChange={(e) => void handleUploadWallpaper(e)}
                    />
                    <label
                      htmlFor={`${idPrefix}-upload-wallpaper`}
                      className="inline-flex min-h-7 cursor-pointer items-center rounded-[6px] border border-input bg-background px-2.5 py-1 text-xs font-medium hover:bg-accent peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2 peer-focus-visible:outline-ring"
                    >
                      <Upload className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                      {uploadingWallpaper ? tr("common.loadingView") : tr("settings.bgUploadBtn")}
                    </label>
                  </div>
                  {wallpaperPreview ? (
                    <Button type="button" variant="ghost" size="sm" onClick={() => void handleRemoveWallpaper()}>
                      <Trash2 className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
                      {tr("settings.bgClearImage")}
                    </Button>
                  ) : null}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2" role="group" aria-label={tr("settings.bgWallpaper")}>
                {BACKGROUND_PRESETS.map((preset) => {
                  const selected = appearance.bgPreset === preset.id;
                  const label = locale === "zh-CN" ? preset.labelZh : preset.labelEn;
                  const previewGrad = resolvedTheme === "dark" ? preset.darkGradient : preset.lightGradient;
                  return (
                    <button
                      key={preset.id}
                      type="button"
                      aria-pressed={selected}
                      onClick={() => updateAppearance({ bgPreset: preset.id as BackgroundPresetId })}
                      className={[
                        "inline-flex items-center gap-2 rounded-[6px] border px-2.5 py-1 text-xs font-medium transition-colors",
                        selected
                          ? "border-primary bg-primary/15 text-primary"
                          : "border-border bg-background text-muted-foreground hover:text-foreground",
                      ].join(" ")}
                    >
                      <span
                        className="color-swatch-chip h-3.5 w-5 shrink-0 rounded-[3px] border border-border bg-muted"
                        style={previewGrad !== "none" ? { backgroundImage: previewGrad } : undefined}
                        aria-hidden="true"
                      />
                      <span>{label}</span>
                    </button>
                  );
                })}
                {wallpaperPreview ? (
                  <button
                    type="button"
                    aria-pressed={appearance.bgPreset === "custom"}
                    onClick={() => updateAppearance({ bgPreset: "custom" })}
                    className={[
                      "inline-flex items-center gap-2 rounded-[6px] border px-2.5 py-1 text-xs font-medium transition-colors",
                      appearance.bgPreset === "custom"
                        ? "border-primary bg-primary/15 text-primary"
                        : "border-border bg-background text-muted-foreground hover:text-foreground",
                    ].join(" ")}
                  >
                    <span
                      className="h-3.5 w-5 shrink-0 rounded-[3px] border border-border bg-cover bg-center"
                      style={{ backgroundImage: `url("${wallpaperPreview}")` }}
                      aria-hidden="true"
                    />
                    <span>{tr("settings.bgCustomImage")}</span>
                  </button>
                ) : null}
              </div>

              {appearance.bgPreset !== "none" && (appearance.bgPreset !== "custom" || Boolean(wallpaperPreview)) ? (
                <div className="grid grid-cols-1 gap-3 rounded-[8px] border border-border bg-muted/25 p-3 sm:grid-cols-2 lg:grid-cols-4 text-xs">
                  <label className="space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-muted-foreground">{tr("settings.bgBlur")}</span>
                      <span className="tabular-nums font-medium text-foreground">{appearance.bgBlur}px</span>
                    </div>
                    <Slider
                      min={0}
                      max={24}
                      step={1}
                      aria-label={tr("settings.bgBlur")}
                      value={appearance.bgBlur}
                      onChange={(e) => updateAppearance({ bgBlur: Number(e.target.value) })}
                    />
                  </label>
                  <label className="space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-muted-foreground">{tr("settings.glassBlur")}</span>
                      <span className="tabular-nums font-medium text-foreground">{appearance.glassBlur}px</span>
                    </div>
                    <Slider
                      min={0}
                      max={32}
                      step={1}
                      aria-label={tr("settings.glassBlur")}
                      value={appearance.glassBlur}
                      onChange={(e) => updateAppearance({ glassBlur: Number(e.target.value) })}
                    />
                  </label>
                  <label className="space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-muted-foreground">{tr("settings.bgDim")}</span>
                      <span className="tabular-nums font-medium text-foreground">{appearance.bgDim}%</span>
                    </div>
                    <Slider
                      min={0}
                      max={85}
                      step={1}
                      aria-label={tr("settings.bgDim")}
                      value={appearance.bgDim}
                      onChange={(e) => updateAppearance({ bgDim: Number(e.target.value) })}
                    />
                  </label>
                  <label className="space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-muted-foreground">{tr("settings.cardGlass")}</span>
                      <span className="tabular-nums font-medium text-foreground">{appearance.cardOpacity}%</span>
                    </div>
                    <Slider
                      min={20}
                      max={96}
                      step={1}
                      aria-label={tr("settings.cardGlass")}
                      value={appearance.cardOpacity}
                      onChange={(e) => updateAppearance({ cardOpacity: Number(e.target.value) })}
                    />
                  </label>
                </div>
              ) : null}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 border-t pt-3">
              <span className="text-xs font-medium text-muted-foreground">{tr("settings.nodeViewMode")}</span>
              <div className="flex items-center gap-2" role="group" aria-label={tr("settings.nodeViewMode")}>
                {(
                  [
                    { id: "grid", label: tr("proxies.viewGrid") },
                    { id: "list", label: tr("proxies.viewList") },
                  ] as const
                ).map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    aria-pressed={nodeViewMode === opt.id}
                    onClick={() => setNodeViewMode(opt.id)}
                    className={[
                      "rounded-[6px] border px-3 py-1.5 max-md:min-h-[var(--m-btn-sm-h)] text-xs font-medium transition-colors",
                      nodeViewMode === opt.id
                        ? "border-primary bg-primary/15 text-primary"
                        : "border-border bg-background text-muted-foreground hover:text-foreground",
                    ].join(" ")}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>

            {isAndroid ? (
              <>
                <div className="flex flex-wrap items-center justify-between gap-3 border-t pt-3">
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex items-center gap-1.5">
                      <label htmlFor={`${idPrefix}-android-autostart`} className="block text-xs font-medium text-foreground">
                        {tr("settings.autostart")}
                      </label>
                      <HelpTip ariaLabel={tr("settings.autostart")} text={tr("settings.androidAutostartDesc")} />
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => androidBridge.openVpnSettings()}
                    >
                      {tr("settings.openVpnSettings")}
                    </Button>
                    <Switch
                      id={`${idPrefix}-android-autostart`}
                      checked={androidBootAutostart}
                      onCheckedChange={(checked) => {
                        setAndroidBootAutostart(checked);
                        androidBridge.setBootAutostart(checked);
                        notify(
                          checked
                            ? locale === "zh-CN"
                              ? "已开启 Android 开机自动连接 VPN"
                              : "Android boot autostart enabled"
                            : locale === "zh-CN"
                              ? "已关闭 Android 开机自启"
                              : "Android boot autostart disabled",
                        );
                      }}
                    />
                  </div>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-3 border-t pt-3">
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex items-center gap-1.5">
                      <label htmlFor={`${idPrefix}-android-vpn-notif`} className="block text-xs font-medium text-foreground">
                        {tr("settings.androidVpnNotification")}
                      </label>
                      <HelpTip
                        ariaLabel={tr("settings.androidVpnNotification")}
                        text={tr("settings.androidVpnNotificationDesc")}
                      />
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => androidBridge.openNotificationSettings()}
                    >
                      {tr("settings.openNotificationSettings")}
                    </Button>
                    <Switch
                      id={`${idPrefix}-android-vpn-notif`}
                      checked={androidVpnNotification}
                      onCheckedChange={(checked) => {
                        setAndroidVpnNotification(checked);
                        androidBridge.setVpnNotificationEnabled(checked);
                        notify(
                          checked
                            ? tr("settings.androidVpnNotificationEnabledToast")
                            : tr("settings.androidVpnNotificationDisabledToast"),
                        );
                      }}
                    />
                  </div>
                </div>
              </>
            ) : autostartState && (autostartState.supported || autostartState.reason) ? (
              <div className="flex flex-wrap items-center justify-between gap-3 border-t pt-3">
                <div className="min-w-0 space-y-0.5">
                  <div className="flex items-center gap-1.5">
                    <label htmlFor={`${idPrefix}-autostart`} className="block text-xs font-medium text-foreground">
                      {tr("settings.autostart")}
                    </label>
                    <HelpTip
                      ariaLabel={tr("settings.autostart")}
                      text={
                        <div className="space-y-1">
                          <div>{autostartState.supported ? tr("settings.autostartDesc") : autostartState.reason}</div>
                          {autostartState.supported && autostartState.executable ? (
                            <div className="break-all font-mono text-[11px] text-muted-foreground">
                              {autostartState.executable}
                            </div>
                          ) : null}
                        </div>
                      }
                    />
                  </div>
                </div>
                {autostartState.supported && (
                  <div className="flex shrink-0 items-center gap-4">
                    <label className="flex cursor-pointer items-center gap-1.5 whitespace-nowrap text-xs text-muted-foreground">
                      <Checkbox
                        size="sm"
                        checked={autostartState.minimized}
                        disabled={savingAutostart}
                        onChange={(e) => {
                          const nextMin = e.target.checked;
                          if (autostartState.enabled) {
                            void handleAutostartUpdate(true, nextMin);
                          } else {
                            setAutostartState({ ...autostartState, minimized: nextMin });
                          }
                        }}
                      />
                      {tr("settings.autostartMinimized")}
                    </label>
                    <Switch
                      id={`${idPrefix}-autostart`}
                      checked={autostartState.enabled}
                      disabled={savingAutostart}
                      onCheckedChange={(checked) => void handleAutostartUpdate(checked, autostartState.minimized)}
                    />
                  </div>
                )}
              </div>
            ) : null}

            {/* Desktop GPU Hardware Rendering (hidden on Android/mobile) */}
            {!isAndroid ? (
            <div className="space-y-2.5 border-t pt-3">
              <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5 text-xs font-medium text-foreground">
                    <Monitor className="h-3.5 w-3.5 text-primary" aria-hidden="true" />
                    <span>{tr("settings.gpuTitle")}</span>
                    <HelpTip
                      ariaLabel={tr("settings.gpuTitle")}
                      text={gpuStatus ? tr("settings.gpuDesc") : tr("settings.gpuDesktopOnly")}
                    />
                    {gpuStatus?.cli_override ? (
                      <span className="rounded bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] text-amber-600 dark:text-amber-400">
                        CLI: {gpuStatus.cli_override}
                      </span>
                    ) : null}
                  </div>
                </div>

                <div className="flex shrink-0 flex-wrap items-center gap-1.5" role="group" aria-label={tr("settings.gpuTitle")}>
                  {(
                    [
                      { id: "auto", label: tr("settings.gpuAuto") },
                      { id: "on", label: tr("settings.gpuOn") },
                      { id: "off", label: tr("settings.gpuOff") },
                    ] as const
                  ).map((opt) => {
                    const selected = (gpuStatus?.configured_mode || "auto") === opt.id;
                    return (
                      <button
                        key={opt.id}
                        type="button"
                        disabled={!gpuStatus || savingGpu}
                        aria-pressed={selected}
                        onClick={() => void handleGpuModeChange(opt.id)}
                        className={[
                          "rounded-[6px] border px-2.5 py-1.5 max-md:min-h-[var(--m-btn-sm-h)] text-xs font-medium transition-colors disabled:opacity-50",
                          selected
                            ? "border-primary bg-primary/15 text-primary"
                            : "border-border bg-background text-muted-foreground hover:text-foreground",
                        ].join(" ")}
                      >
                        {opt.label}
                      </button>
                    );
                  })}
                </div>
              </div>

              {gpuStatus ? (
                <div className="flex flex-wrap items-center gap-2 rounded-[6px] border border-border bg-muted/40 px-3 py-2 mono-num text-[11px] text-muted-foreground">
                  <span>
                    {tr("settings.gpuEffective")}:{" "}
                    <strong className={gpuStatus.active ? "text-primary" : "text-foreground"}>
                      {gpuStatus.active ? "GPU Active" : "Software"} ({gpuStatus.effective_mode})
                    </strong>
                  </span>
                  <span>·</span>
                  <span>{gpuStatus.session}</span>
                  <span>·</span>
                  <span>{gpuStatus.vendor}</span>
                  {gpuStatus.detail ? <span>({gpuStatus.detail})</span> : null}
                </div>
              ) : null}
            </div>
            ) : null}

            {/* Default Connection Table Columns (desktop table only; hidden on mobile card view) */}
            <div className="hidden md:block space-y-2 border-t border-border pt-3">
              <div className="text-xs font-medium text-foreground">{tr("settings.connColumnsTitle")}</div>
              <div className="flex flex-wrap gap-1.5">
                {ALL_CONNECTION_COLUMNS.map((colId) => {
                  const active = connectionColumns.includes(colId);
                  return (
                    <button
                      key={colId}
                      type="button"
                      aria-pressed={active}
                      onClick={() => toggleDefaultConnCol(colId)}
                      className={[
                        "badge-radius border px-2 py-1 max-md:min-h-10 text-xs font-medium transition-colors",
                        active
                          ? "border-primary bg-primary/15 text-primary"
                          : "border-border bg-background text-muted-foreground hover:text-foreground",
                      ].join(" ")}
                    >
                      {tr(CONN_COL_LABELS[colId])}
                    </button>
                  );
                })}
              </div>
            </div>
          </CardContent>
        </Card>
      </section>

      {/* Unified Transparent Proxy (TPROXY / TUN) Management (OpenWrt Router & Linux Desktop) */}
      {routerTProxySupported ? (
        <section id="settings-tproxy" tabIndex={-1} className="scroll-mt-24 outline-none">
          {!tproxyDraft ? (
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="flex items-center gap-2 text-base">
                  <Shield className="h-5 w-5 text-primary" aria-hidden="true" />
                  <span>{tr("settings.desktopTproxyTitle")}</span>
                </CardTitle>
              </CardHeader>
              <CardContent className="text-xs text-muted-foreground">{tr("common.loadingView")}</CardContent>
            </Card>
          ) : (() => {
            const isDesktopLinuxTProxy = tproxyStatus?.backend_type === "linux-desktop";
            return (
          <Card className={tproxyStatus?.active ? "border-emerald-500/35" : ""}>
            <CardHeader className="flex flex-col gap-3 pb-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="min-w-0 space-y-1">
                <CardTitle className="flex items-center gap-2 text-base">
                  <Shield className="h-5 w-5 text-primary" aria-hidden="true" />
                  <span>{isDesktopLinuxTProxy ? tr("settings.desktopTproxyTitle") : tr("settings.tproxyTitle")}</span>
                </CardTitle>
                <p className="text-xs text-muted-foreground">
                  {isDesktopLinuxTProxy ? tr("settings.desktopTproxyDesc") : tr("settings.tproxyDesc")}
                </p>
              </div>
              <div className="flex shrink-0 flex-wrap items-center gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={reloadingTProxy || savingTProxy}
                  onClick={() => void handleReloadRouterTProxy()}
                >
                  <RefreshCw className={`mr-1.5 h-3.5 w-3.5 ${reloadingTProxy ? "animate-spin" : ""}`} aria-hidden="true" />
                  {tr("settings.tproxyReload")}
                </Button>
                <Switch
                  aria-label={isDesktopLinuxTProxy ? tr("settings.desktopTproxyTitle") : tr("settings.tproxyTitle")}
                  checked={Boolean(tproxyDraft.enabled)}
                  disabled={savingTProxy}
                  onCheckedChange={(checked) => void handleToggleRouterTProxyEnabled(checked)}
                />
              </div>
            </CardHeader>
            <CardContent className="space-y-4 text-xs">
              {/* Live Diagnostics Strip */}
              {tproxyStatus ? (
                <div className="flex flex-wrap items-center gap-2 rounded-[10px] border border-border bg-muted/30 p-2.5">
                  <span
                    className={`badge-radius border px-2 py-0.5 font-medium ${
                      tproxyStatus.active
                        ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                        : "border-border bg-background text-muted-foreground"
                    }`}
                  >
                    {tproxyStatus.active ? tr("status.active") : tr("status.stopped")}
                  </span>
                  <span className="badge-radius border border-primary/35 bg-primary/10 px-2 py-0.5 font-mono font-medium text-primary">
                    {((tproxyStatus.mode || tproxyDraft.mode || "tproxy") as string).toUpperCase()}
                  </span>
                  {isDesktopLinuxTProxy ? (
                    <span className="badge-radius border border-border bg-background px-2 py-0.5 font-mono text-muted-foreground">
                      {tproxyDraft.mode === "tproxy" ? `nftables :${tproxyDraft.tproxy_port}` : "prismray0"}
                    </span>
                  ) : (
                    <span className="badge-radius border border-border bg-background px-2 py-0.5 font-mono text-muted-foreground">
                      {tr("settings.tproxyStatusIptables", { count: tproxyStatus.iptables_rules })}
                    </span>
                  )}
                  <span
                    className={`badge-radius border px-2 py-0.5 font-medium ${
                      tproxyStatus.ip_rule_present
                        ? "border-primary/35 bg-primary/10 text-primary"
                        : "border-border bg-background text-muted-foreground"
                    }`}
                  >
                    {tr("settings.tproxyStatusIpRule")}: {tproxyStatus.ip_rule_present ? "OK" : "--"}
                  </span>
                  {(tproxyStatus.mode || tproxyDraft.mode || "tproxy").startsWith("tun-") ? (
                    <span
                      className={`badge-radius border px-2 py-0.5 font-medium ${
                        tproxyStatus.tun_ready
                          ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                          : "border-border bg-background text-muted-foreground"
                      }`}
                    >
                      {tr("settings.tproxyStatusTunReady")}: {tproxyStatus.tun_ready ? "UP" : "--"}
                    </span>
                  ) : null}
                  {!isDesktopLinuxTProxy ? (
                    <>
                      <span
                        className={`badge-radius border px-2 py-0.5 font-medium ${
                          tproxyStatus.dnsmasq_active
                            ? "border-primary/35 bg-primary/10 text-primary"
                            : "border-border bg-background text-muted-foreground"
                        }`}
                      >
                        {tr("settings.tproxyStatusDnsmasq")}: {tproxyStatus.dnsmasq_active ? "OK" : "--"}
                      </span>
                      <span
                        className={`badge-radius border px-2 py-0.5 font-medium ${
                          tproxyStatus.backup_present
                            ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                            : "border-border bg-background text-muted-foreground"
                        }`}
                      >
                        {tr("settings.tproxyStatusBackup")}: {tproxyStatus.backup_present ? "OK" : "--"}
                      </span>
                    </>
                  ) : null}
                  {isDesktopLinuxTProxy && (tproxyStatus.lan_relay_active || tproxyDraft.lan_relay_enabled) ? (
                    <span
                      className={`badge-radius border px-2 py-0.5 font-medium ${
                        tproxyStatus.lan_relay_active
                          ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                          : "border-border bg-background text-muted-foreground"
                      }`}
                    >
                      {tr("settings.tproxyStatusLanRelay")}: {tproxyStatus.lan_relay_active ? "ON" : "--"}
                    </span>
                  ) : null}
                  {tproxyStatus.block_ipv6_active ? (
                    <span className="badge-radius border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 font-medium text-emerald-700 dark:text-emerald-300">
                      {tr("settings.tproxyStatusBlockV6")}: ON
                    </span>
                  ) : null}
                  {tproxyStatus.last_error ? (
                    <span className="text-destructive">{tproxyStatus.last_error}</span>
                  ) : null}
                </div>
              ) : null}

              {/* Linux Desktop Privilege Authorization Banner */}
              {isDesktopLinuxTProxy && tproxyStatus && !tproxyStatus.privilege_ready ? (
                <div className="flex flex-col gap-2 rounded-[10px] border border-amber-500/35 bg-amber-500/10 p-3 sm:flex-row sm:items-center sm:justify-between">
                  <p className="text-[11px] leading-snug text-amber-800 dark:text-amber-200">
                    {tr("settings.desktopTproxyPrivilegeNeeded")}
                  </p>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={authorizingDesktopTProxy}
                    onClick={() => void handleAuthorizeDesktopTProxy()}
                  >
                    <ShieldCheck className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                    {tr("overview.authorizeTun")}
                  </Button>
                </div>
              ) : null}

              {/* Closed-Source mtkhnat Guardrail Strip */}
              {tproxyStatus?.hwnat_present ? (
                <div className="flex flex-col gap-2.5 rounded-[10px] border border-border bg-muted/20 p-3 sm:flex-row sm:items-center sm:justify-between">
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex items-center gap-2 font-semibold text-foreground">
                      <span>{tr("settings.tproxyHwnatTitle")}</span>
                      <span
                        className={`badge-radius border px-1.5 py-0.5 text-[10px] font-medium ${
                          tproxyStatus.hwnat_enabled
                            ? "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300"
                            : "border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                        }`}
                      >
                        {tproxyStatus.hwnat_enabled
                          ? tr("overview.tproxyHwnatOnBadge")
                          : tr("overview.tproxyHwnatOffBadge")}
                      </span>
                    </div>
                    <p className="text-[11px] leading-snug text-muted-foreground">{tr("settings.tproxyHwnatHint")}</p>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    {tproxyStatus.hwnat_enabled ? (
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={togglingHwnat}
                        onClick={() => void handleToggleRouterHWNAT(false)}
                      >
                        {tr("settings.tproxyHwnatDisableBtn")}
                      </Button>
                    ) : (
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={togglingHwnat || Boolean(tproxyDraft.enabled)}
                        title={
                          tproxyDraft.enabled
                            ? locale === "zh-CN"
                              ? "请先关闭 TPROXY 后再恢复 mtkhnat"
                              : "Disable TPROXY before restoring mtkhnat"
                            : undefined
                        }
                        onClick={() => void handleToggleRouterHWNAT(true)}
                      >
                        {tr("settings.tproxyHwnatRestoreBtn")}
                      </Button>
                    )}
                  </div>
                </div>
              ) : null}

              {/* TPROXY / TUN Configuration Form */}
              {(() => {
                const currentMode: RouterTransparentMode =
                  tproxyDraft.mode === "tun-system" ||
                  tproxyDraft.mode === "tun-gvisor" ||
                  tproxyDraft.mode === "tun-mixed"
                    ? tproxyDraft.mode
                    : "tproxy";
                const isTunMode = currentMode !== "tproxy";
                const tunDevReady = tproxyStatus?.has_tun_device !== false;
                const gvisorReady = tproxyStatus?.has_gvisor !== false;
                const previewCidrs = computeIPv4RangeCIDRs(
                  tproxyDraft.bypass_start_ip,
                  tproxyDraft.bypass_end_ip,
                  tproxyDraft.lan_subnet,
                );
                return (
                  <form onSubmit={(e) => void handleSaveRouterTProxy(e)} className="space-y-4">
                    {/* Visual 4-Card Transparent Proxy Engine Selector */}
                    <div className="space-y-2.5 rounded-[10px] border border-border bg-muted/20 p-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span id={`${idPrefix}-tproxy-mode-label`} className="font-semibold text-foreground">
                          {tr("settings.tproxyModeLabel")}
                        </span>
                        {!tunDevReady ? (
                          <span className="text-[11px] text-amber-600 dark:text-amber-400">
                            {tr("settings.tproxyTunDeviceUnavailable")}
                          </span>
                        ) : !gvisorReady ? (
                          <span className="text-[11px] text-amber-600 dark:text-amber-400">
                            {tr("settings.tproxyGvisorUnavailable")}
                          </span>
                        ) : null}
                      </div>
                      <div
                        role="radiogroup"
                        aria-labelledby={`${idPrefix}-tproxy-mode-label`}
                        className="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4"
                      >
                        {(
                          [
                            {
                              id: "tproxy" as RouterTransparentMode,
                              title: tr("settings.tproxyCardTproxyTitle"),
                              badge: tr("settings.tproxyCardTproxyBadge"),
                              desc: tr("settings.tproxyCardTproxyDesc"),
                              disabled: false,
                            },
                            {
                              id: "tun-system" as RouterTransparentMode,
                              title: tr("settings.tproxyCardSystemTitle"),
                              badge: tr("settings.tproxyCardSystemBadge"),
                              desc: tr("settings.tproxyCardSystemDesc"),
                              disabled: !tunDevReady,
                            },
                            {
                              id: "tun-gvisor" as RouterTransparentMode,
                              title: tr("settings.tproxyCardGvisorTitle"),
                              badge: tr("settings.tproxyCardGvisorBadge"),
                              desc: tr("settings.tproxyCardGvisorDesc"),
                              disabled: !tunDevReady || !gvisorReady,
                            },
                            {
                              id: "tun-mixed" as RouterTransparentMode,
                              title: tr("settings.tproxyCardMixedTitle"),
                              badge: tr("settings.tproxyCardMixedBadge"),
                              desc: tr("settings.tproxyCardMixedDesc"),
                              disabled: !tunDevReady || !gvisorReady,
                            },
                          ] as const
                        ).map((opt) => {
                          const selected = currentMode === opt.id;
                          return (
                            <button
                              key={opt.id}
                              type="button"
                              role="radio"
                              aria-checked={selected}
                              disabled={opt.disabled || savingTProxy}
                              onClick={() =>
                                setTproxyDraft((prev) => (prev ? { ...prev, mode: opt.id } : prev))
                              }
                              className={[
                                "flex flex-col items-start gap-1 rounded-[8px] border p-2.5 text-left transition-all disabled:cursor-not-allowed disabled:opacity-45",
                                selected
                                  ? "border-primary bg-primary/10 ring-1 ring-primary/30"
                                  : "border-border bg-background hover:border-primary/40 hover:bg-muted/35",
                              ].join(" ")}
                            >
                              <div className="flex w-full items-center justify-between gap-1.5">
                                <span className={`font-mono text-xs font-semibold ${selected ? "text-primary" : "text-foreground"}`}>
                                  {opt.title}
                                </span>
                                {selected ? (
                                  <Check className="h-3.5 w-3.5 shrink-0 text-primary" aria-hidden="true" />
                                ) : null}
                              </div>
                              <span
                                className={[
                                  "badge-radius border px-1.5 py-0.5 text-[10px] font-medium",
                                  selected
                                    ? "border-primary/35 bg-primary/15 text-primary"
                                    : "border-border bg-muted/50 text-muted-foreground",
                                ].join(" ")}
                              >
                                {opt.badge}
                              </span>
                              <span className="text-[11px] leading-snug text-muted-foreground">
                                {opt.desc}
                              </span>
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    {/* Quick Outbound Default Interface Picker (Multi-NIC Guard) */}
                    {settingsDraft ? (
                      <div className="space-y-2 rounded-[10px] border border-border bg-muted/20 p-3">
                        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                          <div className="flex items-center gap-1.5 font-semibold text-foreground">
                            <Network className="h-3.5 w-3.5 text-primary" aria-hidden="true" />
                            <span>{tr("settings.outboundInterfaceQuickLabel")}</span>
                          </div>
                          <div className="w-full sm:w-72">
                            <Select
                              size="sm"
                              aria-label={tr("settings.defaultInterface")}
                              disabled={savingSettings}
                              value={(settingsDraft.sing_box.default_interface || "").trim()}
                              onChange={(e) => void handleQuickDefaultInterfaceChange(e.target.value)}
                            >
                              <option value="">
                                {tr("settings.interfaceAutoDetect")}
                                {status?.primary_default_interface
                                  ? ` (${tr("settings.primaryDefaultRouteTag")}: ${status.primary_default_interface})`
                                  : ""}
                              </option>
                              {networkInterfaces
                                .filter((nic) => !nic.loopback)
                                .map((nic) => {
                                  const addrLabel =
                                    (nic.ipv4 && nic.ipv4[0]) || (nic.ipv6 && nic.ipv6[0]) || "no IP";
                                  const routeTag = nic.is_primary_default
                                    ? ` [${tr("settings.primaryDefaultRouteTag")} · m${nic.default_route_metric ?? 0}]`
                                    : nic.has_default_route
                                      ? ` [gw · m${nic.default_route_metric ?? 0}]`
                                      : "";
                                  return (
                                    <option key={`eng-iface-${nic.name}`} value={nic.name}>
                                      {nic.name} · {addrLabel}
                                      {routeTag}
                                      {nic.up ? "" : " (DOWN)"}
                                    </option>
                                  );
                                })}
                            </Select>
                          </div>
                        </div>
                        {status?.default_interface_fallback ? (
                          <p className="rounded-[6px] border border-amber-500/35 bg-amber-500/10 px-2.5 py-1.5 text-[11px] leading-snug text-amber-800 dark:text-amber-200">
                            {tr("settings.multiNicFallbackWarning", {
                              configured: (settingsDraft.sing_box.default_interface || "").trim(),
                              effective: status.effective_default_interface || "auto",
                            })}
                          </p>
                        ) : status?.multi_nic_detected && !(settingsDraft.sing_box.default_interface || "").trim() ? (
                          <p className="rounded-[6px] border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1.5 text-[11px] leading-snug text-emerald-800 dark:text-emerald-200">
                            {tr("settings.multiNicWarning", {
                              count: status.physical_ipv4_count || 2,
                              primary: status.effective_default_interface || status.primary_default_interface || "auto",
                            })}
                          </p>
                        ) : null}
                      </div>
                    ) : null}

                    {/* Linux Desktop Opt-In LAN Transparent Relay (Side-Router Mode) */}
                    {isDesktopLinuxTProxy ? (
                      <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-border bg-muted/20 p-3">
                        <div className="min-w-0 flex-1 space-y-0.5">
                          <div className="font-semibold text-foreground">{tr("settings.desktopLanRelayTitle")}</div>
                          <p className="text-[11px] leading-snug text-muted-foreground">
                            {tr("settings.desktopLanRelayDesc")}
                          </p>
                        </div>
                        <Switch
                          className="shrink-0"
                          aria-label={tr("settings.desktopLanRelayTitle")}
                          checked={Boolean(tproxyDraft.lan_relay_enabled)}
                          onCheckedChange={(checked) =>
                            setTproxyDraft((prev) => {
                              if (!prev) return prev;
                              if (!checked) {
                                return { ...prev, lan_relay_enabled: false };
                              }
                              const nonLo = networkInterfaces.filter((n) => !n.loopback && n.up);
                              const physUp = nonLo.filter((n) => !n.is_virtual);
                              const candidates = physUp.length > 0 ? physUp : nonLo;
                              const chosenNic =
                                candidates.find((n) => n.name === prev.lan_iface) ||
                                candidates.find((n) => (n.ipv4_subnets?.length ?? 0) > 0) ||
                                candidates[0];
                              const nextIface = prev.lan_iface?.trim() || chosenNic?.name || "eth0";
                              const nextSubnet =
                                prev.lan_subnet?.trim() && prev.lan_iface?.trim()
                                  ? prev.lan_subnet
                                  : chosenNic?.ipv4_subnets?.[0] || prev.lan_subnet || "192.168.1.0/24";
                              return {
                                ...prev,
                                lan_relay_enabled: true,
                                lan_iface: nextIface,
                                lan_subnet: nextSubnet,
                                dns_port: prev.dns_port > 0 ? prev.dns_port : 1053,
                              };
                            })
                          }
                        />
                      </div>
                    ) : null}

                    {!isDesktopLinuxTProxy || Boolean(tproxyDraft.lan_relay_enabled) ? (
                      <>
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                      <div className="space-y-1">
                        <label htmlFor={`${idPrefix}-tproxy-iface`} className="block text-muted-foreground">
                          {tr("settings.tproxyLanIface")}
                        </label>
                        <Select
                          id={`${idPrefix}-tproxy-iface`}
                          size="sm"
                          value={tproxyDraft.lan_iface}
                          onChange={(e) => {
                            const nextIface = e.target.value;
                            const matchedNic = networkInterfaces.find((n) => n.name === nextIface);
                            const detectedSubnet = matchedNic?.ipv4_subnets?.[0];
                            setTproxyDraft((prev) =>
                              prev
                                ? {
                                    ...prev,
                                    lan_iface: nextIface,
                                    lan_subnet: detectedSubnet || prev.lan_subnet,
                                  }
                                : prev,
                            );
                          }}
                        >
                          {!networkInterfaces.some((n) => n.name === tproxyDraft.lan_iface) ? (
                            <option value={tproxyDraft.lan_iface}>{tproxyDraft.lan_iface}</option>
                          ) : null}
                          {networkInterfaces
                            .filter((nic) => !nic.loopback)
                            .map((nic) => (
                              <option key={`tp-nic-${nic.name}`} value={nic.name}>
                                {nic.name}
                                {nic.ipv4?.[0] ? ` · ${nic.ipv4[0]}` : ""}
                              </option>
                            ))}
                        </Select>
                      </div>
                      <div className="space-y-1">
                        <label htmlFor={`${idPrefix}-tproxy-subnet`} className="block text-muted-foreground">
                          {tr("settings.tproxyLanSubnet")}
                        </label>
                        <Input
                          id={`${idPrefix}-tproxy-subnet`}
                          className="font-mono text-xs"
                          autoCorrect="off"
                          autoCapitalize="none"
                          spellCheck={false}
                          value={tproxyDraft.lan_subnet}
                          onChange={(e) => setTproxyDraft((prev) => (prev ? { ...prev, lan_subnet: e.target.value } : prev))}
                        />
                      </div>
                      <div className="space-y-1">
                        <label htmlFor={`${idPrefix}-tproxy-start`} className="block text-muted-foreground">
                          {tr("settings.tproxyBypassStart")}
                        </label>
                        <Input
                          id={`${idPrefix}-tproxy-start`}
                          className="font-mono text-xs"
                          autoCorrect="off"
                          autoCapitalize="none"
                          spellCheck={false}
                          value={tproxyDraft.bypass_start_ip}
                          onChange={(e) =>
                            setTproxyDraft((prev) => (prev ? { ...prev, bypass_start_ip: e.target.value } : prev))
                          }
                        />
                      </div>
                      <div className="space-y-1">
                        <label htmlFor={`${idPrefix}-tproxy-end`} className="block text-muted-foreground">
                          {tr("settings.tproxyBypassEnd")}
                        </label>
                        <Input
                          id={`${idPrefix}-tproxy-end`}
                          className="font-mono text-xs"
                          autoCorrect="off"
                          autoCapitalize="none"
                          spellCheck={false}
                          value={tproxyDraft.bypass_end_ip}
                          onChange={(e) =>
                            setTproxyDraft((prev) => (prev ? { ...prev, bypass_end_ip: e.target.value } : prev))
                          }
                        />
                      </div>
                    </div>

                    {/* Live CIDR Decomposition Preview */}
                    {(() => {
                      const hasStart = Boolean(tproxyDraft.bypass_start_ip.trim());
                      const hasEnd = Boolean(tproxyDraft.bypass_end_ip.trim());
                      const bypassInvalid = (hasStart !== hasEnd) || (hasStart && hasEnd && previewCidrs.length === 0);
                      return (
                        <div className="space-y-1.5 rounded-[8px] border border-primary/25 bg-primary/5 px-3 py-2">
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-[11px] font-medium text-foreground">{tr("settings.tproxyCidrPreview")}</span>
                            {hasStart || hasEnd ? (
                              <button
                                type="button"
                                onClick={() =>
                                  setTproxyDraft((prev) =>
                                    prev ? { ...prev, bypass_start_ip: "", bypass_end_ip: "", bypass_src_cidrs: [] } : prev,
                                  )
                                }
                                className="text-[11px] font-medium text-primary hover:underline"
                              >
                                {tr("settings.tproxyClearBypass")}
                              </button>
                            ) : null}
                          </div>
                          <div className="flex flex-wrap gap-1.5">
                            {previewCidrs.length > 0 ? (
                              previewCidrs.map((cidr) => (
                                <span
                                  key={cidr}
                                  className="badge-radius border border-primary/30 bg-background px-2 py-0.5 font-mono text-[11px] text-primary"
                                >
                                  {cidr}
                                </span>
                              ))
                            ) : bypassInvalid ? (
                              <span className="text-[11px] text-destructive">{tr("settings.tproxyBypassInvalid")}</span>
                            ) : (
                              <span className="text-[11px] text-muted-foreground">{tr("settings.tproxyBypassEmpty")}</span>
                            )}
                          </div>
                        </div>
                      );
                    })()}

                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <div className="space-y-1">
                        <label htmlFor={`${idPrefix}-tproxy-extra-src`} className="block text-muted-foreground">
                          {tr("settings.tproxyExtraBypassSrc")}
                        </label>
                        <Input
                          id={`${idPrefix}-tproxy-extra-src`}
                          className="font-mono text-xs"
                          placeholder="192.168.8.150/32"
                          autoCorrect="off"
                          autoCapitalize="none"
                          spellCheck={false}
                          value={tproxyExtraSrcText}
                          onChange={(e) => setTproxyExtraSrcText(e.target.value)}
                        />
                      </div>
                      <div className="space-y-1">
                        <label htmlFor={`${idPrefix}-tproxy-extra-dst`} className="block text-muted-foreground">
                          {tr("settings.tproxyExtraBypassDst")}
                        </label>
                        <Input
                          id={`${idPrefix}-tproxy-extra-dst`}
                          className="font-mono text-xs"
                          placeholder="198.51.100.0/24"
                          autoCorrect="off"
                          autoCapitalize="none"
                          spellCheck={false}
                          value={tproxyExtraDstText}
                          onChange={(e) => setTproxyExtraDstText(e.target.value)}
                        />
                      </div>
                    </div>
                      </>
                    ) : (
                      <div className="space-y-1">
                        <label htmlFor={`${idPrefix}-tproxy-extra-dst-desk`} className="block text-muted-foreground">
                          {tr("settings.tproxyExtraBypassDst")}
                        </label>
                        <Input
                          id={`${idPrefix}-tproxy-extra-dst-desk`}
                          className="font-mono text-xs"
                          placeholder="198.51.100.0/24, 192.168.10.0/24"
                          autoCorrect="off"
                          autoCapitalize="none"
                          spellCheck={false}
                          value={tproxyExtraDstText}
                          onChange={(e) => setTproxyExtraDstText(e.target.value)}
                        />
                      </div>
                    )}

                    <div
                      className={`grid grid-cols-1 gap-3 sm:grid-cols-2 ${
                        !isDesktopLinuxTProxy || Boolean(tproxyDraft.lan_relay_enabled)
                          ? "lg:grid-cols-5"
                          : "lg:grid-cols-4"
                      }`}
                    >
                      <div className="space-y-1">
                        <label htmlFor={`${idPrefix}-tproxy-port`} className="block text-muted-foreground">
                          {tr("settings.tproxyPort")}
                        </label>
                        <Input
                          id={`${idPrefix}-tproxy-port`}
                          type="number"
                          disabled={isTunMode}
                          title={isTunMode ? tr("settings.tproxyPortUnusedInTun") : undefined}
                          className="font-mono text-xs"
                          value={tproxyDraft.tproxy_port}
                          onChange={(e) =>
                            setTproxyDraft((prev) =>
                              prev ? { ...prev, tproxy_port: Number(e.target.value) } : prev,
                            )
                          }
                        />
                      </div>
                      {!isDesktopLinuxTProxy || Boolean(tproxyDraft.lan_relay_enabled) ? (
                        <div className="space-y-1">
                          <label htmlFor={`${idPrefix}-tproxy-dns-port`} className="block text-muted-foreground">
                            {tr("settings.tproxyDnsPort")}
                          </label>
                          <Input
                            id={`${idPrefix}-tproxy-dns-port`}
                            type="number"
                            disabled={!tproxyDraft.dns_enabled}
                            className="font-mono text-xs"
                            value={tproxyDraft.dns_port}
                            onChange={(e) =>
                              setTproxyDraft((prev) =>
                                prev ? { ...prev, dns_port: Number(e.target.value) } : prev,
                              )
                            }
                          />
                        </div>
                      ) : null}
                      <div className="space-y-1">
                        <label htmlFor={`${idPrefix}-tproxy-fwmark`} className="block text-muted-foreground">
                          {tr("settings.tproxyFwmark")}
                        </label>
                        <Input
                          id={`${idPrefix}-tproxy-fwmark`}
                          className="font-mono text-xs"
                          value={tproxyDraft.fwmark}
                          onChange={(e) => setTproxyDraft((prev) => (prev ? { ...prev, fwmark: e.target.value } : prev))}
                        />
                      </div>
                      <div className="space-y-1">
                        <label htmlFor={`${idPrefix}-tproxy-table`} className="block text-muted-foreground">
                          {tr("settings.tproxyRouteTable")}
                        </label>
                        <Input
                          id={`${idPrefix}-tproxy-table`}
                          type="number"
                          className="font-mono text-xs"
                          value={tproxyDraft.route_table}
                          onChange={(e) =>
                            setTproxyDraft((prev) =>
                              prev ? { ...prev, route_table: Number(e.target.value) } : prev,
                            )
                          }
                        />
                      </div>
                      <div className="space-y-1">
                        <label htmlFor={`${idPrefix}-tproxy-pref`} className="block text-muted-foreground">
                          {tr("settings.tproxyRoutePref")}
                        </label>
                        <Input
                          id={`${idPrefix}-tproxy-pref`}
                          type="number"
                          className="font-mono text-xs"
                          value={tproxyDraft.route_pref}
                          onChange={(e) =>
                            setTproxyDraft((prev) =>
                              prev ? { ...prev, route_pref: Number(e.target.value) } : prev,
                            )
                          }
                        />
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-3 rounded-[8px] border border-border/70 bg-muted/20 px-3 py-2">
                      <label htmlFor={`${idPrefix}-tproxy-dns-en`} className="font-medium text-foreground">
                        {isDesktopLinuxTProxy ? tr("settings.desktopTproxyDnsHijack") : tr("settings.tproxyDnsEnabled")}
                      </label>
                      <Switch
                        id={`${idPrefix}-tproxy-dns-en`}
                        checked={Boolean(tproxyDraft.dns_enabled)}
                        onCheckedChange={(checked) =>
                          setTproxyDraft((prev) => (prev ? { ...prev, dns_enabled: checked } : prev))
                        }
                      />
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-3 rounded-[8px] border border-border/70 bg-muted/20 px-3 py-2">
                      <div className="flex min-w-0 items-center gap-1.5">
                        <label htmlFor={`${idPrefix}-tproxy-block-v6`} className="font-medium text-foreground">
                          {tr("settings.tproxyBlockIpv6")}
                        </label>
                        <HelpTip
                          ariaLabel={tr("settings.tproxyBlockIpv6")}
                          text={tr("settings.tproxyBlockIpv6Hint")}
                        />
                      </div>
                      <Switch
                        id={`${idPrefix}-tproxy-block-v6`}
                        checked={
                          tproxyDraft.block_ipv6 !== undefined
                            ? Boolean(tproxyDraft.block_ipv6)
                            : routing?.disable_ipv6 !== false
                        }
                        onCheckedChange={(checked) =>
                          setTproxyDraft((prev) => (prev ? { ...prev, block_ipv6: checked } : prev))
                        }
                      />
                    </div>

                    {!isDesktopLinuxTProxy ? (
                      <div className="space-y-2.5 rounded-[8px] border border-border/70 bg-muted/20 p-3">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex min-w-0 items-center gap-1.5">
                            <label htmlFor={`${idPrefix}-tproxy-mem-profile`} className="font-medium text-foreground">
                              {tr("settings.tproxyMemProfile")}
                            </label>
                            <HelpTip
                              ariaLabel={tr("settings.tproxyMemProfile")}
                              text={tr("settings.tproxyMemProfileHint")}
                            />
                          </div>
                          {tproxyStatus?.effective_core_gomemlimit ? (
                            <span className="badge-radius border border-border bg-background px-2 py-0.5 font-mono text-[10px] text-muted-foreground">
                              {tproxyStatus.mem_total_mb ? `${tproxyStatus.mem_total_mb}MiB · ` : ""}
                              {tproxyStatus.effective_server_gomemlimit || "-"}/{tproxyStatus.effective_core_gomemlimit} · GC={tproxyStatus.effective_go_gc || "-"}
                            </span>
                          ) : null}
                        </div>
                        <Select
                          id={`${idPrefix}-tproxy-mem-profile`}
                          size="sm"
                          value={tproxyDraft.mem_profile || "auto"}
                          onChange={(e) => {
                            const next = e.target.value as "auto" | "low" | "balanced" | "performance" | "custom";
                            setTproxyDraft((prev) =>
                              prev
                                ? {
                                    ...prev,
                                    mem_profile: next,
                                    ...(next === "custom"
                                      ? {
                                          server_gomemlimit:
                                            prev.server_gomemlimit || tproxyStatus?.effective_server_gomemlimit || "32MiB",
                                          core_gomemlimit:
                                            prev.core_gomemlimit || tproxyStatus?.effective_core_gomemlimit || "64MiB",
                                          go_gc: prev.go_gc || tproxyStatus?.effective_go_gc || 60,
                                        }
                                      : {}),
                                  }
                                : prev,
                            );
                          }}
                        >
                          <option value="auto">{tr("settings.tproxyMemAuto")}</option>
                          <option value="low">{tr("settings.tproxyMemLow")}</option>
                          <option value="balanced">{tr("settings.tproxyMemBalanced")}</option>
                          <option value="performance">{tr("settings.tproxyMemPerformance")}</option>
                          <option value="custom">{tr("settings.tproxyMemCustom")}</option>
                        </Select>
                        {(tproxyDraft.mem_profile || "auto") === "custom" ? (
                          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                            <div className="space-y-1">
                              <label htmlFor={`${idPrefix}-tproxy-srv-mem`} className="block text-[11px] font-medium text-muted-foreground">
                                {tr("settings.tproxyServerMem")}
                              </label>
                              <Input
                                id={`${idPrefix}-tproxy-srv-mem`}
                                className="font-mono text-xs"
                                placeholder="32MiB"
                                value={tproxyDraft.server_gomemlimit || ""}
                                onChange={(e) =>
                                  setTproxyDraft((prev) => (prev ? { ...prev, server_gomemlimit: e.target.value } : prev))
                                }
                              />
                            </div>
                            <div className="space-y-1">
                              <label htmlFor={`${idPrefix}-tproxy-core-mem`} className="block text-[11px] font-medium text-muted-foreground">
                                {tr("settings.tproxyCoreMem")}
                              </label>
                              <Input
                                id={`${idPrefix}-tproxy-core-mem`}
                                className="font-mono text-xs"
                                placeholder="64MiB"
                                value={tproxyDraft.core_gomemlimit || ""}
                                onChange={(e) =>
                                  setTproxyDraft((prev) => (prev ? { ...prev, core_gomemlimit: e.target.value } : prev))
                                }
                              />
                            </div>
                            <div className="space-y-1">
                              <label htmlFor={`${idPrefix}-tproxy-gogc`} className="block text-[11px] font-medium text-muted-foreground">
                                {tr("settings.tproxyGoGC")}
                              </label>
                              <Input
                                id={`${idPrefix}-tproxy-gogc`}
                                type="number"
                                min={20}
                                max={200}
                                className="font-mono text-xs"
                                value={tproxyDraft.go_gc ?? 60}
                                onChange={(e) =>
                                  setTproxyDraft((prev) =>
                                    prev ? { ...prev, go_gc: Number(e.target.value) || 0 } : prev,
                                  )
                                }
                              />
                            </div>
                          </div>
                        ) : null}
                      </div>
                    ) : null}

                    <div className="flex flex-wrap items-center gap-2">
                      <Button type="submit" size="sm" disabled={savingTProxy}>
                        <Save className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                        {tr("action.save")}
                      </Button>
                    </div>
                  </form>
                );
              })()}
            </CardContent>
          </Card>
            );
          })()}
        </section>
      ) : null}

      {/* Multi-Listener CRUD */}
      <section id="settings-listeners" tabIndex={-1} className="scroll-mt-20 outline-none">
      <Card>
        <CardHeader className="flex flex-row items-center justify-between gap-2 pb-3">
          <CardTitle className="flex items-center gap-2 text-base">
            <Server className="h-5 w-5 text-primary" aria-hidden="true" />
            {tr("settings.listeners")}
          </CardTitle>
          <Button type="button" variant="outline" size="sm" onClick={() => void handleApplyListeners()}>
            {tr("settings.applyListeners")}
          </Button>
        </CardHeader>
        <CardContent className="space-y-4">
          <form onSubmit={(e) => void handleAddListener(e)} className="space-y-2.5 rounded-[10px] border border-border bg-muted/25 p-3">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-[1.2fr_0.8fr_1fr_0.7fr]">
              <Input aria-label="Listener Name" value={lisName} onChange={(e) => setLisName(e.target.value)} placeholder="Name" />
              <Select
                aria-label="Listener Protocol"
                value={lisProto}
                onChange={(e) => setLisProto(e.target.value)}
              >
                <option value="mixed">mixed</option>
                <option value="socks">socks</option>
                <option value="http">http</option>
              </Select>
              <Input aria-label="Listener Address" value={lisAddr} onChange={(e) => setLisAddr(e.target.value)} placeholder="127.0.0.1" />
              <Input
                aria-label="Listener Port"
                type="number"
                min={1}
                max={65535}
                value={lisPort}
                onChange={(e) => setLisPort(Number(e.target.value))}
              />
            </div>
            <div className="flex flex-wrap items-center gap-2.5">
              <NodeMultiSelectDropdown
                mode="listener-exit"
                className="min-w-[220px] flex-1"
                nodes={nodes}
                subscriptions={subscriptions}
                customNodeTabs={customNodeTabs}
                groups={groups}
                value={lisExit}
                onChange={setLisExit}
              />
              <div className="flex h-8 shrink-0 items-center gap-2 rounded-[6px] border border-input bg-card px-2.5 max-md:min-h-12">
                <Switch
                  id={`${idPrefix}-lis-lan`}
                  checked={lisAllowLan}
                  onCheckedChange={handleToggleAddAllowLan}
                />
                <label
                  htmlFor={`${idPrefix}-lis-lan`}
                  className="cursor-pointer whitespace-nowrap text-xs font-medium text-foreground"
                >
                  {tr("settings.lanAllowCapsule")}
                </label>
              </div>
              <Button type="submit" size="sm" className="shrink-0">
                <Plus className="mr-1 h-4 w-4" aria-hidden="true" />
                {tr("action.add")}
              </Button>
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <Input
                aria-label={tr("settings.listenerUsername")}
                value={lisUsername}
                onChange={(e) => setLisUsername(e.target.value)}
                placeholder={tr("settings.listenerUsername")}
                autoComplete="off"
                className="text-xs"
              />
              <Input
                aria-label={tr("settings.listenerPassword")}
                type="password"
                value={lisPassword}
                onChange={(e) => setLisPassword(e.target.value)}
                placeholder={tr("settings.listenerPassword")}
                autoComplete="new-password"
                className="text-xs"
              />
            </div>
          </form>

          <div className="space-y-2">
            {listeners.map((l) => {
              const exitVal = decodeListenerExit(l);
              const isLan = Boolean(l.allow_lan) || l.address === "0.0.0.0";
              const hasAuth = Boolean((l.username && l.username.trim()) || (l.password && l.password.trim()));
              const policySummary = formatListenerPolicySummary(l, locale);
              return (
                <div key={l.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs">
                  <div className="flex min-w-44 flex-wrap items-center gap-1.5">
                    <span className="font-semibold text-foreground">{l.name}</span>
                    <span className="font-mono text-muted-foreground">
                      ({l.protocol}) {l.address}:{l.port}
                    </span>
                    {isLan ? (
                      <span className="badge-radius border border-primary/40 bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-primary">
                        LAN
                      </span>
                    ) : null}
                    {hasAuth ? (
                      <span className="inline-flex items-center gap-0.5 badge-radius border border-emerald-500/40 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-emerald-600 dark:text-emerald-400">
                        <Lock className="h-2.5 w-2.5" aria-hidden="true" />
                        AUTH
                      </span>
                    ) : null}
                    {policySummary ? (
                      <span className="badge-radius border border-sky-500/35 bg-sky-500/10 px-1.5 py-0.5 text-[10px] font-medium text-sky-700 dark:text-sky-300">
                        {policySummary}
                      </span>
                    ) : null}
                  </div>
                  <div className="flex flex-1 flex-wrap items-center justify-end gap-2">
                    <NodeMultiSelectDropdown
                      mode="listener-exit"
                      className="w-64 max-w-full"
                      nodes={nodes}
                      subscriptions={subscriptions}
                      customNodeTabs={customNodeTabs}
                      groups={groups}
                      value={exitVal}
                      onChange={(next) => void handleUpdateListenerTarget(l, next)}
                    />
                    <Button
                      type="button"
                      variant={policySummary ? "secondary" : "outline"}
                      size="sm"
                      onClick={() => setEditingPolicyListener(l)}
                      className="h-8 shrink-0 gap-1 px-2.5 text-xs"
                    >
                      <Route className="h-3.5 w-3.5" aria-hidden="true" />
                      {tr("settings.listenerPolicyBtn")}
                    </Button>
                    <button
                      type="button"
                      onClick={() => void handleDeleteListener(l.id)}
                      aria-label={`${tr("action.delete")} ${l.name}`}
                      className="inline-flex h-8 w-8 items-center justify-center rounded-lg text-muted-foreground hover:bg-destructive/15 hover:text-destructive"
                    >
                      <Trash2 className="h-4 w-4" aria-hidden="true" />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </CardContent>
      </Card>
      </section>

      {/* Policy Group Health, Speed Endpoints & Failover */}
      <section id="settings-health" tabIndex={-1} className="scroll-mt-20 outline-none">
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-base">
              <Gauge className="h-5 w-5 text-primary" aria-hidden="true" />
              {tr("settings.healthTitle")}
              <HelpTip
                ariaLabel={tr("settings.healthTitle")}
                text={
                  <div className="space-y-1">
                    <div>{tr("settings.healthDesc")}</div>
                    <div className="text-muted-foreground">{tr("settings.healthGlobalDefaultHint")}</div>
                  </div>
                }
              />
            </CardTitle>
          </CardHeader>
          <CardContent>
            <form onSubmit={(e) => void handleSaveHealthSettings(e)} className="space-y-4 text-xs">
              <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
                <div className="space-y-1">
                  <label className="block font-medium text-muted-foreground">Probe URL (204)</label>
                  <Input
                    className="font-mono text-xs"
                    value={healthDraft.url}
                    onChange={(e) => setHealthDraft((h) => ({ ...h, url: e.target.value }))}
                  />
                </div>
                <div className="space-y-1">
                  <label className="block font-medium text-muted-foreground">{tr("settings.speedDownUrl")}</label>
                  <Input
                    className="font-mono text-xs"
                    value={healthDraft.speed_down_url}
                    onChange={(e) => setHealthDraft((h) => ({ ...h, speed_down_url: e.target.value }))}
                  />
                </div>
                <div className="space-y-1">
                  <label className="block font-medium text-muted-foreground">{tr("settings.speedUpUrl")}</label>
                  <Input
                    className="font-mono text-xs"
                    value={healthDraft.speed_up_url}
                    onChange={(e) => setHealthDraft((h) => ({ ...h, speed_up_url: e.target.value }))}
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
                <div className="space-y-1">
                  <label className="block font-medium text-muted-foreground">{tr("settings.probeIntervalClean")}</label>
                  <DurationInput
                    locale={locale}
                    value={healthIntervalVal}
                    unit={healthIntervalUnit}
                    units={["s", "m", "h", "d"]}
                    min={1}
                    ariaLabel={tr("settings.probeIntervalClean")}
                    onChange={(v, u) => {
                      setHealthIntervalVal(v);
                      setHealthIntervalUnit(u);
                      setHealthDraft((h) => ({
                        ...h,
                        interval_seconds: Math.max(15, joinToSeconds(v, u) || 60),
                      }));
                    }}
                  />
                </div>
                <div className="space-y-1">
                  <label className="block font-medium text-muted-foreground">{tr("settings.toleranceClean")}</label>
                  <DurationInput
                    locale={locale}
                    value={healthToleranceVal}
                    unit={healthToleranceUnit}
                    units={["ms", "s", "m"]}
                    min={0}
                    ariaLabel={tr("settings.toleranceClean")}
                    onChange={(v, u) => {
                      setHealthToleranceVal(v);
                      setHealthToleranceUnit(u);
                      setHealthDraft((h) => ({
                        ...h,
                        tolerance_ms: Math.max(0, joinToMilliseconds(v, u)),
                      }));
                    }}
                  />
                </div>
                <div className="space-y-1">
                  <div className="flex items-center gap-1">
                    <label
                      htmlFor={`${idPrefix}-connect-timeout-sec`}
                      className="block font-medium text-muted-foreground"
                    >
                      {tr("settings.connectTimeoutSec")}
                    </label>
                    <HelpTip
                      ariaLabel={tr("settings.connectTimeoutSec")}
                      text={tr("settings.connectTimeoutHint")}
                    />
                  </div>
                  <Input
                    id={`${idPrefix}-connect-timeout-sec`}
                    type="number"
                    min={2}
                    max={15}
                    step={1}
                    className="font-mono text-xs tabular-nums"
                    value={healthDraft.connect_timeout_seconds ?? 5}
                    onChange={(e) => {
                      const raw = Number(e.target.value);
                      const clamped = Number.isFinite(raw) ? Math.min(15, Math.max(2, Math.round(raw))) : 5;
                      setHealthDraft((h) => ({
                        ...h,
                        connect_timeout_seconds: clamped,
                      }));
                    }}
                  />
                </div>
                <div className="space-y-1">
                  <div className="flex items-center gap-1">
                    <label
                      htmlFor={`${idPrefix}-high-latency-ms`}
                      className="block font-medium text-muted-foreground"
                    >
                      {tr("settings.highLatencyThreshold")}
                    </label>
                    <HelpTip
                      ariaLabel={tr("settings.highLatencyThreshold")}
                      text={tr("settings.highLatencyThresholdHint")}
                    />
                  </div>
                  <Input
                    id={`${idPrefix}-high-latency-ms`}
                    type="number"
                    min={100}
                    max={10000}
                    step={50}
                    className="font-mono text-xs tabular-nums"
                    value={healthDraft.high_latency_ms ?? 800}
                    onChange={(e) => {
                      const raw = Number(e.target.value);
                      setHealthDraft((h) => ({
                        ...h,
                        high_latency_ms: Number.isFinite(raw) ? raw : 800,
                      }));
                    }}
                  />
                </div>
                <div className="space-y-1">
                  <label className="block font-medium text-muted-foreground">{tr("settings.priorityRule")}</label>
                  <Select
                    value={healthDraft.priority_rule}
                    onChange={(e) =>
                      setHealthDraft((h) => ({
                        ...h,
                        priority_rule: e.target.value as HealthSettings["priority_rule"],
                      }))
                    }
                  >
                    <option value="latency_first">{tr("settings.ruleLatencyFirst")}</option>
                    <option value="speed_first">{tr("settings.ruleSpeedFirst")}</option>
                  </Select>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 border-t pt-3">
                <div className="flex items-center gap-2.5">
                  <Switch
                    id={`${idPrefix}-health-failover`}
                    checked={healthDraft.failover}
                    onCheckedChange={(checked) => setHealthDraft((h) => ({ ...h, failover: checked }))}
                  />
                  <label htmlFor={`${idPrefix}-health-failover`} className="font-medium text-foreground">
                    {tr("settings.autoFailover")}
                  </label>
                </div>
                <Button type="submit" size="sm" disabled={savingHealth}>
                  <Save className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                  {tr("action.save")}
                </Button>
              </div>
            </form>
          </CardContent>
        </Card>
      </section>

      {/* Dual Cores & RuleSets */}
      <section id="settings-cores" tabIndex={-1} className="scroll-mt-20 outline-none">
      {(() => {
        const androidBundledCores = Boolean(cores?.managed_by_apk) || androidBridge.available();
        return (
      <Card>
        <CardHeader className="flex flex-wrap flex-row items-center justify-between gap-2 pb-3">
          <CardTitle className="flex items-center gap-2 text-base">
            <Cpu className="h-5 w-5 text-primary" aria-hidden="true" />
            {tr("settings.coresTitle")}
          </CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            {!androidBundledCores ? (
              <Button type="button" variant="outline" size="sm" disabled={ensuringCores} onClick={() => void handleEnsureCores()}>
                <RefreshCw className={`mr-1.5 h-4 w-4 ${ensuringCores ? "animate-spin" : ""}`} aria-hidden="true" />
                {tr("settings.ensureCores")}
              </Button>
            ) : null}
            <Button type="button" variant="outline" size="sm" disabled={syncingRulesets} onClick={() => void handleSyncRuleSets()}>
              <RefreshCw className={`mr-1.5 h-4 w-4 ${syncingRulesets ? "animate-spin" : ""}`} aria-hidden="true" />
              {tr("settings.syncRulesets")}
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-4 text-xs">
          <AppUpdateCard />
          {androidBundledCores ? (
            <div className="rounded-[8px] border border-primary/25 bg-primary/5 px-3 py-2 text-xs text-muted-foreground">
              <span className="font-medium text-primary">{tr("settings.androidBundledCore")}</span>
              {" · "}
              {tr("settings.androidBundledCoreHint")}
            </div>
          ) : null}
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div className="min-w-0 space-y-2 rounded-[10px] border border-border bg-muted/30 p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="font-semibold text-foreground">
                    {tr("status.singbox")}
                  </span>
                  {cores?.sing_box?.version ? (
                    <span className="badge-radius border border-border bg-background px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                      {cores.sing_box.version}
                    </span>
                  ) : null}
                  {cores?.sing_box?.installed ? (
                    <span
                      className={`badge-radius border px-1.5 py-0.5 text-[10px] font-medium ${
                        cores.sing_box.unified
                          ? "border-emerald-500/40 bg-emerald-500/12 text-emerald-600 dark:text-emerald-400"
                          : "border-amber-500/40 bg-amber-500/12 text-amber-600 dark:text-amber-400"
                      }`}
                    >
                      {cores.sing_box.unified ? tr("settings.coreUnifiedBadge") : tr("settings.coreUpstreamBadge")}
                    </span>
                  ) : null}
                </div>
                {androidBundledCores ? (
                  <span className="badge-radius border border-primary/30 bg-primary/10 px-2 py-0.5 text-[10px] font-medium text-primary">
                    APK
                  </span>
                ) : (
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    disabled={ensuringCores}
                    onClick={() => void handleInstallCore("sing-box")}
                  >
                    {tr("settings.installUpdate")}
                  </Button>
                )}
              </div>
              <div className="font-mono text-muted-foreground break-words">{cores?.sing_box?.binary || "--"}</div>
              {status?.capabilities?.openwrt ? (
                <p className="text-[11px] leading-snug text-amber-700 dark:text-amber-300">
                  {tr("settings.openwrtCoreUpdateCaution")}
                </p>
              ) : null}
              {!androidBundledCores ? (
                <label className="flex cursor-pointer items-center gap-2">
                  <Checkbox
                    size="sm"
                    checked={Boolean(cores?.auto_update?.sing_box)}
                    onChange={(e) =>
                      void api
                        .updateCoreAutoUpdate({
                          sing_box: e.target.checked,
                          xray: Boolean(cores?.auto_update?.xray),
                        })
                        .then(refreshAll)
                        .catch((err) => notify(formatApiError(err), "error"))
                    }
                  />
                  <span>
                    {tr("settings.autoUpdateCore", {
                      core: tr("status.singbox"),
                    })}
                  </span>
                </label>
              ) : null}
            </div>

            <div className="min-w-0 space-y-2 rounded-[10px] border border-border bg-muted/30 p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="font-semibold text-foreground">
                    {tr("status.xray")}
                  </span>
                  {cores?.xray?.version ? (
                    <span className="badge-radius border border-border bg-background px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                      {cores.xray.version}
                    </span>
                  ) : null}
                  {cores?.single_core_mode && !cores?.xray?.installed ? (
                    <span className="badge-radius border border-border bg-muted px-1.5 py-0.5 text-[10px] font-medium text-muted-foreground">
                      {tr("settings.singleCoreBadge")}
                    </span>
                  ) : null}
                </div>
                {androidBundledCores ? (
                  <span className="badge-radius border border-primary/30 bg-primary/10 px-2 py-0.5 text-[10px] font-medium text-primary">
                    APK
                  </span>
                ) : (
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    disabled={ensuringCores}
                    onClick={() => void handleInstallCore("xray")}
                  >
                    {tr("settings.installUpdate")}
                  </Button>
                )}
              </div>
              <div className="font-mono text-muted-foreground break-words">{cores?.xray?.binary || "--"}</div>
              {cores?.single_core_mode && !cores?.xray?.installed ? (
                <p className="text-[11px] leading-snug text-muted-foreground">{tr("settings.singleCoreHint")}</p>
              ) : null}
              {!androidBundledCores ? (
                <label className="flex cursor-pointer items-center gap-2">
                  <Checkbox
                    size="sm"
                    checked={Boolean(cores?.auto_update?.xray)}
                    onChange={(e) =>
                      void api
                        .updateCoreAutoUpdate({
                          sing_box: Boolean(cores?.auto_update?.sing_box),
                          xray: e.target.checked,
                        })
                        .then(refreshAll)
                        .catch((err) => notify(formatApiError(err), "error"))
                    }
                  />
                  <span>
                    {tr("settings.autoUpdateCore", {
                      core: tr("status.xray"),
                    })}
                  </span>
                </label>
              ) : null}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {ruleSets.map((rs) => (
              <div key={rs.id} className="rounded-lg border px-3 py-2 space-y-1">
                <div className="flex items-center justify-between gap-2 font-medium text-foreground">
                  <span className="truncate">{rs.tag}</span>
                  <div className="flex shrink-0 items-center gap-1.5">
                    <span className={`whitespace-nowrap ${rs.synced ? "text-primary" : "text-amber-500"}`}>
                      {rs.synced ? formatBytes(rs.size_bytes) : tr("settings.notSynced")}
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleDeleteCustomRuleSet(rs.id)}
                      aria-label={`${tr("action.delete")} ${rs.tag}`}
                      title={tr("action.delete")}
                      className="inline-flex h-5 w-5 items-center justify-center rounded text-muted-foreground hover:bg-destructive/15 hover:text-destructive"
                    >
                      <Trash2 className="h-3 w-3" aria-hidden="true" />
                    </button>
                  </div>
                </div>
                <div className="truncate font-mono text-[11px] text-muted-foreground">
                  {rs.format} · {rs.source_type} · {rs.update_interval || "24h"}
                </div>
                {rs.last_synced_at ? (
                  <div className="truncate font-mono text-[10px] text-muted-foreground/80">
                    {new Date(rs.last_synced_at).toLocaleString()}
                  </div>
                ) : null}
              </div>
            ))}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2">
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => setCatalogOpen((o) => !o)}
            >
              <BookOpen className="mr-1.5 h-3.5 w-3.5 text-primary" aria-hidden="true" />
              {tr("settings.rulesetCatalogToggle")}
            </Button>
            {hasMissingBuiltinRuleSets ? (
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={restoringRuleSets}
                onClick={() => void handleRestoreBuiltinRuleSets()}
              >
                <RotateCcw className={`mr-1.5 h-3.5 w-3.5 ${restoringRuleSets ? "animate-spin" : ""}`} aria-hidden="true" />
                {tr("settings.rulesetRestoreBuiltins")}
              </Button>
            ) : null}
          </div>

          {catalogOpen ? (
            <div className="space-y-2 rounded-[10px] border border-primary/25 bg-primary/5 p-3">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-foreground">{tr("settings.rulesetCatalogTitle")}</span>
                <span className="text-[11px] text-muted-foreground">{tr("settings.rulesetCatalogDesc")}</span>
              </div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {RULE_SET_CATALOG.map((entry) => {
                  const exists = ruleSets.some((rs) => rs.id === entry.id || rs.tag === entry.tag);
                  const adding = addingCatalogId === entry.id;
                  return (
                    <div
                      key={entry.id}
                      className="flex items-center justify-between gap-2 rounded-lg border border-border bg-card px-2.5 py-2"
                    >
                      <div className="min-w-0">
                        <div className="truncate font-medium text-foreground">
                          {locale === "zh-CN" ? entry.nameZh : entry.nameEn}
                        </div>
                        <div className="truncate font-mono text-[10px] text-muted-foreground">{entry.tag}</div>
                      </div>
                      {exists ? (
                        <span className="inline-flex shrink-0 items-center gap-1 badge-radius border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-medium text-emerald-600 dark:text-emerald-400">
                          <Check className="h-3 w-3" aria-hidden="true" />
                          {tr("settings.rulesetCatalogAdded")}
                        </span>
                      ) : (
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          disabled={adding}
                          onClick={() => void handleAddCatalogRuleSet(entry)}
                          className="h-7 shrink-0 px-2 text-[11px]"
                        >
                          <Plus className="mr-1 h-3 w-3" aria-hidden="true" />
                          {tr("action.add")}
                        </Button>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          ) : null}

          <form onSubmit={(e) => void handleAddCustomRuleSet(e)} className="space-y-2 rounded-[10px] border border-border/70 bg-muted/20 p-3">
            <div className="font-semibold text-foreground">{tr("settings.rulesetAddTitle")}</div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-5">
              <Input
                value={rsTag}
                onChange={(e) => setRsTag(e.target.value)}
                placeholder={tr("settings.rulesetTag")}
                className="font-mono text-xs"
                required
              />
              <Input
                type="url"
                value={rsUrl}
                onChange={(e) => setRsUrl(e.target.value)}
                placeholder={tr("settings.rulesetUrl")}
                className="font-mono text-xs sm:col-span-2"
                required
              />
              <div className="flex gap-1.5">
                <Select
                  size="sm"
                  value={rsFormat}
                  onChange={(e) => setRsFormat(e.target.value as "binary" | "source")}
                  aria-label={tr("settings.rulesetFormat")}
                >
                  <option value="binary">.srs</option>
                  <option value="source">.json</option>
                </Select>
                <Select
                  size="sm"
                  value={rsInterval}
                  onChange={(e) => setRsInterval(e.target.value)}
                  aria-label={tr("settings.rulesetInterval")}
                >
                  <option value="6h">6h</option>
                  <option value="12h">12h</option>
                  <option value="24h">24h</option>
                  <option value="72h">72h</option>
                  <option value="168h">7d</option>
                </Select>
              </div>
              <Button type="submit" size="sm" disabled={savingRuleSet || !rsTag.trim() || !rsUrl.trim()}>
                <Plus className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
                {tr("settings.rulesetAddBtn")}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>
        );
      })()}
      </section>

      {/* Split Cards: Independent Backup & Migration + Startup Password Lock & Biometrics */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <section id="settings-backup" tabIndex={-1} className="scroll-mt-20 outline-none">
          <Card className="h-full">
            <CardHeader className="pb-3">
              <CardTitle className="flex items-center gap-2 text-base">
                <FileArchive className="h-5 w-5 text-primary" aria-hidden="true" />
                {tr("settings.backupTitle")}
                <HelpTip ariaLabel={tr("settings.backupTitle")} text={tr("settings.backupDesc")} />
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-4 text-xs">

              <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                {(
                  [
                    { key: "nodes", label: tr("settings.backupModNodes"), count: nodes.length },
                    { key: "groups", label: tr("settings.backupModGroups"), count: groups.length },
                    { key: "subscriptions", label: tr("settings.backupModSubs"), count: subscriptions.length },
                    {
                      key: "routing",
                      label: tr("settings.backupModRouting"),
                      count: routing?.custom_rules?.length || 0,
                    },
                    { key: "listeners", label: tr("settings.backupModListeners"), count: listeners.length },
                    { key: "settings", label: tr("settings.backupModSettings"), count: null },
                  ] as const
                ).map((item) => (
                  <label
                    key={item.key}
                    className={`flex cursor-pointer items-center justify-between gap-2 rounded-[8px] border px-2.5 py-2 transition-colors ${
                      backupModules[item.key]
                        ? "border-primary/40 bg-primary/5 text-foreground"
                        : "border-border bg-muted/20 text-muted-foreground"
                    }`}
                  >
                    <span className="flex min-w-0 items-center gap-1.5">
                      <Checkbox
                        size="sm"
                        checked={Boolean(backupModules[item.key])}
                        onChange={(e) =>
                          setBackupModules((prev) => ({
                            ...prev,
                            [item.key]: e.target.checked,
                          }))
                        }
                      />
                      <span className="truncate font-medium">{item.label}</span>
                    </span>
                    {item.count !== null ? (
                      <span className="shrink-0 mono-num text-[11px] text-muted-foreground">{item.count}</span>
                    ) : null}
                  </label>
                ))}
              </div>

              <div className="space-y-2">
                <Input
                  type="password"
                  value={backupPassphrase}
                  onChange={(e) => setBackupPassphrase(e.target.value)}
                  placeholder={tr("settings.backupPassphrase")}
                />
                <div className="flex flex-wrap gap-2">
                  <Button
                    type="button"
                    size="sm"
                    disabled={selectedBackupKeys.length === 0 || backupPassphrase.length < 8}
                    onClick={() => void handleExportBackup(false)}
                  >
                    <Lock className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                    {tr("settings.backupExportEncrypted")}
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={selectedBackupKeys.length === 0}
                    title={tr("settings.backupPlainWarn")}
                    onClick={() => void handleExportBackup(true)}
                  >
                    <Download className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                    {tr("settings.backupExportPlain")}
                  </Button>
                  <div className="relative inline-flex items-center">
                    <input
                      id={`${idPrefix}-restore-backup`}
                      type="file"
                      accept="application/json,.json"
                      className="visually-hidden peer"
                      onChange={(e) => void handleRestoreBackup(e)}
                    />
                    <label
                      htmlFor={`${idPrefix}-restore-backup`}
                      className="inline-flex min-h-9 cursor-pointer items-center rounded-md border border-input bg-background px-3 py-2 text-xs font-medium hover:bg-accent peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2 peer-focus-visible:outline-ring"
                    >
                      <Upload className="mr-1.5 h-4 w-4" aria-hidden="true" />
                      {tr("settings.restoreBackup")}
                    </label>
                  </div>
                  <div className="relative inline-flex items-center">
                    <input
                      id={`${idPrefix}-merge-backup`}
                      type="file"
                      accept="application/json,.json"
                      className="visually-hidden peer"
                      onChange={(e) => void handleMergeBackup(e)}
                    />
                    <label
                      htmlFor={`${idPrefix}-merge-backup`}
                      className="inline-flex min-h-9 cursor-pointer items-center rounded-md border border-input bg-background px-3 py-2 text-xs font-medium hover:bg-accent peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2 peer-focus-visible:outline-ring"
                    >
                      <Upload className="mr-1.5 h-4 w-4" aria-hidden="true" />
                      {tr("settings.mergeBackup")}
                    </label>
                  </div>
                </div>
                {pendingEncryptedImport ? (
                  <form
                    onSubmit={(e) => void handleConfirmEncryptedImport(e)}
                    className="space-y-2 rounded-[8px] border border-primary/40 bg-primary/5 p-2.5"
                  >
                    <div className="font-medium text-foreground">{tr("settings.backupDecryptPrompt")}</div>
                    <div className="flex flex-wrap items-center gap-2">
                      <Input
                        type="password"
                        className="flex-1 min-w-[10rem]"
                        value={importPassphrase}
                        onChange={(e) => setImportPassphrase(e.target.value)}
                        autoFocus
                        required
                      />
                      <Button type="submit" size="sm">
                        {tr("action.import")}
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        onClick={() => {
                          setPendingEncryptedImport(null);
                          setImportPassphrase("");
                        }}
                      >
                        {tr("action.cancel")}
                      </Button>
                    </div>
                  </form>
                ) : null}
              </div>

              <div className="space-y-2 border-t pt-3">
                <div className="text-xs font-semibold text-foreground">{tr("settings.routingJsonBackupTitle")}</div>
                <div className="flex flex-wrap gap-2">
                  <div className="relative inline-flex items-center">
                    <input
                      id={`${idPrefix}-import-routing-json`}
                      type="file"
                      accept="application/json,.json"
                      className="visually-hidden peer"
                      onChange={(e) => void handleMergeBackup(e)}
                    />
                    <label
                      htmlFor={`${idPrefix}-import-routing-json`}
                      className="inline-flex min-h-9 cursor-pointer items-center rounded-md border border-input bg-background px-3 py-2 text-xs font-medium hover:bg-accent peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2 peer-focus-visible:outline-ring"
                    >
                      <Upload className="mr-1.5 h-4 w-4" aria-hidden="true" />
                      {tr("routing.importJson")}
                    </label>
                  </div>
                  <Button type="button" variant="outline" size="sm" onClick={() => void handleExportRoutingJson()}>
                    <Download className="mr-1.5 h-4 w-4" aria-hidden="true" />
                    {tr("routing.exportJson")}
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      setRoutingQrTab("export");
                      setRoutingQrOpen(true);
                    }}
                  >
                    <QrCode className="mr-1.5 h-4 w-4" aria-hidden="true" />
                    {tr("routing.qrShareBtn")}
                  </Button>
                </div>
              </div>
            </CardContent>
          </Card>
        </section>

        <section id="settings-security" tabIndex={-1} className="scroll-mt-20 outline-none">
          <Card className="h-full">
            <CardHeader className="pb-3">
              <CardTitle className="flex items-center gap-2 text-base">
                <Lock className="h-5 w-5 text-primary" aria-hidden="true" />
                {tr("settings.securityTitle")}
                <HelpTip ariaLabel={tr("settings.securityTitle")} text={tr("settings.securityDesc")} />
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-4 text-xs">

              {isDesktop || isAndroid ? (
                <div className="space-y-2.5">
                  <div className="font-semibold text-foreground">{tr("settings.passwordLock")}</div>
                  {authStatus?.password_lock_enabled ? (
                    <Input
                      type="password"
                      placeholder={tr("auth.password")}
                      value={lockCurrentPassword}
                      onChange={(e) => setLockCurrentPassword(e.target.value)}
                    />
                  ) : (
                    <Input
                      type="password"
                      placeholder={`${tr("auth.password")} (>= 8 chars)`}
                      value={lockPassword}
                      onChange={(e) => setLockPassword(e.target.value)}
                    />
                  )}
                  <div className="flex flex-wrap gap-2">
                    {authStatus?.password_lock_enabled ? (
                      <>
                        <Button type="button" variant="destructive" size="sm" onClick={() => void handleTogglePasswordLock(false)}>
                          {tr("settings.disableLock")}
                        </Button>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={() => setChangePwOpen((o) => !o)}
                        >
                          <KeyRound className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                          {tr("settings.changePasswordBtn")}
                        </Button>
                      </>
                    ) : (
                      <Button type="button" size="sm" onClick={() => void handleTogglePasswordLock(true)}>
                        {tr("settings.enableLock")}
                      </Button>
                    )}
                  </div>

                  {authStatus?.password_lock_enabled && changePwOpen ? (
                    <form
                      onSubmit={(e) => void handleChangePassword(e)}
                      className="space-y-2 rounded-[10px] border border-primary/35 bg-primary/5 p-3"
                    >
                      <div className="font-semibold text-foreground">{tr("settings.changePasswordTitle")}</div>
                      <Input
                        type="password"
                        placeholder={tr("settings.currentPassword")}
                        value={changePwCurrent}
                        onChange={(e) => setChangePwCurrent(e.target.value)}
                        required
                      />
                      <Input
                        type="password"
                        placeholder={tr("settings.newPassword")}
                        value={changePwNew}
                        onChange={(e) => setChangePwNew(e.target.value)}
                        minLength={8}
                        required
                      />
                      <Input
                        type="password"
                        placeholder={tr("auth.confirmPassword")}
                        value={changePwConfirm}
                        onChange={(e) => setChangePwConfirm(e.target.value)}
                        minLength={8}
                        required
                      />
                      <div className="flex flex-wrap gap-2">
                        <Button type="submit" size="sm" disabled={changingPw}>
                          {tr("action.save")}
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          variant="ghost"
                          onClick={() => {
                            setChangePwOpen(false);
                            setChangePwCurrent("");
                            setChangePwNew("");
                            setChangePwConfirm("");
                          }}
                        >
                          {tr("action.cancel")}
                        </Button>
                      </div>
                    </form>
                  ) : null}

                  {/* System Biometric Unlock Section */}
                  <div className="space-y-2 rounded-[10px] border border-border bg-muted/30 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <span className="flex items-center gap-1.5 font-semibold text-foreground">
                        <Fingerprint className="h-4 w-4 text-primary" aria-hidden="true" />
                        {tr("settings.biometricTitle")}
                        <HelpTip
                          ariaLabel={tr("settings.biometricTitle")}
                          text={
                            <div className="space-y-1">
                              <div>{biometricStatus?.available ? biometricStatus.detail : tr("settings.biometricUnavailable")}</div>
                              {!authStatus?.password_lock_enabled ? (
                                <div className="text-muted-foreground">
                                  {locale === "zh-CN"
                                    ? "请先启用启动密码锁，随后即可绑定系统生物信息解锁。"
                                    : "Enable Startup Password Lock first to bind OS biometric unlock."}
                                </div>
                              ) : null}
                            </div>
                          }
                        />
                      </span>
                      <span
                        className={`badge-radius border px-1.5 py-0.5 text-[10px] font-medium ${
                          authStatus?.biometric_enabled
                            ? "border-primary/40 bg-primary/15 text-primary"
                            : "border-border bg-background text-muted-foreground"
                        }`}
                      >
                        {authStatus?.biometric_enabled
                          ? tr("settings.biometricEnabledBadge")
                          : tr("settings.biometricDisabledBadge")}
                      </span>
                    </div>
                    {authStatus?.password_lock_enabled ? (
                      <div className="flex flex-wrap gap-2">
                        {authStatus.biometric_enabled ? (
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            disabled={savingBiometric}
                            onClick={() => void handleToggleBiometric(false)}
                          >
                            {tr("settings.biometricDisableBtn")}
                          </Button>
                        ) : (
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            disabled={savingBiometric || !biometricStatus?.available}
                            onClick={() => void handleToggleBiometric(true)}
                          >
                            <Fingerprint className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                            {tr("settings.biometricEnableBtn")}
                          </Button>
                        )}
                      </div>
                    ) : null}
                  </div>
                </div>
              ) : null}

              {/* Idle Auto-Lock, Background Proxy Policy & Auto-Biometric Prompt */}
              {(() => {
                const isWebMode = authStatus?.mode === "web" || (!isDesktop && !isAndroid);
                const idleEligible = isWebMode || Boolean(authStatus?.password_lock_enabled);
                const applianceSupported = Boolean(authStatus?.appliance_supported);
                const autoStartChecked = applianceSupported
                  ? Boolean(authStatus?.appliance_autounlock_enabled)
                  : Boolean(sessionPolicy.auto_start_proxy_when_locked);
                return (
                  <div className="space-y-3 rounded-[10px] border border-border bg-muted/20 p-3">
                    <div className="flex items-center gap-1.5 font-semibold text-foreground">
                      <Lock className="h-4 w-4 text-primary" aria-hidden="true" />
                      <span>{tr("settings.sessionPolicyTitle")}</span>
                    </div>

                    <div className="flex items-center justify-between gap-3">
                      <div className="min-w-0 space-y-0.5">
                        <label htmlFor={`${idPrefix}-idle-lock`} className="block font-medium text-foreground">
                          {tr("settings.idleLockLabel")}
                        </label>
                        {!idleEligible ? (
                          <p className="text-[11px] leading-snug text-muted-foreground">
                            {tr("settings.idleLockNeedPasswordLock")}
                          </p>
                        ) : null}
                      </div>
                      <div className="w-28 shrink-0">
                        <Select
                          id={`${idPrefix}-idle-lock`}
                          size="sm"
                          disabled={!idleEligible || savingSessionPolicy}
                          value={String(sessionPolicy.idle_lock_minutes ?? 15)}
                          onChange={(e) =>
                            void handleUpdateSessionPolicy({ idle_lock_minutes: Number(e.target.value) })
                          }
                        >
                          <option value="0">{tr("settings.idleLockOff")}</option>
                          <option value="5">{tr("settings.idleLockMinutes", { min: 5 })}</option>
                          <option value="15">{tr("settings.idleLockMinutes", { min: 15 })}</option>
                          <option value="30">{tr("settings.idleLockMinutes", { min: 30 })}</option>
                          <option value="60">{tr("settings.idleLockMinutes", { min: 60 })}</option>
                        </Select>
                      </div>
                    </div>

                    <div className="space-y-2 border-t border-border/60 pt-2.5">
                      <div className="flex items-center justify-between gap-3">
                        <div className="min-w-0 space-y-0.5">
                          <div className="font-medium text-foreground">{tr("settings.autoStartProxyLabel")}</div>
                          <p className="text-[11px] leading-snug text-muted-foreground">
                            {tr("settings.autoStartProxyHint")}
                          </p>
                        </div>
                        <Switch
                          aria-label={tr("settings.autoStartProxyLabel")}
                          checked={autoStartChecked}
                          disabled={savingSessionPolicy || savingAppliance || (!isWebMode && !authStatus?.password_lock_enabled)}
                          onCheckedChange={(checked) => {
                            if (applianceSupported) {
                              void handleToggleApplianceAutoUnlock(checked);
                            } else {
                              void handleUpdateSessionPolicy({ auto_start_proxy_when_locked: checked });
                            }
                          }}
                        />
                      </div>

                      {applianceSupported && appliancePwOpen ? (
                        <form
                          onSubmit={(e) => void handleConfirmApplianceAutoUnlock(e)}
                          className="space-y-2 rounded-[8px] border border-primary/35 bg-primary/5 p-2.5"
                        >
                          <div className="text-[11px] font-medium text-foreground">
                            {tr("settings.appliancePasswordPrompt")}
                          </div>
                          <div className="flex flex-wrap items-center gap-2">
                            <Input
                              type="password"
                              autoComplete="current-password"
                              className="h-8 flex-1 text-xs"
                              placeholder={tr("settings.currentPassword")}
                              value={appliancePw}
                              onChange={(e) => setAppliancePw(e.target.value)}
                              required
                            />
                            <Button type="submit" size="sm" disabled={savingAppliance}>
                              {tr("action.save")}
                            </Button>
                            <Button
                              type="button"
                              size="sm"
                              variant="ghost"
                              onClick={() => {
                                setAppliancePwOpen(false);
                                setAppliancePw("");
                              }}
                            >
                              {tr("action.cancel")}
                            </Button>
                          </div>
                        </form>
                      ) : null}
                    </div>

                    <div className="flex items-center justify-between gap-3 border-t border-border/60 pt-2.5">
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex items-center gap-1.5 font-medium text-foreground">
                          <Fingerprint className="h-3.5 w-3.5 text-primary" aria-hidden="true" />
                          <span>{tr("settings.biometricAutoPromptLabel")}</span>
                        </div>
                        <p className="text-[11px] leading-snug text-muted-foreground">
                          {isWebMode
                            ? tr("settings.biometricWebUnsupportedHint")
                            : tr("settings.biometricAutoPromptHint")}
                        </p>
                      </div>
                      <Switch
                        aria-label={tr("settings.biometricAutoPromptLabel")}
                        checked={!isWebMode && Boolean(authStatus?.biometric_enabled) && sessionPolicy.biometric_auto_prompt !== false}
                        disabled={isWebMode || !authStatus?.biometric_enabled || savingSessionPolicy}
                        onCheckedChange={(checked) =>
                          void handleUpdateSessionPolicy({ biometric_auto_prompt: checked })
                        }
                      />
                    </div>
                  </div>
                );
              })()}

              <div className="space-y-2.5 rounded-[10px] border border-border bg-muted/20 p-3">
                <div className="flex items-center gap-1.5 font-semibold text-foreground">
                  <Network className="h-4 w-4 text-primary" aria-hidden="true" />
                  <span>{tr("settings.networkPolicyTitle")}</span>
                </div>

                <div className="flex items-center justify-between gap-3">
                  <div className="min-w-0 space-y-0.5">
                    <div className="font-medium text-foreground">{tr("routing.disableIpv6")}</div>
                    <p className="text-[11px] leading-snug text-muted-foreground">{tr("routing.disableIpv6Hint")}</p>
                  </div>
                  <Switch
                    aria-label={tr("routing.disableIpv6")}
                    checked={routing?.disable_ipv6 ?? true}
                    disabled={savingNetworkPolicy}
                    onCheckedChange={(checked) => void handleToggleDisableIpv6(checked)}
                  />
                </div>

                {!isAndroid ? (
                  <div className="flex items-center justify-between gap-3 border-t border-border/60 pt-2.5">
                    <div className="min-w-0 space-y-0.5">
                      <div className="font-medium text-foreground">{tr("routing.bypassSystemTailscale")}</div>
                      <p className="text-[11px] leading-snug text-muted-foreground">
                        {tr("routing.bypassSystemTailscaleHint")}
                      </p>
                    </div>
                    <Switch
                      aria-label={tr("routing.bypassSystemTailscale")}
                      checked={routing?.bypass_system_tailscale ?? true}
                      disabled={savingNetworkPolicy}
                      onCheckedChange={(checked) => void handleToggleBypassSystemTailscale(checked)}
                    />
                  </div>
                ) : null}

                {!isAndroid && !routerTProxySupported ? (
                  (() => {
                    const tunUnsupported =
                      tunState?.supported === false || status?.capabilities?.tun?.supported === false;
                    const tunReason = tunState?.unsupported_reason || status?.capabilities?.tun?.reason || "";
                    return (
                      <div className="flex items-center justify-between gap-3 border-t border-border/60 pt-2.5">
                        <div className="min-w-0 space-y-0.5">
                          <div className={`font-medium ${tunUnsupported ? "text-muted-foreground" : "text-foreground"}`}>
                            {tr("settings.tunStack")}
                          </div>
                          <p className={`text-[11px] leading-snug ${tunUnsupported ? "text-amber-700 dark:text-amber-300" : "text-muted-foreground"}`}>
                            {tunUnsupported && tunReason ? tunReason : tr("settings.tunStackHint")}
                          </p>
                        </div>
                        <div className="w-28 shrink-0">
                          <Select
                            aria-label={tr("settings.tunStack")}
                            size="sm"
                            disabled={savingNetworkPolicy || tunUnsupported}
                            value={tunState?.stack || "mixed"}
                            onChange={(e) => void handleChangeTunStack(e.target.value)}
                          >
                            <option value="mixed">mixed</option>
                            <option value="system">system</option>
                            <option value="gvisor">gvisor</option>
                          </Select>
                        </div>
                      </div>
                    );
                  })()
                ) : null}
              </div>

              <div className="flex items-center justify-between gap-3 rounded-[10px] border border-border bg-muted/20 p-3">
                <div className="min-w-0 space-y-0.5">
                  <div className="font-semibold text-foreground">{tr("settings.allowLanFetch")}</div>
                  <p className="text-[11px] leading-snug text-muted-foreground">{tr("settings.allowLanFetchDesc")}</p>
                </div>
                <Switch
                  aria-label={tr("settings.allowLanFetch")}
                  checked={allowLanFetch}
                  disabled={savingLanFetch}
                  onCheckedChange={(checked) => void handleToggleAllowLanFetch(checked)}
                />
              </div>

              {!isAndroid && !routerTProxySupported && settingsDraft ? (
                <div className="space-y-2 rounded-[10px] border border-border bg-muted/20 p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5 font-semibold text-foreground">
                      <Network className="h-4 w-4 text-primary" aria-hidden="true" />
                      <span>{tr("settings.outboundInterfaceQuickLabel")}</span>
                    </div>
                    <div className="w-full sm:w-72">
                      <Select
                        size="sm"
                        aria-label={tr("settings.defaultInterface")}
                        disabled={savingSettings}
                        value={(settingsDraft.sing_box.default_interface || "").trim()}
                        onChange={(e) => void handleQuickDefaultInterfaceChange(e.target.value)}
                      >
                        <option value="">
                          {tr("settings.interfaceAutoDetect")}
                          {status?.primary_default_interface
                            ? ` (${tr("settings.primaryDefaultRouteTag")}: ${status.primary_default_interface})`
                            : ""}
                        </option>
                        {networkInterfaces
                          .filter((nic) => !nic.loopback && (!nic.is_virtual || nic.name === (settingsDraft.sing_box.default_interface || "").trim()))
                          .map((nic) => {
                            const addrLabel =
                              (nic.ipv4 && nic.ipv4[0]) || (nic.ipv6 && nic.ipv6[0]) || "no IP";
                            const routeTag = nic.is_primary_default
                              ? ` [${tr("settings.primaryDefaultRouteTag")}]`
                              : nic.has_default_route
                                ? " [gw]"
                                : "";
                            return (
                              <option key={`sec-iface-${nic.name}`} value={nic.name}>
                                {nic.name} · {addrLabel}
                                {routeTag}
                                {nic.up ? "" : " (DOWN)"}
                              </option>
                            );
                          })}
                      </Select>
                    </div>
                  </div>
                  {status?.default_interface_fallback ? (
                    <p className="rounded-[6px] border border-amber-500/35 bg-amber-500/10 px-2.5 py-1.5 text-[11px] leading-snug text-amber-800 dark:text-amber-200">
                      {tr("settings.multiNicFallbackWarning", {
                        configured: (settingsDraft.sing_box.default_interface || "").trim(),
                        effective: status.effective_default_interface || "auto",
                      })}
                    </p>
                  ) : status?.multi_nic_detected && !(settingsDraft.sing_box.default_interface || "").trim() ? (
                    <p className="rounded-[6px] border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1.5 text-[11px] leading-snug text-emerald-800 dark:text-emerald-200">
                      {tr("settings.multiNicWarning", {
                        count: status.physical_ipv4_count || 2,
                        primary: status.effective_default_interface || status.primary_default_interface || "auto",
                      })}
                    </p>
                  ) : null}
                </div>
              ) : null}

              {!isAndroid &&
              (tunState?.privilege?.os === "darwin" || tunState?.privilege?.os === "linux") ? (
                <div className="space-y-2.5 rounded-[10px] border border-border bg-muted/20 p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <KeyRound className="h-4 w-4 text-primary" aria-hidden="true" />
                      <span className="font-semibold text-foreground">{tr("settings.sudoCacheTitle")}</span>
                    </div>
                    <span
                      className={[
                        "badge-radius border px-2 py-0.5 text-[10px] font-medium",
                        tunState?.sudo_cached
                          ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                          : "border-border bg-muted text-muted-foreground",
                      ].join(" ")}
                    >
                      {tunState?.sudo_cached
                        ? tr("settings.sudoCachedBadge")
                        : tr("settings.sudoNotCachedBadge")}
                    </span>
                  </div>
                  <p className="text-[11px] leading-snug text-muted-foreground">
                    {tunState?.privilege?.os === "darwin"
                      ? tr("settings.sudoCacheDescDarwin")
                      : tr("settings.sudoCacheDescLinux")}
                  </p>
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      type="button"
                      variant={tunState?.privilege?.os === "darwin" && !tunState?.sudo_cached ? "default" : "outline"}
                      size="sm"
                      onClick={() => setSudoModalOpen(true)}
                    >
                      <KeyRound className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                      {tunState?.sudo_cached ? tr("settings.updateSudo") : tr("settings.cacheSudo")}
                    </Button>
                    {tunState?.sudo_cached ? (
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={clearingSudo}
                        onClick={() => void handleClearCachedSudo()}
                      >
                        <ShieldAlert className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                        {tr("settings.clearSudo")}
                      </Button>
                    ) : null}
                  </div>
                </div>
              ) : null}

              <div className="flex flex-wrap items-center gap-2 border-t pt-3">
                <Button type="button" variant="outline" size="sm" onClick={() => void handleOpenCompiledConfig()}>
                  <Code2 className="mr-1.5 h-4 w-4 text-primary" aria-hidden="true" />
                  {tr("settings.viewCompiledConfig")}
                </Button>
                {authStatus?.authentication ? (
                  <>
                    <Button type="button" variant="outline" size="sm" onClick={() => void handleLockOrLogout(false)}>
                      <Lock className="mr-1.5 h-4 w-4" aria-hidden="true" />
                      {tr("settings.lockNow")}
                    </Button>
                    <Button type="button" variant="ghost" size="sm" onClick={() => void handleLockOrLogout(true)}>
                      <LogOut className="mr-1.5 h-4 w-4" aria-hidden="true" />
                      {tr("settings.logout")}
                    </Button>
                  </>
                ) : null}
              </div>
            </CardContent>
          </Card>
        </section>
      </div>

      {/* Core Server Ports & Network Bindings (Desktop / Headless only; Android binds ephemeral loopback ports) */}
      {!isAndroid ? (
        <section id="settings-ports" tabIndex={-1} className="scroll-mt-24 outline-none">
          {!settingsDraft ? (
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="flex items-center gap-2 text-base">
                  <FileArchive className="h-5 w-5 text-primary" aria-hidden="true" />
                  {tr("settings.corePortsTitle")}
                </CardTitle>
              </CardHeader>
              <CardContent className="text-xs text-muted-foreground">{tr("common.loadingView")}</CardContent>
            </Card>
          ) : (
          <Card>
            <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 pb-3">
              <CardTitle className="flex items-center gap-2 text-base">
                <FileArchive className="h-5 w-5 text-primary" aria-hidden="true" />
                {tr("settings.corePortsTitle")}
              </CardTitle>
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={loadingInterfaces}
                onClick={() => void refreshNetworkInterfaces()}
              >
                <RefreshCw className={`mr-1.5 h-3.5 w-3.5 ${loadingInterfaces ? "animate-spin" : ""}`} aria-hidden="true" />
                {tr("settings.refreshInterfaces")}
              </Button>
            </CardHeader>
            <CardContent>
              {(() => {
                const isWebRuntime = authStatus?.mode === "web" || (!isDesktop && !isAndroid);
                const bindAddressOptions: Array<{ label: string; value: string }> = [
                  { label: "127.0.0.1 (Loopback IPv4)", value: "127.0.0.1" },
                  { label: "0.0.0.0 (All IPv4)", value: "0.0.0.0" },
                  { label: "::1 (Loopback IPv6)", value: "::1" },
                  { label: ":: (All IPv6)", value: "::" },
                ];
                const seenBind = new Set(["127.0.0.1", "0.0.0.0", "::1", "::"]);
                for (const nic of networkInterfaces) {
                  for (const ip of [...(nic.ipv4 || []), ...(nic.ipv6 || [])]) {
                    if (!ip || seenBind.has(ip)) continue;
                    seenBind.add(ip);
                    bindAddressOptions.push({
                      label: `${nic.name} · ${ip}${nic.up ? "" : " (DOWN)"}`,
                      value: ip,
                    });
                  }
                }
                const savedDefaultIface = (settingsDraft.sing_box.default_interface || "").trim();
                const hasSavedIfaceInList =
                  !savedDefaultIface || networkInterfaces.some((nic) => nic.name === savedDefaultIface);
                const portEntries: Array<{ name: string; port: number }> = [
                  { name: tr("overview.mixedPort"), port: settingsDraft.sing_box.mixed_port },
                  { name: tr("overview.clashPort"), port: settingsDraft.sing_box.clash_api_port },
                  { name: tr("settings.controlPlanePort"), port: settingsDraft.server.port },
                ];
                if (!cores?.single_core_mode && settingsDraft.xray.socks_port > 0) {
                  portEntries.push({ name: tr("settings.xraySocksPort"), port: settingsDraft.xray.socks_port });
                }
                if (tproxyDraft?.enabled) {
                  if ((!tproxyDraft.mode || tproxyDraft.mode === "tproxy") && tproxyDraft.tproxy_port > 0) {
                    portEntries.push({ name: "TPROXY", port: tproxyDraft.tproxy_port });
                  }
                  if (tproxyDraft.dns_enabled && tproxyDraft.dns_port > 0) {
                    portEntries.push({ name: "DNS", port: tproxyDraft.dns_port });
                  }
                }
                const portCounts = new Map<number, string[]>();
                for (const entry of portEntries) {
                  if (!entry.port || entry.port < 1) continue;
                  portCounts.set(entry.port, [...(portCounts.get(entry.port) || []), entry.name]);
                }
                const conflictingPorts = Array.from(portCounts.entries())
                  .filter(([, names]) => names.length > 1)
                  .map(([p, names]) => `${p} (${names.join(" / ")})`);
                return (
                  <form onSubmit={(e) => void handleSaveSettings(e)} className="space-y-4 text-xs">
                    {conflictingPorts.length > 0 ? (
                      <div
                        role="alert"
                        className="rounded-[8px] border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive"
                      >
                        {tr("settings.portConflictWarning", { ports: conflictingPorts.join(", ") })}
                      </div>
                    ) : null}
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <div className="space-y-1.5">
                        <div className="flex items-center gap-1.5">
                          <label className="text-muted-foreground">{tr("settings.mixedListenHost")}</label>
                          <HelpTip
                            ariaLabel={tr("settings.mixedListenHost")}
                            text={tr("settings.mixedListenHostHint")}
                          />
                        </div>
                        <Input
                          type="text"
                          placeholder="127.0.0.1"
                          className="font-mono text-xs"
                          value={settingsDraft.sing_box.mixed_listen || ""}
                          onChange={(e) =>
                            setSettingsDraft((s) =>
                              s ? { ...s, sing_box: { ...s.sing_box, mixed_listen: e.target.value } } : s,
                            )
                          }
                        />
                        <Select
                          size="sm"
                          aria-label={tr("settings.pickFromInterface")}
                          value=""
                          onChange={(e) => {
                            if (!e.target.value) return;
                            const chosen = e.target.value;
                            setSettingsDraft((s) =>
                              s ? { ...s, sing_box: { ...s.sing_box, mixed_listen: chosen } } : s,
                            );
                          }}
                        >
                          <option value="">{tr("settings.pickFromInterface")}</option>
                          {bindAddressOptions.map((opt) => (
                            <option key={`mixed-${opt.value}`} value={opt.value}>
                              {opt.label}
                            </option>
                          ))}
                        </Select>
                      </div>

                      <div className="space-y-1.5">
                        <div className="flex items-center gap-1.5">
                          <label className="text-muted-foreground">{tr("settings.controlPlaneHost")}</label>
                          <HelpTip
                            ariaLabel={tr("settings.controlPlaneHost")}
                            text={tr("settings.controlPlaneHostHint")}
                          />
                        </div>
                        <Input
                          type="text"
                          className="font-mono text-xs"
                          disabled={!isWebRuntime}
                          placeholder="127.0.0.1"
                          value={settingsDraft.server.host ?? "127.0.0.1"}
                          onChange={(e) =>
                            setSettingsDraft((s) =>
                              s ? { ...s, server: { ...s.server, host: e.target.value } } : s,
                            )
                          }
                        />
                        {isWebRuntime ? (
                          <Select
                            size="sm"
                            aria-label={tr("settings.pickFromInterface")}
                            value=""
                            onChange={(e) => {
                              if (!e.target.value) return;
                              const chosen = e.target.value;
                              setSettingsDraft((s) =>
                                s ? { ...s, server: { ...s.server, host: chosen } } : s,
                              );
                            }}
                          >
                            <option value="">{tr("settings.pickFromInterface")}</option>
                            {bindAddressOptions.map((opt) => (
                              <option key={`web-${opt.value}`} value={opt.value}>
                                {opt.label}
                              </option>
                            ))}
                          </Select>
                        ) : null}
                      </div>

                      <div className="space-y-1.5 sm:col-span-2">
                        <div className="flex items-center gap-1.5">
                          <label className="text-muted-foreground">{tr("settings.defaultInterface")}</label>
                          <HelpTip
                            ariaLabel={tr("settings.defaultInterface")}
                            text={tr("settings.defaultInterfaceHint")}
                          />
                        </div>
                        <Select
                          aria-label={tr("settings.defaultInterface")}
                          value={savedDefaultIface}
                          onChange={(e) =>
                            setSettingsDraft((s) =>
                              s ? { ...s, sing_box: { ...s.sing_box, default_interface: e.target.value } } : s,
                            )
                          }
                        >
                          <option value="">
                            {tr("settings.interfaceAutoDetect")}
                            {status?.primary_default_interface
                              ? ` (${tr("settings.primaryDefaultRouteTag")}: ${status.primary_default_interface})`
                              : ""}
                          </option>
                          {!hasSavedIfaceInList ? (
                            <option value={savedDefaultIface}>{savedDefaultIface} (saved)</option>
                          ) : null}
                          {networkInterfaces
                            .filter((nic) => !nic.loopback)
                            .map((nic) => {
                              const addrLabel =
                                (nic.ipv4 && nic.ipv4[0]) || (nic.ipv6 && nic.ipv6[0]) || "no IP";
                              const routeTag = nic.is_primary_default
                                ? ` [${tr("settings.primaryDefaultRouteTag")} · m${nic.default_route_metric ?? 0}]`
                                : nic.has_default_route
                                  ? ` [gw · m${nic.default_route_metric ?? 0}]`
                                  : "";
                              return (
                                <option key={`iface-${nic.name}`} value={nic.name}>
                                  {nic.name} · {addrLabel}
                                  {routeTag}
                                  {nic.up ? "" : " (DOWN)"}
                                </option>
                              );
                            })}
                        </Select>
                      </div>

                      <div className="space-y-1">
                        <label className="text-muted-foreground">{tr("overview.mixedPort")}</label>
                        <Input
                          type="number"
                          value={settingsDraft.sing_box.mixed_port}
                          onChange={(e) =>
                            setSettingsDraft((s) =>
                              s ? { ...s, sing_box: { ...s.sing_box, mixed_port: Number(e.target.value) } } : s,
                            )
                          }
                        />
                      </div>
                      <div className="space-y-1">
                        <label className="text-muted-foreground">{tr("overview.clashPort")}</label>
                        <Input
                          type="number"
                          value={settingsDraft.sing_box.clash_api_port}
                          onChange={(e) =>
                            setSettingsDraft((s) =>
                              s ? { ...s, sing_box: { ...s.sing_box, clash_api_port: Number(e.target.value) } } : s,
                            )
                          }
                        />
                      </div>
                      <div className="space-y-1">
                        <label className="text-muted-foreground">{tr("settings.xraySocksPort")}</label>
                        <Input
                          type="number"
                          value={settingsDraft.xray.socks_port}
                          onChange={(e) =>
                            setSettingsDraft((s) =>
                              s ? { ...s, xray: { ...s.xray, socks_port: Number(e.target.value) } } : s,
                            )
                          }
                        />
                      </div>
                      <div className="space-y-1">
                        <label className="text-muted-foreground">{tr("settings.controlPlanePort")}</label>
                        <Input
                          type="number"
                          value={settingsDraft.server.port}
                          onChange={(e) =>
                            setSettingsDraft((s) =>
                              s ? { ...s, server: { ...s.server, port: Number(e.target.value) } } : s,
                            )
                          }
                        />
                      </div>
                    </div>
                    <Button type="submit" size="sm" disabled={savingSettings}>
                      {tr("action.save")}
                    </Button>
                  </form>
                );
              })()}
            </CardContent>
          </Card>
          )}
          </section>
        ) : null}

      {/* Live 4-Level Log Viewer */}
      <section id="settings-logs" tabIndex={-1} className="scroll-mt-20 outline-none">
      <Card>
        <CardHeader className="flex flex-col gap-2.5 pb-3 sm:flex-row sm:items-center sm:justify-between">
          <CardTitle className="flex shrink-0 items-center gap-2 whitespace-nowrap text-base">
            <ScrollText className="h-5 w-5 shrink-0 text-primary" aria-hidden="true" />
            <span>{tr("settings.logsTitle")}</span>
          </CardTitle>
          <div className="flex min-w-0 flex-1 flex-wrap items-center justify-end gap-2">
            <div className="flex items-center gap-1.5 shrink-0">
              <span className="text-[11px] text-muted-foreground whitespace-nowrap">{tr("settings.coreLogLevel")}:</span>
              <div className="w-24 shrink-0">
                <Select
                  aria-label={tr("settings.coreLogLevel")}
                  size="sm"
                  disabled={savingCoreLogLevel}
                  value={(routing?.log_level || "warn").toLowerCase()}
                  onChange={(e) => void handleUpdateCoreLogLevel(e.target.value)}
                >
                  <option value="warn">WARN</option>
                  <option value="info">INFO</option>
                  <option value="debug">DEBUG</option>
                </Select>
              </div>
            </div>
            <div className="w-24 shrink-0">
              <Select
                aria-label="Log level"
                size="sm"
                value={logLevelFilter}
                onChange={(e) => setLogLevelFilter(e.target.value)}
              >
                <option value="all">ALL</option>
                {showDebugFilter ? <option value="debug">DEBUG</option> : null}
                <option value="info">INFO</option>
                <option value="warn">WARN</option>
                <option value="error">ERROR</option>
              </Select>
            </div>
            <Input
              aria-label={tr("settings.filterLogsPlaceholder")}
              className="h-8 min-h-0 min-w-0 basis-full sm:basis-auto sm:flex-1 sm:max-w-52 text-xs"
              placeholder={tr("settings.filterLogsPlaceholder")}
              value={logSearch}
              onChange={(e) => setLogSearch(e.target.value)}
            />
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-8 shrink-0 whitespace-nowrap"
              onClick={() => void handleExportLogs()}
            >
              <Download className="mr-1.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              {tr("settings.exportLogs")}
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          <div className="max-h-72 space-y-1 overflow-y-auto rounded-[10px] border border-border bg-muted/40 p-2.5 mono-num text-xs">
            {filteredLogs.length === 0 ? (
              <div className="py-4 text-center text-muted-foreground">--</div>
            ) : (
              filteredLogs.map((l) => {
                const lvl = l.level.toLowerCase();
                const cleanMsg = stripAnsiCodes(l.message);
                const fullCopyText = `[${formatLogFullLocal(l.timestamp)}] [${l.core}/${lvl.toUpperCase()}] ${cleanMsg}`;
                const badgeClass =
                  lvl === "error" || lvl === "fatal"
                    ? "border-destructive/40 bg-destructive/15 text-destructive"
                    : lvl === "warn" || lvl === "warning"
                      ? "border-amber-500/40 bg-amber-500/15 text-amber-600 dark:text-amber-400"
                      : lvl === "debug"
                        ? "border-border bg-muted text-muted-foreground"
                        : "border-sky-500/35 bg-sky-500/12 text-sky-600 dark:text-sky-400";
                const msgClass =
                  lvl === "error" || lvl === "fatal"
                    ? "text-destructive"
                    : lvl === "warn" || lvl === "warning"
                      ? "text-amber-600 dark:text-amber-300"
                      : lvl === "debug"
                        ? "text-muted-foreground"
                        : "text-foreground";
                return (
                  <div
                    key={l.seq}
                    role="button"
                    tabIndex={0}
                    title={tr("toast.clickToCopy")}
                    onClick={() => void handleCopyLogLine(fullCopyText)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        void handleCopyLogLine(fullCopyText);
                      }
                    }}
                    className="cursor-pointer rounded-[6px] px-1.5 py-1 leading-relaxed break-words transition-colors hover:bg-background/70 active:bg-background"
                  >
                    <span className="text-[11px] text-muted-foreground">{formatLogTimeLocal(l.timestamp)}</span>{" "}
                    <span className={`inline-flex items-center rounded border px-1 py-0 text-[10px] font-semibold uppercase leading-tight ${badgeClass}`}>
                      {l.core}/{lvl}
                    </span>{" "}
                    <span className={msgClass}>{cleanMsg}</span>
                  </div>
                );
              })
            )}
          </div>
        </CardContent>
      </Card>
      </section>

      <RoutingQrModal
        open={routingQrOpen}
        initialTab={routingQrTab}
        profile={
          routing || {
            mode: "rule",
            block_ads: true,
            bypass_lan: true,
            allow_lan_broadcast: false,
            bypass_cn: true,
            local_dns: "223.5.5.5",
            remote_dns: "https://1.1.1.1/dns-query",
            custom_rules: [],
          }
        }
        onClose={() => setRoutingQrOpen(false)}
        onImported={async (importedProfile) => {
          await api.saveRouting(importedProfile);
          await refreshAll();
          if (androidBridge.available() && androidBridge.getVpnStatus()?.active) {
            androidBridge.prepareAndStartVpn({
              per_app_mode: importedProfile.per_app_mode || "all",
              per_app_packages: importedProfile.per_app_packages || [],
              bypass_lan: importedProfile.bypass_lan,
              allow_lan_broadcast: Boolean(importedProfile.bypass_lan && importedProfile.allow_lan_broadcast),
            });
          }
        }}
      />
      <ModalDialog
        open={compiledConfigModal.open}
        onClose={() => setCompiledConfigModal((m) => ({ ...m, open: false }))}
        ariaLabel={tr("settings.compiledConfigTitle")}
        className="max-w-3xl overflow-hidden"
      >
        <div className="flex max-h-[85dvh] flex-col overflow-hidden bg-card">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
            <div className="flex flex-wrap items-center gap-2">
              <Code2 className="h-4 w-4 text-primary" aria-hidden="true" />
              <span className="text-sm font-semibold text-foreground">{tr("settings.compiledConfigTitle")}</span>
              {compiledConfigModal.engine ? (
                <span className="badge-radius border border-border bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                  {compiledConfigModal.engine}
                </span>
              ) : null}
              {compiledConfigModal.redacted ? (
                <span className="badge-radius border border-emerald-500/35 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] font-medium text-emerald-600 dark:text-emerald-400">
                  {tr("settings.compiledConfigRedacted")}
                </span>
              ) : null}
            </div>
            <div className="flex items-center gap-1.5">
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={compiledConfigModal.loading || !compiledConfigModal.config}
                onClick={() => void handleCopyLogLine(compiledConfigModal.config)}
              >
                <Copy className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                {tr("action.copy")}
              </Button>
              <button
                type="button"
                aria-label={tr("action.close")}
                onClick={() => setCompiledConfigModal((m) => ({ ...m, open: false }))}
                className="inline-flex h-8 w-8 items-center justify-center rounded-md text-muted-foreground hover:bg-muted hover:text-foreground"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
          </div>
          <div className="scrollable-surface flex-1 overflow-auto bg-muted/40 p-4">
            {compiledConfigModal.loading ? (
              <div className="py-12 text-center text-xs text-muted-foreground">{tr("common.loadingView")}</div>
            ) : (
              <pre className="whitespace-pre-wrap break-all font-mono text-[11px] leading-relaxed text-foreground">
                {compiledConfigModal.config || "{}"}
              </pre>
            )}
          </div>
        </div>
      </ModalDialog>
      <ListenerRoutingModal
        open={Boolean(editingPolicyListener)}
        listener={editingPolicyListener}
        isAndroid={isAndroid}
        nodes={nodes}
        groups={groups}
        listeners={listeners}
        onClose={() => setEditingPolicyListener(null)}
        onSave={handleSaveListenerPolicy}
      />
      <SudoPasswordModal
        open={sudoModalOpen}
        onClose={() => setSudoModalOpen(false)}
        os={tunState?.privilege?.os}
        sudoCached={Boolean(tunState?.sudo_cached)}
        onSuccess={async () => {
          await refreshAll();
        }}
      />
    </div>
  );
}
