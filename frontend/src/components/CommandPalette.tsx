// SPDX-License-Identifier: MPL-2.0

import { InlineButton, InlineInput } from "@/components/ui/inline.tsx";
import { dialogClosedBy, useDialogLayer } from "./ui/layers.ts";
import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  ArrowUpCircle,
  Compass,
  FolderKanban,
  Globe,
  Power,
  Rss,
  Search,
  Server,
  Settings2,
  Shield,
  Split,
  X,
} from "lucide-react";
import { formatLatency } from "../lib/helpers.ts";
import { api, formatApiError, isAndroidClient } from "../lib/api.ts";
import {
  type ClientPoint,
  isPointOutsideRect,
  swallowNextClickAfterDismiss,
} from "../lib/overlayDismiss.ts";
import { type NavTab, useAppStore } from "../store/appStore.ts";

interface CommandEntry {
  id: string;
  group: string;
  label: string;
  meta?: string;
  icon: React.ComponentType<{ className?: string }>;
  keywords: string;
  active?: boolean;
  run: () => void | Promise<void>;
}

export function CommandPalette() {
  const {
    locale,
    tr,
    commandPaletteOpen,
    setCommandPaletteOpen,
    setActiveTab,
    navigateTo,
    dispatchTabAction,
    status,
    isProxyRunning,
    isTunActive,
    systemProxyEnabled,
    routing,
    nodes,
    groups,
    toggleConnect,
    toggleTUN,
    toggleSystemProxy,
    refreshAll,
    notify,
  } = useAppStore();

  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const pointerDownOutsideRef = useRef<ClientPoint | null>(null);
  useDialogLayer(commandPaletteOpen, dialogRef, pointerDownOutsideRef, () => setCommandPaletteOpen(false));
  const itemRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const [query, setQuery] = useState("");
  const [activeIdx, setActiveIdx] = useState(0);

  // Global Cmd/Ctrl+K toggle
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCommandPaletteOpen(!commandPaletteOpen);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [commandPaletteOpen, setCommandPaletteOpen]);

  // Sync React boolean state with native top-layer <dialog>
  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (commandPaletteOpen) {
      setQuery("");
      setActiveIdx(0);
      if (!dlg.open) {
        dlg.showModal();
      }
      requestAnimationFrame(() => inputRef.current?.focus());
    } else if (dlg.open) {
      dlg.close();
    }
  }, [commandPaletteOpen]);

  const entries = useMemo<CommandEntry[]>(() => {
    const navGroup = tr("cmd.groupNav");
    const actGroup = tr("cmd.groupActions");
    const pgGroup = tr("cmd.groupPolicyGroups");
    const nodeGroup = tr("cmd.groupNodes");

    const switchMode = async (nextMode: "rule" | "global" | "direct") => {
      if (!routing) return;
      try {
        await api.saveRouting({ ...routing, mode: nextMode });
        await refreshAll();
      } catch (err) {
        notify(formatApiError(err), "error");
      }
    };

    const items: CommandEntry[] = [
      {
        id: "nav:overview",
        group: navGroup,
        label: tr("nav.overview"),
        meta: "1",
        icon: Activity,
        keywords: "overview dashboard home 概览 首页",
        run: () => setActiveTab("overview" as NavTab),
      },
      {
        id: "nav:proxies",
        group: navGroup,
        label: tr("nav.proxies"),
        meta: "2",
        icon: Server,
        keywords: "proxies nodes groups 节点 分组",
        run: () => setActiveTab("proxies"),
      },
      {
        id: "nav:connections",
        group: navGroup,
        label: tr("nav.connections"),
        meta: "3",
        icon: Compass,
        keywords: "connections traffic active 实时 连接",
        run: () => setActiveTab("connections"),
      },
      {
        id: "nav:subscriptions",
        group: navGroup,
        label: tr("nav.subscriptions"),
        meta: "4",
        icon: Rss,
        keywords: "subscriptions feeds 订阅",
        run: () => setActiveTab("subscriptions"),
      },
      {
        id: "nav:routing",
        group: navGroup,
        label: tr("nav.routing"),
        meta: "5",
        icon: Split,
        keywords: "routing dns rules 路由 规则",
        run: () => setActiveTab("routing"),
      },
      {
        id: "nav:settings",
        group: navGroup,
        label: tr("nav.settings"),
        meta: "6",
        icon: Settings2,
        keywords: "settings logs inbound gpu 设置 日志 入站",
        run: () => setActiveTab("settings"),
      },
      ...(status?.capabilities?.router_tproxy?.supported
        ? [
            {
              id: "nav:tproxy",
              group: navGroup,
              label: tr("cmd.navTproxy"),
              icon: Shield,
              keywords: "tproxy tun gvisor system router transparent bypass mtkhnat 透明代理 路由 绕过",
              run: () => navigateTo("settings", "settings-tproxy"),
            },
          ]
        : []),
      {
        id: "nav:rules",
        group: navGroup,
        label: tr("cmd.navRules"),
        icon: Split,
        keywords: "custom rules visual preset steam ai google github 自定义 规则 预设 分流",
        run: () => navigateTo("routing", "routing-rules"),
      },
      {
        id: "nav:dns-diag",
        group: navGroup,
        label: tr("cmd.navDnsDiag"),
        icon: Compass,
        keywords: "dns diagnostics leak lookup 诊断 泄漏 解析",
        run: () => navigateTo("routing", "routing-dns-diag"),
      },
      {
        id: "nav:listeners",
        group: navGroup,
        label: tr("cmd.navListeners"),
        icon: Server,
        keywords: "listeners inbound socks http port lan 入站 监听 端口",
        run: () => navigateTo("settings", "settings-listeners"),
      },
      {
        id: "nav:security",
        group: navGroup,
        label: tr("cmd.navSecurity"),
        icon: Shield,
        keywords: "security password lock idle biometric appliance 安全 密码 锁屏 指纹",
        run: () => navigateTo("settings", "settings-security"),
      },
      {
        id: "nav:logs",
        group: navGroup,
        label: tr("cmd.navLogs"),
        icon: Activity,
        keywords: "logs debug error runtime sing-box 日志 排错",
        run: () => navigateTo("settings", "settings-logs"),
      },
      {
        id: "act:connect",
        group: actGroup,
        label: tr("cmd.actionToggleConnect"),
        meta: isProxyRunning ? tr("status.running") : tr("status.stopped"),
        icon: Power,
        keywords: "connect disconnect toggle start stop 连接 断开 开关",
        run: () => toggleConnect(),
      },
      ...(isAndroidClient() || status?.capabilities?.tun?.supported !== false
        ? [
            {
              id: "act:tun",
              group: actGroup,
              label: tr("cmd.actionToggleTun"),
              meta: isTunActive ? "ON" : "OFF",
              icon: Shield,
              keywords: "tun virtual nic 虚拟网卡 接管",
              run: () => toggleTUN(!isTunActive),
            },
          ]
        : []),
      ...(!isAndroidClient() && status?.capabilities?.system_proxy?.supported !== false
        ? [
            {
              id: "act:sysproxy",
              group: actGroup,
              label: tr("cmd.actionToggleSysProxy"),
              meta: systemProxyEnabled ? "ON" : "OFF",
              icon: Globe,
              keywords: "system proxy http socks 系统代理",
              run: () => toggleSystemProxy(!systemProxyEnabled),
            },
          ]
        : []),
      {
        id: "act:mode-rule",
        group: actGroup,
        label: tr("cmd.actionModeRule"),
        meta: routing?.mode === "rule" ? "ACTIVE" : undefined,
        icon: Split,
        keywords: "mode rule split 规则分流",
        active: routing?.mode === "rule",
        run: () => switchMode("rule"),
      },
      {
        id: "act:mode-global",
        group: actGroup,
        label: tr("cmd.actionModeGlobal"),
        meta: routing?.mode === "global" ? "ACTIVE" : undefined,
        icon: Split,
        keywords: "mode global 全局代理",
        active: routing?.mode === "global",
        run: () => switchMode("global"),
      },
      {
        id: "act:mode-direct",
        group: actGroup,
        label: tr("cmd.actionModeDirect"),
        meta: routing?.mode === "direct" ? "ACTIVE" : undefined,
        icon: Split,
        keywords: "mode direct 直连",
        active: routing?.mode === "direct",
        run: () => switchMode("direct"),
      },
      {
        id: "act:check-update",
        group: actGroup,
        label: tr("update.cmdAction"),
        meta: tr("app.version"),
        icon: ArrowUpCircle,
        keywords: "update upgrade version release 检查更新 版本 升级",
        run: () => {
          dispatchTabAction("settings", "update-check", "settings-cores");
        },
      },
    ];

    for (const g of groups) {
      items.push({
        id: `group:${g.id}`,
        group: pgGroup,
        label: g.name,
        meta: `${g.strategy} · ${g.node_ids?.length || 0}`,
        icon: FolderKanban,
        keywords: `group ${g.name} ${g.strategy} 策略组`,
        active: isProxyRunning && status?.active_group_id === g.id,
        run: () => toggleConnect({ groupId: g.id }),
      });
    }

    for (const n of nodes) {
      const display = n.user_alias || n.name;
      items.push({
        id: `node:${n.id}`,
        group: nodeGroup,
        label: display,
        meta: `${n.protocol.toUpperCase()} · ${formatLatency(n.latency)}`,
        icon: Server,
        keywords: `node ${display} ${n.name} ${n.address} ${n.protocol} 节点`,
        active: isProxyRunning && !status?.active_group_id && status?.active_node_id === n.id,
        run: () => toggleConnect({ nodeId: n.id }),
      });
    }

    return items;
  }, [
    tr,
    routing,
    status,
    isProxyRunning,
    isTunActive,
    systemProxyEnabled,
    groups,
    nodes,
    setActiveTab,
    navigateTo,
    dispatchTabAction,
    toggleConnect,
    toggleTUN,
    toggleSystemProxy,
    refreshAll,
    notify,
  ]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) {
      // Show nav, actions, policy groups, and top 8 nodes cleanly when empty
      const nodeCount = { n: 0 };
      return entries.filter((entry) => {
        if (!entry.id.startsWith("node:")) return true;
        nodeCount.n += 1;
        return nodeCount.n <= 8;
      });
    }
    const tokens = q.split(/\s+/).filter(Boolean);
    return entries
      .filter((entry) => {
        const hay = `${entry.label} ${entry.keywords} ${entry.meta ?? ""}`.toLowerCase();
        return tokens.every((tok) => hay.includes(tok));
      })
      .slice(0, 32);
  }, [entries, query]);

  useEffect(() => {
    setActiveIdx((prev) => (filtered.length === 0 ? 0 : Math.min(prev, filtered.length - 1)));
  }, [filtered.length]);

  useEffect(() => {
    const btn = itemRefs.current[activeIdx];
    btn?.scrollIntoView({ block: "nearest" });
  }, [activeIdx]);

  const executeEntry = (entry: CommandEntry | undefined) => {
    if (!entry) return;
    setCommandPaletteOpen(false);
    void entry.run();
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setActiveIdx((i) => (filtered.length === 0 ? 0 : (i + 1) % filtered.length));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActiveIdx((i) => (filtered.length === 0 ? 0 : (i - 1 + filtered.length) % filtered.length));
    } else if (e.key === "Enter") {
      e.preventDefault();
      executeEntry(filtered[activeIdx]);
    } else if (e.key === "Escape") {
      e.preventDefault();
      setCommandPaletteOpen(false);
    }
  };

  // Group filtered items preserving order for visual section labels
  const sections = useMemo(() => {
    const map = new Map<string, Array<{ entry: CommandEntry; index: number }>>();
    filtered.forEach((entry, index) => {
      const list = map.get(entry.group);
      if (list) list.push({ entry, index });
      else map.set(entry.group, [{ entry, index }]);
    });
    return Array.from(map.entries());
  }, [filtered]);

  return (
    <dialog
      ref={dialogRef}
      className="command-palette-dialog text-popover-foreground"
      closedby={dialogClosedBy()}
      onClose={(e) => {
        if (e.target !== dialogRef.current) return;
        const outsidePt = pointerDownOutsideRef.current;
        pointerDownOutsideRef.current = null;
        if (outsidePt) {
          swallowNextClickAfterDismiss(outsidePt.x, outsidePt.y);
        }
        if (dialogRef.current) dialogRef.current.returnValue = "";
        setCommandPaletteOpen(false);
      }}
      onCancel={(e) => {
        e.preventDefault();
        e.stopPropagation();
        const outsidePt = pointerDownOutsideRef.current;
        pointerDownOutsideRef.current = null;
        if (outsidePt) {
          swallowNextClickAfterDismiss(outsidePt.x, outsidePt.y);
        }
        setCommandPaletteOpen(false);
      }}
      onPointerDown={(e) => {
        e.stopPropagation();
        const dlg = dialogRef.current;
        if (!dlg || e.target !== dlg) {
          pointerDownOutsideRef.current = null;
          return;
        }
        pointerDownOutsideRef.current = isPointOutsideRect(
          e.clientX,
          e.clientY,
          dlg.getBoundingClientRect(),
        )
          ? { x: e.clientX, y: e.clientY }
          : null;
      }}
      onPointerCancel={() => {
        pointerDownOutsideRef.current = null;
      }}
      onClick={(e) => {
        const dlg = dialogRef.current;
        const startedOutside = pointerDownOutsideRef.current;
        if (e.target !== dlg) {
          pointerDownOutsideRef.current = null;
          return;
        }
        if (startedOutside && dlg && isPointOutsideRect(e.clientX, e.clientY, dlg.getBoundingClientRect())) {
          pointerDownOutsideRef.current = null;
          e.preventDefault();
          e.stopPropagation();
          setCommandPaletteOpen(false);
          return;
        }
        pointerDownOutsideRef.current = null;
      }}
    >
      <div onKeyDown={handleKeyDown} className="flex flex-col max-h-[min(70dvh,540px)]">
        <div className="flex items-center gap-2.5 border-b border-border px-3.5 py-2.5">
          <Search className="w-4 h-4 shrink-0 text-muted-foreground" />
          <InlineInput
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIdx(0);
            }}
            placeholder={tr("cmd.placeholder")}
            aria-label={tr("cmd.placeholder")}
            className="w-full bg-transparent text-[13px] max-md:text-[15px] text-foreground placeholder:text-muted-foreground focus:outline-none min-h-8 max-md:min-h-10"
          />
          {query ? (
            <InlineButton
              type="button"
              tabIndex={-1}
              onPointerDown={(e) => e.preventDefault()}
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => {
                setQuery("");
                setActiveIdx(0);
                inputRef.current?.focus({ preventScroll: true });
              }}
              aria-label={locale === "zh-CN" ? "清除" : "Clear"}
              className="keep-icon-size inline-flex h-6 w-6 min-h-0 min-w-0 max-md:h-7 max-md:w-7 shrink-0 items-center justify-center rounded-full text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
            >
              <X className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            </InlineButton>
          ) : (
            <InlineButton
              type="button"
              onClick={() => setCommandPaletteOpen(false)}
              aria-label={tr("action.close")}
              className="keep-icon-size inline-flex sm:hidden h-7 w-7 min-h-0 min-w-0 shrink-0 items-center justify-center rounded-full text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
            >
              <X className="h-4 w-4 shrink-0" aria-hidden="true" />
            </InlineButton>
          )}
          <kbd className="hidden sm:inline-flex items-center px-1.5 py-0.5 text-[11px] mono-num rounded-[4px] border border-border bg-muted text-muted-foreground">
            ESC
          </kbd>
        </div>

        <div className="overflow-y-auto p-1.5 space-y-2" role="listbox" aria-label={tr("cmd.trigger")}>
          {sections.length === 0 ? (
            <div className="py-8 text-center text-xs text-muted-foreground">{tr("cmd.empty")}</div>
          ) : (
            sections.map(([groupName, rows]) => (
              <div key={groupName} className="space-y-0.5">
                <div className="px-2.5 py-1 text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                  {groupName}
                </div>
                {rows.map(({ entry, index }) => {
                  const Icon = entry.icon;
                  const isFocused = index === activeIdx;
                  return (
                    <InlineButton
                      key={entry.id}
                      ref={(el) => {
                        itemRefs.current[index] = el;
                      }}
                      type="button"
                      role="option"
                      aria-selected={isFocused}
                      onMouseEnter={() => setActiveIdx(index)}
                      onClick={() => executeEntry(entry)}
                      className={`w-full flex items-center justify-between gap-2.5 px-2.5 py-1.5 max-md:py-2.5 min-h-[34px] max-md:min-h-[48px] rounded-[6px] text-left transition-colors duration-100 ${
                        isFocused ? "bg-accent text-accent-foreground" : "text-foreground hover:bg-muted/70"
                      }`}
                    >
                      <span className="flex items-center gap-2.5 min-w-0">
                        <Icon className="w-4 h-4 shrink-0 opacity-80" />
                        <span className="truncate text-[13px] max-md:text-[15px] font-medium">{entry.label}</span>
                        {entry.active && (
                          <span className="badge-radius px-1.5 py-0.5 text-[10px] font-semibold bg-primary/15 text-primary border border-primary/30 shrink-0">
                            ACTIVE
                          </span>
                        )}
                      </span>
                      {entry.meta && (
                        <span className="text-[11px] mono-num text-muted-foreground shrink-0">{entry.meta}</span>
                      )}
                    </InlineButton>
                  );
                })}
              </div>
            ))
          )}
        </div>

        <div className="flex items-center justify-between border-t border-border px-3.5 py-2 text-[11px] mono-num text-muted-foreground bg-muted/40 rounded-b-[12px]">
          <span>{tr("cmd.hint")}</span>
          <span>{filtered.length}</span>
        </div>
      </div>
    </dialog>
  );
}
