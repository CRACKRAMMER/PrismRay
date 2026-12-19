// SPDX-License-Identifier: MPL-2.0

import { InlineButton } from "@/components/ui/inline.tsx";
import { useLayer } from "@crackrammer/prism-design-react";
import React, { useEffect, useId, useState } from "react";
import { ArrowDown, ArrowUp, Pencil, Plus, Route, Trash2, X } from "lucide-react";
import type {
  GroupConfig,
  ListenConfig,
  ListenerCustomRulesMode,
  ListenerRoutingMode,
  ListenerRoutingPolicy,
  NodeConfig,
  RoutingRule,
} from "../lib/api.ts";
import { useAppStore } from "../store/appStore.ts";
import { formatListenerPolicySummary } from "../lib/helpers.ts";
import { RuleEditorModal } from "./RuleEditorModal.tsx";
import { Button } from "./ui/button.tsx";
import { Select } from "./ui/select.tsx";
import { Switch } from "./ui/switch.tsx";

export { formatListenerPolicySummary };

interface ListenerRoutingModalProps {
  open: boolean;
  listener: ListenConfig | null;
  isAndroid: boolean;
  nodes: NodeConfig[];
  groups: GroupConfig[];
  listeners: ListenConfig[];
  onClose: () => void;
  onSave: (policy: ListenerRoutingPolicy | undefined) => Promise<void>;
}

const DEFAULT_POLICY: ListenerRoutingPolicy = {
  mode: "",
  rule_strategy: "whitelist",
  blacklist_rule_set: "not_cn",
  custom_final_outbound: "direct",
  bypass_lan: true,
  block_ads: false,
  custom_rules_mode: "inherit",
  custom_rules: [],
};

export function ListenerRoutingModal({
  open,
  listener,
  isAndroid,
  nodes,
  groups,
  listeners,
  onClose,
  onSave,
}: ListenerRoutingModalProps) {
  const { tr, locale } = useAppStore();
  const zh = locale === "zh-CN";
  const idPrefix = useId();
  const [draft, setDraft] = useState<ListenerRoutingPolicy>(DEFAULT_POLICY);
  const [saving, setSaving] = useState(false);
  const [ruleModalOpen, setRuleModalOpen] = useState(false);
  const [editingRuleIdx, setEditingRuleIdx] = useState<number | null>(null);

  useEffect(() => {
    if (!open || !listener) return;
    const src = listener.routing_policy;
    setDraft({
      mode: src?.mode || "",
      rule_strategy: src?.rule_strategy || "whitelist",
      blacklist_rule_set: src?.blacklist_rule_set || "not_cn",
      custom_final_outbound: src?.custom_final_outbound || "direct",
      bypass_lan: src?.bypass_lan !== false,
      block_ads: Boolean(src?.block_ads),
      custom_rules_mode: src?.custom_rules_mode || "inherit",
      custom_rules: Array.isArray(src?.custom_rules) ? src.custom_rules.map((r) => ({ ...r })) : [],
    });
    setRuleModalOpen(false);
    setEditingRuleIdx(null);
  }, [open, listener]);

  const panel = React.useRef<HTMLDivElement>(null);
  useLayer({ panel, open: open && !!listener, modal: true, onDismiss: onClose });

  if (!open || !listener) return null;

  const mode = draft.mode || "";
  const strategy = draft.rule_strategy || "whitelist";
  const customMode = draft.custom_rules_mode || "inherit";
  const rules = draft.custom_rules || [];

  const handleSaveRule = (rule: RoutingRule) => {
    setDraft((prev) => {
      const next = [...(prev.custom_rules || [])];
      if (editingRuleIdx !== null && editingRuleIdx >= 0 && editingRuleIdx < next.length) {
        next[editingRuleIdx] = rule;
      } else {
        next.push(rule);
      }
      return { ...prev, custom_rules: next };
    });
    setRuleModalOpen(false);
    setEditingRuleIdx(null);
  };

  const moveRule = (idx: number, delta: number) => {
    setDraft((prev) => {
      const next = [...(prev.custom_rules || [])];
      const target = idx + delta;
      if (target < 0 || target >= next.length) return prev;
      [next[idx], next[target]] = [next[target], next[idx]];
      return { ...prev, custom_rules: next };
    });
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      const payload: ListenerRoutingPolicy | undefined =
        !mode
          ? undefined
          : {
              mode,
              rule_strategy: strategy,
              blacklist_rule_set: draft.blacklist_rule_set || "not_cn",
              custom_final_outbound: draft.custom_final_outbound || "direct",
              bypass_lan: draft.bypass_lan !== false,
              block_ads: Boolean(draft.block_ads),
              custom_rules_mode: customMode,
              custom_rules: rules,
            };
      await onSave(payload);
      onClose();
    } finally {
      setSaving(false);
    }
  };

  const ruleSummary = (r: RoutingRule) => {
    const bits: string[] = [];
    if (r.domains?.length) bits.push(`domain:${r.domains.slice(0, 2).join(",")}`);
    if (r.domain_suffix?.length) bits.push(`suffix:${r.domain_suffix.slice(0, 2).join(",")}`);
    if (r.domain_keyword?.length) bits.push(`kw:${r.domain_keyword.slice(0, 2).join(",")}`);
    if (r.ip_cidr?.length) bits.push(`ip:${r.ip_cidr.slice(0, 2).join(",")}`);
    if (r.rule_set?.length) bits.push(`rs:${r.rule_set.slice(0, 2).join(",")}`);
    if (r.port?.length) bits.push(`port:${r.port.slice(0, 3).join(",")}`);
    return bits.join(" · ") || (zh ? "自定义匹配" : "Custom match");
  };

  return (
    <>
      <div
        className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 p-4 backdrop-blur-[2px]"
        ref={panel}
        role="dialog"
        aria-modal="true"
        aria-label={tr("settings.listenerPolicyTitle")}
        onPointerDown={(e) => {
          if (e.target === e.currentTarget) {
            e.preventDefault();
            e.stopPropagation();
          }
        }}
        onClick={(e) => {
          if (e.target === e.currentTarget) {
            e.preventDefault();
            e.stopPropagation();
          }
        }}
      >
        <div className="flex max-h-[88vh] w-full max-w-2xl flex-col overflow-hidden rounded-[12px] border border-border bg-card text-foreground shadow-2xl">
          <div className="flex items-center justify-between border-b border-border px-5 py-3.5">
            <div className="flex min-w-0 items-center gap-2">
              <Route className="h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
              <h3 className="truncate text-sm font-semibold">
                {tr("settings.listenerPolicyTitle")} · {listener.name || listener.id} ({listener.protocol}:{listener.port})
              </h3>
            </div>
            <InlineButton
              type="button"
              onClick={onClose}
              aria-label={tr("action.cancel")}
              className="inline-flex h-8 w-8 items-center justify-center rounded-lg text-muted-foreground hover:bg-muted hover:text-foreground"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </InlineButton>
          </div>

          <form onSubmit={(e) => void handleSubmit(e)} className="flex min-h-0 flex-1 flex-col">
            <div className="flex-1 space-y-4 overflow-y-auto px-5 py-4 text-xs">
              <div className="space-y-1.5">
                <label htmlFor={`${idPrefix}-mode`} className="block font-medium text-foreground">
                  {zh ? "路由模式" : "Routing Mode"}
                </label>
                <Select
                  id={`${idPrefix}-mode`}
                  size="sm"
                  value={mode}
                  onChange={(e) =>
                    setDraft((prev) => ({ ...prev, mode: e.target.value as ListenerRoutingMode }))
                  }
                >
                  <option value="">
                    {zh
                      ? "默认（绑定专属出口时直通该出口，未绑定则跟随全局）"
                      : "Default (direct to bound exit, or global when unbound)"}
                  </option>
                  <option value="inherit">
                    {zh
                      ? "继承全局分流规则（代理流量走本监听绑定出口）"
                      : "Inherit Global Rules (proxy traffic uses listener exit)"}
                  </option>
                  <option value="rule">{zh ? "独立规则分流" : "Independent Rule Routing"}</option>
                  <option value="global">{zh ? "独立全局代理（全走本监听出口）" : "Independent Global Proxy"}</option>
                  <option value="direct">{zh ? "独立全直连" : "Independent Direct"}</option>
                </Select>
              </div>

              {mode === "rule" ? (
                <div className="space-y-3 rounded-[10px] border border-border bg-muted/20 p-3.5">
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <div className="space-y-1">
                      <label htmlFor={`${idPrefix}-strat`} className="block font-medium text-foreground">
                        {zh ? "分流策略" : "Rule Strategy"}
                      </label>
                      <Select
                        id={`${idPrefix}-strat`}
                        size="sm"
                        value={strategy}
                        onChange={(e) =>
                          setDraft((prev) => ({
                            ...prev,
                            rule_strategy: e.target.value as "whitelist" | "blacklist" | "custom",
                          }))
                        }
                      >
                        <option value="whitelist">{zh ? "白名单 · 绕过大陆 (CN 直连，其余走代理)" : "Whitelist · Bypass CN"}</option>
                        <option value="blacklist">{zh ? "黑名单 · 仅命中规则走代理 (其余直连)" : "Blacklist · Proxy Listed Only"}</option>
                        <option value="custom">{zh ? "仅自定义规则" : "Custom Rules Only"}</option>
                      </Select>
                    </div>

                    {strategy === "blacklist" ? (
                      <div className="space-y-1">
                        <label htmlFor={`${idPrefix}-bl`} className="block font-medium text-foreground">
                          {zh ? "黑名单规则集" : "Blacklist Rule Set"}
                        </label>
                        <Select
                          id={`${idPrefix}-bl`}
                          size="sm"
                          value={draft.blacklist_rule_set || "not_cn"}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              blacklist_rule_set: e.target.value as "not_cn" | "gfw",
                            }))
                          }
                        >
                          <option value="not_cn">{zh ? "海外非大陆域名 (geosite-geolocation-!cn)" : "Non-CN (geosite-geolocation-!cn)"}</option>
                          <option value="gfw">{zh ? "GFW 封锁名单 (geosite-gfw)" : "GFW List (geosite-gfw)"}</option>
                        </Select>
                      </div>
                    ) : strategy === "custom" ? (
                      <div className="space-y-1">
                        <label htmlFor={`${idPrefix}-cf`} className="block font-medium text-foreground">
                          {zh ? "未命中规则默认去向" : "Unmatched Fallback"}
                        </label>
                        <Select
                          id={`${idPrefix}-cf`}
                          size="sm"
                          value={draft.custom_final_outbound || "direct"}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              custom_final_outbound: e.target.value as "direct" | "proxy",
                            }))
                          }
                        >
                          <option value="direct">{zh ? "直连 (direct)" : "Direct"}</option>
                          <option value="proxy">{zh ? "走本监听绑定出口 (proxy)" : "Listener Proxy Exit"}</option>
                        </Select>
                      </div>
                    ) : null}
                  </div>

                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    <div className="flex items-center justify-between gap-2 rounded-[8px] border border-border/70 bg-background px-3 py-2">
                      <label htmlFor={`${idPrefix}-lan`} className="cursor-pointer font-medium text-foreground">
                        {zh ? "绕过局域网与私有 IP" : "Bypass LAN & Private IPs"}
                      </label>
                      <Switch
                        id={`${idPrefix}-lan`}
                        checked={draft.bypass_lan !== false}
                        onCheckedChange={(checked) => setDraft((prev) => ({ ...prev, bypass_lan: checked }))}
                      />
                    </div>
                    <div className="flex items-center justify-between gap-2 rounded-[8px] border border-border/70 bg-background px-3 py-2">
                      <label htmlFor={`${idPrefix}-ads`} className="cursor-pointer font-medium text-foreground">
                        {zh ? "屏蔽广告域名" : "Block Ad Domains"}
                      </label>
                      <Switch
                        id={`${idPrefix}-ads`}
                        checked={Boolean(draft.block_ads)}
                        onCheckedChange={(checked) => setDraft((prev) => ({ ...prev, block_ads: checked }))}
                      />
                    </div>
                  </div>

                  <div className="space-y-2 border-t border-border/60 pt-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <label htmlFor={`${idPrefix}-crmode`} className="font-medium text-foreground">
                        {zh ? "自定义规则模式" : "Custom Rules Mode"}
                      </label>
                      <div className="w-60 max-w-full">
                        <Select
                          id={`${idPrefix}-crmode`}
                          size="sm"
                          value={customMode}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              custom_rules_mode: e.target.value as ListenerCustomRulesMode,
                            }))
                          }
                        >
                          <option value="inherit">{zh ? "继承全局自定义规则" : "Inherit Global Rules"}</option>
                          <option value="append">{zh ? "本监听规则优先 + 追加全局规则" : "Listener Rules + Global"}</option>
                          <option value="override">{zh ? "仅使用本监听独立规则" : "Listener Rules Only"}</option>
                          <option value="off">{zh ? "关闭自定义规则" : "Disable Custom Rules"}</option>
                        </Select>
                      </div>
                    </div>

                    {customMode === "append" || customMode === "override" ? (
                      <div className="space-y-2">
                        <div className="flex items-center justify-between">
                          <span className="text-[11px] text-muted-foreground">
                            {zh
                              ? `本监听独立自定义规则（${rules.length} 条；规则中出站选 proxy 将指向本监听绑定出口）`
                              : `Listener Custom Rules (${rules.length}; outbound "proxy" routes to this listener's bound exit)`}
                          </span>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            onClick={() => {
                              setEditingRuleIdx(null);
                              setRuleModalOpen(true);
                            }}
                          >
                            <Plus className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
                            {zh ? "添加规则" : "Add Rule"}
                          </Button>
                        </div>

                        {rules.length === 0 ? (
                          <div className="rounded-[8px] border border-dashed border-border px-3 py-3 text-center text-[11px] text-muted-foreground">
                            {zh ? "暂无独立自定义规则，点击右上角添加" : "No custom rules yet."}
                          </div>
                        ) : (
                          <div className="space-y-1.5">
                            {rules.map((r, idx) => (
                              <div
                                key={r.id || `lr-${idx}`}
                                className="flex items-center justify-between gap-2 rounded-[8px] border border-border bg-background px-2.5 py-1.5"
                              >
                                <div className="min-w-0 flex-1">
                                  <div className="flex items-center gap-1.5">
                                    <span className="truncate font-medium text-foreground">
                                      {r.name || `${zh ? "规则" : "Rule"} #${idx + 1}`}
                                    </span>
                                    <span className="badge-radius border border-primary/30 bg-primary/10 px-1.5 py-0.2 text-[10px] font-medium text-primary">
                                      {r.outbound || "proxy"}
                                    </span>
                                  </div>
                                  <div className="truncate font-mono text-[10px] text-muted-foreground">
                                    {ruleSummary(r)}
                                  </div>
                                </div>
                                <div className="flex shrink-0 items-center gap-1">
                                  <Switch
                                    aria-label={r.name || `Rule ${idx + 1}`}
                                    checked={r.enabled}
                                    onCheckedChange={(checked) =>
                                      setDraft((prev) => {
                                        const next = [...(prev.custom_rules || [])];
                                        next[idx] = { ...next[idx], enabled: checked };
                                        return { ...prev, custom_rules: next };
                                      })
                                    }
                                  />
                                  <InlineButton
                                    type="button"
                                    disabled={idx === 0}
                                    onClick={() => moveRule(idx, -1)}
                                    className="inline-flex h-7 w-7 items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground disabled:opacity-30"
                                    aria-label="Move up"
                                  >
                                    <ArrowUp className="h-3.5 w-3.5" aria-hidden="true" />
                                  </InlineButton>
                                  <InlineButton
                                    type="button"
                                    disabled={idx === rules.length - 1}
                                    onClick={() => moveRule(idx, 1)}
                                    className="inline-flex h-7 w-7 items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground disabled:opacity-30"
                                    aria-label="Move down"
                                  >
                                    <ArrowDown className="h-3.5 w-3.5" aria-hidden="true" />
                                  </InlineButton>
                                  <InlineButton
                                    type="button"
                                    onClick={() => {
                                      setEditingRuleIdx(idx);
                                      setRuleModalOpen(true);
                                    }}
                                    className="inline-flex h-7 w-7 items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground"
                                    aria-label={tr("action.edit")}
                                  >
                                    <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                                  </InlineButton>
                                  <InlineButton
                                    type="button"
                                    onClick={() =>
                                      setDraft((prev) => ({
                                        ...prev,
                                        custom_rules: (prev.custom_rules || []).filter((_, i) => i !== idx),
                                      }))
                                    }
                                    className="inline-flex h-7 w-7 items-center justify-center rounded text-muted-foreground hover:bg-destructive/15 hover:text-destructive"
                                    aria-label={tr("action.delete")}
                                  >
                                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                                  </InlineButton>
                                </div>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    ) : null}
                  </div>
                </div>
              ) : mode === "global" ? (
                <div className="flex items-center justify-between gap-2 rounded-[8px] border border-border/70 bg-muted/20 px-3 py-2">
                  <label htmlFor={`${idPrefix}-glob-lan`} className="cursor-pointer font-medium text-foreground">
                    {zh ? "绕过局域网与私有 IP" : "Bypass LAN & Private IPs"}
                  </label>
                  <Switch
                    id={`${idPrefix}-glob-lan`}
                    checked={draft.bypass_lan !== false}
                    onCheckedChange={(checked) => setDraft((prev) => ({ ...prev, bypass_lan: checked }))}
                  />
                </div>
              ) : null}
            </div>

            <div className="flex items-center justify-end gap-2 border-t border-border px-5 py-3">
              <Button type="button" variant="outline" size="sm" onClick={onClose}>
                {tr("action.cancel")}
              </Button>
              <Button type="submit" size="sm" disabled={saving}>
                {tr("action.save")}
              </Button>
            </div>
          </form>
        </div>
      </div>

      <RuleEditorModal
        open={ruleModalOpen}
        initialRule={editingRuleIdx !== null ? rules[editingRuleIdx] || null : null}
        isAndroid={isAndroid}
        nodes={nodes}
        groups={groups}
        listeners={listeners}
        onClose={() => {
          setRuleModalOpen(false);
          setEditingRuleIdx(null);
        }}
        onSave={handleSaveRule}
      />
    </>
  );
}
