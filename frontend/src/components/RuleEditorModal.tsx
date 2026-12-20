// SPDX-License-Identifier: MPL-2.0

import { InlineButton, InlineCheckbox, InlineTextarea } from "@/components/ui/inline.tsx";
import { dialogClosedBy, useDialogLayer } from "./ui/layers.ts";
import React, { useEffect, useId, useMemo, useRef, useState } from "react";
import { ChevronDown, Smartphone, X } from "lucide-react";
import { androidBridge, type GroupConfig, type ListenConfig, type NodeConfig, type RoutingRule } from "../lib/api.ts";
import {
  type ClientPoint,
  isPointOutsideRect,
  swallowNextClickAfterDismiss,
} from "../lib/overlayDismiss.ts";
import { useAppStore } from "../store/appStore.ts";
import { AndroidAppPicker } from "./AndroidAppPicker.tsx";
import { Button } from "./ui/button.tsx";
import { Input } from "./ui/input.tsx";
import { Select } from "./ui/select.tsx";
import { Switch } from "./ui/switch.tsx";

interface RuleEditorModalProps {
  open: boolean;
  initialRule: RoutingRule | null;
  isAndroid: boolean;
  nodes: NodeConfig[];
  groups: GroupConfig[];
  listeners: ListenConfig[];
  onClose: () => void;
  onSave: (rule: RoutingRule) => void;
}

function splitCSV(text: string): string[] {
  return text
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function validPort(value: string): boolean {
  return /^\d+$/.test(value) && Number(value) > 0 && Number(value) <= 65535;
}

function validPortRange(value: string): boolean {
  const pair = value.split(/[:-]/).map((s) => s.trim());
  if (pair.length !== 2) return false;
  const [from, to] = pair;
  // sing-box accepts open ranges such as :1024 and 50000: as well.
  return (Boolean(from) || Boolean(to)) && (!from || validPort(from)) && (!to || validPort(to)) &&
    (!from || !to || Number(from) <= Number(to));
}

const EMPTY_RULE: RoutingRule = {
  name: "",
  enabled: true,
  domains: [],
  domain_suffix: [],
  domain_keyword: [],
  domain_regex: [],
  ip_cidr: [],
  source_ip_cidr: [],
  ip_is_private: false,
  rule_set: [],
  network: [],
  port: [],
  port_range: [],
  source_port: [],
  process_name: [],
  process_path: [],
  package_name: [],
  protocol: [],
  inbound: [],
  invert: false,
  outbound: "proxy",
};

export interface RuleEditorFormProps {
  initialRule: RoutingRule | null;
  isAndroid: boolean;
  nodes: NodeConfig[];
  groups: GroupConfig[];
  listeners: ListenConfig[];
  onClose: () => void;
  onSave: (rule: RoutingRule) => void;
  embedded?: boolean;
}

export function RuleEditorForm({
  initialRule,
  isAndroid,
  nodes,
  groups,
  listeners,
  onClose,
  onSave,
  embedded = false,
}: RuleEditorFormProps) {
  const { tr, locale } = useAppStore();
  const idPrefix = useId();

  const [form, setForm] = useState<RoutingRule>(EMPTY_RULE);
  const [textFields, setTextFields] = useState<Record<string, string>>({});
  const [appPickerOpen, setAppPickerOpen] = useState(false);

  const selectedPackages = useMemo(
    () => splitCSV(textFields.package_name || ""),
    [textFields.package_name],
  );

  useEffect(() => {
    const base: RoutingRule = {
      ...EMPTY_RULE,
      ...initialRule,
      id: initialRule?.id || `rule-${Date.now()}`,
      enabled: initialRule ? initialRule.enabled : true,
      outbound: initialRule?.outbound || "proxy",
    };
    setForm(base);
    setTextFields({
      domains: (base.domains || []).join(", "),
      domain_suffix: (base.domain_suffix || []).join(", "),
      domain_keyword: (base.domain_keyword || []).join(", "),
      domain_regex: (base.domain_regex || []).join("\n"),
      ip_cidr: (base.ip_cidr || []).join(", "),
      source_ip_cidr: (base.source_ip_cidr || []).join(", "),
      rule_set: (base.rule_set || []).join(", "),
      network: (base.network || []).join(", "),
      port: (base.port || []).join(", "),
      port_range: (base.port_range || []).join(", "),
      source_port: (base.source_port || []).join(", "),
      process_name: (base.process_name || []).join(", "),
      process_path: (base.process_path || []).join(", "),
      package_name: (base.package_name || []).join(", "),
      protocol: (base.protocol || []).join(", "),
      inbound: (base.inbound || []).join(", "),
    });
  }, [initialRule]);

  const setTxt = (key: string, val: string) => {
    setTextFields((prev) => ({ ...prev, [key]: val }));
  };

  const handleSubmit = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const checks = [
      ["network", (value: string) => /^(tcp|udp)$/i.test(value),
        locale === "zh-CN" ? "请输入 tcp 或 udp，多个值用逗号分隔。" : "Enter tcp or udp, separated by commas."],
      ["port", validPort, locale === "zh-CN" ? "请输入 1 到 65535 之间的端口，用逗号分隔。" : "Enter ports from 1 to 65535, separated by commas."],
      ["port_range", validPortRange,
        locale === "zh-CN" ? "请填写有效的端口范围，例如 8000:9000。" : "Enter valid port ranges, e.g. 8000:9000."],
      ["source_port", validPort, locale === "zh-CN" ? "请输入 1 到 65535 之间的端口，用逗号分隔。" : "Enter ports from 1 to 65535, separated by commas."],
    ] as const;
    for (const [key, valid, message] of checks) {
      if (splitCSV(textFields[key] || "").every(valid)) continue;
      const input = e.currentTarget.elements.namedItem(key) as HTMLInputElement;
      input.setCustomValidity(message);
      input.reportValidity();
      return;
    }
    const cleaned: RoutingRule = {
      id: form.id || `rule-${Date.now()}`,
      name: (form.name || "").trim() || "Custom Rule",
      enabled: form.enabled,
      outbound: form.outbound || "proxy",
      invert: Boolean(form.invert),
      ip_is_private: Boolean(form.ip_is_private),
      domains: splitCSV(textFields.domains || ""),
      domain_suffix: splitCSV(textFields.domain_suffix || ""),
      domain_keyword: splitCSV(textFields.domain_keyword || ""),
      domain_regex: (textFields.domain_regex || "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean),
      ip_cidr: splitCSV(textFields.ip_cidr || ""),
      source_ip_cidr: splitCSV(textFields.source_ip_cidr || ""),
      rule_set: splitCSV(textFields.rule_set || ""),
      network: splitCSV(textFields.network || "").map((v) => v.toLowerCase()),
      port: splitCSV(textFields.port || "").map(Number),
      port_range: splitCSV(textFields.port_range || "").map((s) => s.replace(/\s*[:-]\s*/, ":")),
      source_port: splitCSV(textFields.source_port || "").map(Number),
      process_name: splitCSV(textFields.process_name || ""),
      process_path: splitCSV(textFields.process_path || ""),
      package_name: splitCSV(textFields.package_name || ""),
      protocol: splitCSV(textFields.protocol || "").map((v) => v.toLowerCase()),
      inbound: splitCSV(textFields.inbound || ""),
    };
    onSave(cleaned);
  };

  const isBuiltinOutbound =
    form.outbound === "proxy" ||
    form.outbound === "direct" ||
    form.outbound === "block" ||
    form.outbound === "tailscale-ep";
  const hasMatchingTarget =
    isBuiltinOutbound ||
    groups.some((g) => g.id === form.outbound) ||
    nodes.some((n) => n.id === form.outbound);

  const inboundHintTags = listeners.map((l) => `in-${l.id}`).slice(0, 4).join(", ");
  const inputCls = "min-h-8 font-mono text-xs";

  return (
      <form onSubmit={handleSubmit} className="flex flex-1 flex-col overflow-hidden">
        <div className={embedded ? "space-y-4 text-xs" : "flex-1 space-y-5 overflow-y-auto px-5 py-4 text-xs"}>
          {/* Primary Identity & Action */}
          <div className={embedded ? "grid grid-cols-1 gap-3" : "grid grid-cols-1 gap-3 sm:grid-cols-2"}>
            <div className="space-y-1">
              <label htmlFor={`${idPrefix}-name`} className="block font-medium text-muted-foreground">
                {locale === "zh-CN" ? "规则名称" : "Rule Name"}
              </label>
              <Input
                id={`${idPrefix}-name`}
                value={form.name || ""}
                onChange={(e) => setForm((p) => ({ ...p, name: e.target.value }))}
                placeholder="e.g. AI Services / LAN Direct"
                required
              />
            </div>

            <div className="space-y-1">
              <label htmlFor={`${idPrefix}-outbound`} className="block font-medium text-muted-foreground">
                {locale === "zh-CN" ? "目标出站" : "Target Outbound"}
              </label>
              <Select
                id={`${idPrefix}-outbound`}
                value={form.outbound}
                onChange={(e) => setForm((p) => ({ ...p, outbound: e.target.value }))}
              >
                <option value="proxy">{tr("routing.outboundMainProxy")}</option>
                <option value="direct">{tr("routing.outboundDirect")}</option>
                <option value="block">{tr("routing.outboundBlock")}</option>
                <option value="tailscale-ep">{tr("routing.outboundTailscale")}</option>
                {groups.length > 0 ? (
                  <optgroup label={tr("routing.outboundGroups")}>
                    {groups.map((g) => (
                      <option key={g.id} value={g.id}>
                        {g.name} ({g.id})
                      </option>
                    ))}
                  </optgroup>
                ) : null}
                {nodes.length > 0 ? (
                  <optgroup label={tr("routing.outboundNodes")}>
                    {nodes.map((n) => (
                      <option key={n.id} value={n.id}>
                        {n.user_alias || n.name}
                      </option>
                    ))}
                  </optgroup>
                ) : null}
                {!hasMatchingTarget && form.outbound ? (
                  <option value={form.outbound}>{form.outbound}</option>
                ) : null}
              </Select>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border bg-muted/30 px-3.5 py-2.5">
            <div className="flex items-center gap-2.5">
              <Switch
                id={`${idPrefix}-enabled`}
                checked={form.enabled}
                onCheckedChange={(checked) => setForm((p) => ({ ...p, enabled: checked }))}
              />
              <label htmlFor={`${idPrefix}-enabled`} className="font-medium text-foreground">
                {locale === "zh-CN" ? "启用此规则" : "Enable rule"}
              </label>
            </div>

            <label className="flex cursor-pointer items-center gap-2 font-medium text-foreground">
              <InlineCheckbox
                checked={Boolean(form.invert)}
                onChange={(e) => setForm((p) => ({ ...p, invert: e.target.checked }))}
              />
              <span>{tr("routing.invertMatch")}</span>
            </label>
          </div>

          {/* Domain Matching */}
          <fieldset className="space-y-3 rounded-xl border p-3.5">
            <legend className="px-1.5 text-xs font-semibold text-primary">{tr("routing.catDomain")}</legend>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <label htmlFor={`${idPrefix}-domains`} className="block font-medium text-muted-foreground">
                  {locale === "zh-CN" ? "精准域名 (domains)" : "Exact Domains"}
                </label>
                <Input
                  id={`${idPrefix}-domains`}
                  className={inputCls}
                  placeholder="accounts.google.com, dl.google.com"
                  value={textFields.domains || ""}
                  onChange={(e) => setTxt("domains", e.target.value)}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor={`${idPrefix}-domain-suffix`} className="block font-medium text-muted-foreground">
                  {locale === "zh-CN" ? "域名后缀 (domain_suffix)" : "Domain Suffix"}
                </label>
                <Input
                  id={`${idPrefix}-domain-suffix`}
                  className={inputCls}
                  placeholder="openai.com, anthropic.com"
                  value={textFields.domain_suffix || ""}
                  onChange={(e) => setTxt("domain_suffix", e.target.value)}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor={`${idPrefix}-domain-keyword`} className="block font-medium text-muted-foreground">
                  {locale === "zh-CN" ? "域名关键词 (domain_keyword)" : "Domain Keyword"}
                </label>
                <Input
                  id={`${idPrefix}-domain-keyword`}
                  className={inputCls}
                  placeholder="youtube, googlevideo"
                  value={textFields.domain_keyword || ""}
                  onChange={(e) => setTxt("domain_keyword", e.target.value)}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor={`${idPrefix}-domain-regex`} className="block font-medium text-muted-foreground">{tr("routing.domainRegex")}</label>
                <InlineTextarea
                  id={`${idPrefix}-domain-regex`}
                  className="w-full min-h-8 rounded-[6px] border border-input bg-background px-2.5 py-1.5 font-mono text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  placeholder="^cdn[0-9]+\.example\.com$"
                  rows={2}
                  spellCheck={false}
                  aria-describedby={`${idPrefix}-regex-hint`}
                  value={textFields.domain_regex || ""}
                  onChange={(e) => setTxt("domain_regex", e.target.value)}
                />
                <p id={`${idPrefix}-regex-hint`} className="text-[11px] text-muted-foreground">
                  {locale === "zh-CN" ? "每行一条正则表达式，逗号保留在表达式中。" : "One regex per line. Commas are part of the expression."}
                </p>
              </div>
            </div>
          </fieldset>

          {/* IP Matching */}
          <fieldset className="space-y-3 rounded-xl border p-3.5">
            <legend className="px-1.5 text-xs font-semibold text-primary">{tr("routing.catIP")}</legend>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <label htmlFor={`${idPrefix}-ip-cidr`} className="block font-medium text-muted-foreground">
                  {locale === "zh-CN" ? "目标 IP CIDR (ip_cidr)" : "Dest IP CIDR"}
                </label>
                <Input
                  id={`${idPrefix}-ip-cidr`}
                  className={inputCls}
                  placeholder="1.1.1.1/32, 35.212.0.0/16"
                  value={textFields.ip_cidr || ""}
                  onChange={(e) => setTxt("ip_cidr", e.target.value)}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor={`${idPrefix}-source-ip-cidr`} className="block font-medium text-muted-foreground">{tr("routing.sourceIpCidr")}</label>
                <Input
                  id={`${idPrefix}-source-ip-cidr`}
                  className={inputCls}
                  placeholder="192.168.1.0/24"
                  value={textFields.source_ip_cidr || ""}
                  onChange={(e) => setTxt("source_ip_cidr", e.target.value)}
                />
              </div>
            </div>
            <label className="flex cursor-pointer items-center gap-2 font-medium text-foreground">
              <InlineCheckbox
                checked={Boolean(form.ip_is_private)}
                onChange={(e) => setForm((p) => ({ ...p, ip_is_private: e.target.checked }))}
              />
              <span>{tr("routing.ipIsPrivate")}</span>
            </label>
          </fieldset>

          {/* Transport & Ports */}
          <fieldset className="space-y-3 rounded-xl border p-3.5">
            <legend className="px-1.5 text-xs font-semibold text-primary">{tr("routing.catTransport")}</legend>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
              <div className="space-y-1">
                <label htmlFor={`${idPrefix}-network`} className="block font-medium text-muted-foreground">{tr("routing.networkFilter")}</label>
                <Input
                  id={`${idPrefix}-network`}
                  name="network"
                  onInput={(e) => e.currentTarget.setCustomValidity("")}
                  className={inputCls}
                  placeholder="tcp, udp"
                  value={textFields.network || ""}
                  onChange={(e) => setTxt("network", e.target.value)}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor={`${idPrefix}-port`} className="block font-medium text-muted-foreground">
                  {locale === "zh-CN" ? "目标端口 (port)" : "Dest Ports"}
                </label>
                <Input
                  id={`${idPrefix}-port`}
                  name="port"
                  onInput={(e) => e.currentTarget.setCustomValidity("")}
                  className={inputCls}
                  placeholder="443, 8443"
                  value={textFields.port || ""}
                  onChange={(e) => setTxt("port", e.target.value)}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor={`${idPrefix}-port-range`} className="block font-medium text-muted-foreground">{tr("routing.portRange")}</label>
                <Input
                  id={`${idPrefix}-port-range`}
                  name="port_range"
                  onInput={(e) => e.currentTarget.setCustomValidity("")}
                  className={inputCls}
                  placeholder="1000:2000, 3478:3481"
                  value={textFields.port_range || ""}
                  onChange={(e) => setTxt("port_range", e.target.value)}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor={`${idPrefix}-source-port`} className="block font-medium text-muted-foreground">{tr("routing.sourcePort")}</label>
                <Input
                  id={`${idPrefix}-source-port`}
                  name="source_port"
                  onInput={(e) => e.currentTarget.setCustomValidity("")}
                  className={inputCls}
                  placeholder="50000"
                  value={textFields.source_port || ""}
                  onChange={(e) => setTxt("source_port", e.target.value)}
                />
              </div>
              <div className="space-y-1 sm:col-span-2">
                <label htmlFor={`${idPrefix}-protocol`} className="block font-medium text-muted-foreground">
                  {locale === "zh-CN" ? "嗅探协议 (protocol)" : "Sniffed Protocol"}
                </label>
                <Input
                  id={`${idPrefix}-protocol`}
                  className={inputCls}
                  placeholder="tls, http, quic, bittorrent, stun"
                  value={textFields.protocol || ""}
                  onChange={(e) => setTxt("protocol", e.target.value)}
                />
              </div>
            </div>
          </fieldset>

          {/* Client, Process & Inbound */}
          <fieldset className="space-y-3 rounded-xl border p-3.5">
            <legend className="px-1.5 text-xs font-semibold text-primary">{tr("routing.catClient")}</legend>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <label htmlFor={`${idPrefix}-process-name`} className="block font-medium text-muted-foreground">
                  {locale === "zh-CN" ? "进程名 (process_name)" : "Process Name"}
                </label>
                <Input
                  id={`${idPrefix}-process-name`}
                  className={inputCls}
                  placeholder="curl, chrome, firefox"
                  value={textFields.process_name || ""}
                  onChange={(e) => setTxt("process_name", e.target.value)}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor={`${idPrefix}-process-path`} className="block font-medium text-muted-foreground">{tr("routing.processPath")}</label>
                <Input
                  id={`${idPrefix}-process-path`}
                  className={inputCls}
                  placeholder="/usr/bin/curl"
                  value={textFields.process_path || ""}
                  onChange={(e) => setTxt("process_path", e.target.value)}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor={`${idPrefix}-inbound`} className="block font-medium text-muted-foreground">{tr("routing.inboundFilter")}</label>
                <Input
                  id={`${idPrefix}-inbound`}
                  className={inputCls}
                  placeholder={inboundHintTags || "mixed-in, tun-in"}
                  value={textFields.inbound || ""}
                  onChange={(e) => setTxt("inbound", e.target.value)}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor={`${idPrefix}-rule-set`} className="block font-medium text-muted-foreground">
                  {locale === "zh-CN" ? "规则集标签 (rule_set)" : "Rule Set Tags"}
                </label>
                <Input
                  id={`${idPrefix}-rule-set`}
                  className={inputCls}
                  placeholder="geosite-cn, geoip-cn"
                  value={textFields.rule_set || ""}
                  onChange={(e) => setTxt("rule_set", e.target.value)}
                />
              </div>
              {isAndroid || (form.package_name?.length || 0) > 0 ? (
                <div className="space-y-2 sm:col-span-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <label htmlFor={`${idPrefix}-package-name`} className="block font-medium text-muted-foreground">
                      {locale === "zh-CN" ? "应用包名 (package_name)" : "Package Name"}
                    </label>
                    {isAndroid && androidBridge.available() ? (
                      <InlineButton
                        type="button"
                        aria-expanded={appPickerOpen}
                        onClick={() => setAppPickerOpen((prev) => !prev)}
                        className="inline-flex items-center gap-1.5 rounded-[6px] border border-primary/30 bg-primary/10 px-2.5 py-1 text-[11px] font-medium text-primary transition-colors hover:bg-primary/15"
                      >
                        <Smartphone className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>
                          {tr("routing.ruleAppPickerToggle")}
                          {selectedPackages.length > 0 ? ` (${selectedPackages.length})` : ""}
                        </span>
                        <ChevronDown
                          className={`h-3.5 w-3.5 transition-transform ${appPickerOpen ? "rotate-180" : ""}`}
                          aria-hidden="true"
                        />
                      </InlineButton>
                    ) : null}
                  </div>
                  <Input
                    className={inputCls}
                    id={`${idPrefix}-package-name`}
                    placeholder="com.android.vending, com.google.android.youtube"
                    value={textFields.package_name || ""}
                    onChange={(e) => setTxt("package_name", e.target.value)}
                  />
                  {isAndroid ? (
                    <p className="text-[11px] leading-relaxed text-muted-foreground">
                      {tr("routing.ruleAppPickerAndroid10Note")}
                    </p>
                  ) : null}
                  {isAndroid && appPickerOpen ? (
                    <div className="rounded-[10px] border border-border bg-muted/20 p-2.5">
                      <AndroidAppPicker
                        packages={selectedPackages}
                        onChangePackages={(pkgs) => setTxt("package_name", pkgs.join(", "))}
                        active={appPickerOpen}
                        maxListHeightClass="max-h-56"
                        showManualToggle={false}
                      />
                    </div>
                  ) : null}
                </div>
              ) : null}
            </div>
          </fieldset>
        </div>

        <div className={embedded ? "flex justify-end gap-2 border-t border-border pt-3 mt-3" : "flex justify-end gap-2 border-t px-5 py-3"}>
          <Button type="button" variant="outline" onClick={onClose}>
            {embedded ? tr("action.close") : tr("action.cancel")}
          </Button>
          <Button type="submit">{tr("action.save")}</Button>
        </div>
      </form>
  );
}

export function RuleEditorModal({
  open,
  initialRule,
  isAndroid,
  nodes,
  groups,
  listeners,
  onClose,
  onSave,
}: RuleEditorModalProps) {
  const { tr } = useAppStore();
  const dialogRef = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const pointerDownOutsideRef = useRef<ClientPoint | null>(null);
  useDialogLayer(open, dialogRef, pointerDownOutsideRef, onClose);

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (open && !dlg.open) {
      dlg.showModal();
    } else if (!open && dlg.open) {
      dlg.returnValue = "";
      dlg.close();
    }
  }, [open]);

  if (!open) return null;

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={titleId}
      closedby={dialogClosedBy()}
      className="m-auto flex max-h-[88dvh] w-[min(94vw,46rem)] flex-col overflow-hidden rounded-[12px] border border-border bg-popover p-0 text-popover-foreground"
      onCancel={(e) => {
        e.preventDefault();
        e.stopPropagation();
        const outsidePt = pointerDownOutsideRef.current;
        pointerDownOutsideRef.current = null;
        if (outsidePt) {
          swallowNextClickAfterDismiss(outsidePt.x, outsidePt.y);
        }
        onClose();
      }}
      onClose={(e) => {
        if (e.target !== dialogRef.current) return;
        const outsidePt = pointerDownOutsideRef.current;
        pointerDownOutsideRef.current = null;
        if (outsidePt) {
          swallowNextClickAfterDismiss(outsidePt.x, outsidePt.y);
        }
        if (dialogRef.current) dialogRef.current.returnValue = "";
        onClose();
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
          onClose();
          return;
        }
        pointerDownOutsideRef.current = null;
      }}
    >
      <div className="flex items-center justify-between border-b border-border px-5 py-3.5">
        <h2 id={titleId} className="text-[15px] font-semibold text-foreground">
          {initialRule ? tr("routing.editRule") : tr("routing.addRule")}
        </h2>
        <InlineButton
          type="button"
          onClick={onClose}
          aria-label={tr("action.close")}
          className="inline-flex h-8 w-8 max-md:h-[var(--m-btn-icon)] max-md:w-[var(--m-btn-icon)] items-center justify-center rounded-[6px] text-muted-foreground hover:bg-muted hover:text-foreground"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </InlineButton>
      </div>
      <RuleEditorForm
        initialRule={initialRule}
        isAndroid={isAndroid}
        nodes={nodes}
        groups={groups}
        listeners={listeners}
        onClose={onClose}
        onSave={onSave}
      />
    </dialog>
  );
}
