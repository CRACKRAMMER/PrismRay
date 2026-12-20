// SPDX-License-Identifier: MPL-2.0

import { useMemo, useState } from "react";
import { DataGrid, type GridColumn } from "@crackrammer/prism-design-grid";
import "@crackrammer/prism-design-grid/styles.css";
import { Copy, Download, ListRestart, ScrollText, Table2 } from "lucide-react";
import { androidBridge, api, formatApiError, type LogEntry } from "../lib/api.ts";
import { copyTextSafe } from "../lib/clipboard.ts";
import { useAppStore, useLogsTelemetry } from "../store/appStore.ts";
import { useIsMobile } from "./ContextInspector.tsx";
import { Button } from "./ui/button.tsx";
import { Card, CardContent, CardHeader, CardTitle } from "./ui/card.tsx";
import { Input } from "./ui/input.tsx";
import { InlineButton } from "./ui/inline.tsx";
import { Select } from "./ui/select.tsx";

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

const rowKey = (entry: LogEntry) => entry.seq;

function lineText(entry: LogEntry): string {
  return `[${formatLogFullLocal(entry.timestamp)}] [${entry.core}/${entry.level.toUpperCase()}] ${stripAnsiCodes(entry.message)}`;
}

function logGroup(level: string) {
  const key = level.toLowerCase();
  if (key === "warning") return "warn";
  if (key === "fatal" || key === "panic") return "error";
  if (key === "trace") return "debug";
  return key;
}

function levelColor(level: string) {
  switch (logGroup(level)) {
    case "error":
      return "text-destructive";
    case "warn":
      return "text-amber-700 dark:text-amber-300";
    case "debug":
      return "text-muted-foreground";
    default:
      return "text-sky-700 dark:text-sky-300";
  }
}

// A snapshot holds the existing in-memory batch. Incoming messages never move
// the selected row, and going back to live mode doesn't drop the newer entries.
function LogSnapshot({ rows, onCopy }: { rows: LogEntry[]; onCopy: (text: string) => void }) {
  const { tr } = useAppStore();
  const compact = useIsMobile(540);
  const [selected, setSelected] = useState<number>();
  const entry = rows.find((row) => row.seq === selected) ?? rows[0];
  const columns: GridColumn<LogEntry>[] = [
    {
      key: "time",
      title: tr("settings.logTime"),
      width: 88,
      value: (row) => formatLogTimeLocal(row.timestamp),
    },
    {
      key: "level",
      title: tr("settings.logLevel"),
      width: 84,
      value: (row) => row.level,
      render: (row) => <span className={levelColor(row.level)}>{row.level.toUpperCase()}</span>,
    },
    { key: "core", title: tr("settings.logCore"), width: 104, value: (row) => row.core },
    { key: "message", title: tr("settings.logMessage"), value: (row) => stripAnsiCodes(row.message) },
  ];
  // Keep the message visible on phones. The full timestamp and source are
  // still present in the selected line and the clipboard.
  const visibleColumns = compact ? columns.filter((c) => c.key === "level" || c.key === "message") : columns;
  return (
    <div className="min-w-0 space-y-2">
      <DataGrid
        aria-label={tr("settings.logSnapshot")}
        className="text-xs"
        columns={visibleColumns}
        rows={rows}
        rowKey={rowKey}
        rowHeight={40}
        height={Math.min((rows.length + 1) * 40 + 4, 284)}
        onSelect={(row) => setSelected(row.seq)}
        isSelected={(row) => row.seq === entry.seq}
      />
      <div className="flex flex-wrap items-start gap-2 rounded-md border border-border bg-muted/40 p-2">
        <pre className="max-h-40 min-w-0 flex-1 basis-48 overflow-auto whitespace-pre-wrap [overflow-wrap:anywhere] font-mono text-xs leading-relaxed">
          {lineText(entry)}
        </pre>
        <Button type="button" size="sm" variant="outline" onClick={() => onCopy(lineText(entry))}>
          <Copy className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
          {tr("action.copy")}
        </Button>
      </div>
    </div>
  );
}

export function LogPanel() {
  const { tr, routing, routingWritePending, updateRoutingPatch, notify } = useAppStore();
  const { logs } = useLogsTelemetry();
  const [snapshot, setSnapshot] = useState<LogEntry[] | null>(null);
  const [logLevelFilter, setLogLevelFilter] = useState("all");
  const [logSearch, setLogSearch] = useState("");
  const source = snapshot ?? logs;
  const filteredLogs = useMemo(() => {
    const q = logSearch.trim().toLowerCase();
    const filtered = source.filter((entry) => {
      if (logLevelFilter !== "all" && logGroup(entry.level) !== logLevelFilter) return false;
      return (
        !q ||
        stripAnsiCodes(entry.message).toLowerCase().includes(q) ||
        entry.core.toLowerCase().includes(q) ||
        entry.level.toLowerCase().includes(q)
      );
    });
    return snapshot ? filtered.reverse() : filtered.slice(-200);
  }, [source, logLevelFilter, logSearch, snapshot]);

  const handleCopyLogLine = async (text: string) => {
    if (await copyTextSafe(text)) notify(tr("settings.logCopied"));
    else notify(tr("toast.copyFailed"), "error");
  };

  const handleUpdateCoreLogLevel = async (level: string) => {
    await updateRoutingPatch({ log_level: level }, tr("settings.coreLogLevelSaved", { level: level.toUpperCase() }));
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
          notify(tr("toast.copied"));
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

  return (
    <section id="settings-logs" tabIndex={-1} className="scroll-mt-20 outline-none">
      <Card>
        <CardHeader className="flex flex-col gap-2.5 pb-3 xl:flex-row xl:items-center xl:justify-between">
          <CardTitle className="flex shrink-0 items-center gap-2 whitespace-nowrap text-base">
            <ScrollText className="h-5 w-5 shrink-0 text-primary" aria-hidden="true" />
            <span>{tr("settings.logsTitle")}</span>
          </CardTitle>
          <div className="flex min-w-0 flex-1 flex-wrap items-center justify-end gap-2">
            <div className="flex items-center gap-1.5 shrink-0">
              <span className="text-[11px] text-muted-foreground whitespace-nowrap">
                {tr("settings.coreLogLevel")}:
              </span>
              <div className="w-24 shrink-0">
                <Select
                  aria-label={tr("settings.coreLogLevel")}
                  size="sm"
                  disabled={!routing || routingWritePending}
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
                aria-label={tr("settings.logFilter")}
                size="sm"
                value={logLevelFilter}
                onChange={(e) => setLogLevelFilter(e.target.value)}
              >
                <option value="all">ALL</option>
                <option value="debug">DEBUG</option>
                <option value="info">INFO</option>
                <option value="warn">WARN</option>
                <option value="error">ERROR</option>
              </Select>
            </div>
            <Input
              aria-label={tr("settings.filterLogsPlaceholder")}
              className="h-8 min-h-0 min-w-0 basis-full sm:min-w-36 sm:flex-1 sm:max-w-52 text-xs"
              placeholder={tr("settings.filterLogsPlaceholder")}
              value={logSearch}
              onChange={(e) => setLogSearch(e.target.value)}
            />
            <Button
              type="button"
              variant={snapshot ? "default" : "outline"}
              size="sm"
              className="h-8"
              disabled={!snapshot && !logs.length}
              aria-pressed={Boolean(snapshot)}
              onClick={() => setSnapshot(snapshot ? null : logs)}
            >
              {snapshot ? (
                <ListRestart className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
              ) : (
                <Table2 className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
              )}
              {snapshot ? tr("conns.resume") : tr("settings.logSnapshot")}
            </Button>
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
        <CardContent className="min-w-0">
          {snapshot && (
            <p role="status" className="mb-2 text-xs text-muted-foreground">
              {tr("settings.logSnapshotCount", { shown: filteredLogs.length, total: snapshot.length })}
            </p>
          )}
          {!filteredLogs.length ? (
            <div className="rounded-[10px] border border-border bg-muted/40 p-4 text-center text-xs text-muted-foreground">
              {tr(source.length ? "settings.logNoMatches" : "settings.logEmpty")}
            </div>
          ) : snapshot ? (
            <LogSnapshot
              key={logLevelFilter + "/" + logSearch}
              rows={filteredLogs}
              onCopy={handleCopyLogLine}
            />
          ) : (
            <div className="max-h-72 space-y-1 overflow-y-auto rounded-[10px] border border-border bg-muted/40 p-2.5 mono-num text-xs">
              {filteredLogs.map((entry) => (
                <InlineButton
                  key={entry.seq}
                  type="button"
                  title={tr("toast.clickToCopy")}
                  onClick={() => void handleCopyLogLine(lineText(entry))}
                  className="block w-full cursor-pointer rounded-[6px] px-1.5 py-1 text-left leading-relaxed whitespace-pre-wrap [overflow-wrap:anywhere] hover:bg-background/70 active:bg-background"
                >
                  <span className="text-[11px] text-muted-foreground">
                    {formatLogTimeLocal(entry.timestamp)}
                  </span>{" "}
                  <span
                    className={`inline-flex items-center rounded border border-current/30 bg-current/10 px-1 py-0 text-[10px] font-semibold uppercase leading-tight ${levelColor(entry.level)}`}
                  >
                    {entry.core}/{entry.level}
                  </span>{" "}
                  <span
                    className={
                      ["error", "warn"].includes(logGroup(entry.level))
                        ? levelColor(entry.level)
                        : "text-foreground"
                    }
                  >
                    {stripAnsiCodes(entry.message)}
                  </span>
                </InlineButton>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </section>
  );
}
