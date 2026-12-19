// SPDX-License-Identifier: MPL-2.0
import React, { useState } from "react";
import { createRoot } from "react-dom/client";
import { PrismProvider, handleBack } from "@crackrammer/prism-design-react";
import { Switch } from "/src/components/ui/switch.tsx";
import { Checkbox } from "/src/components/ui/checkbox.tsx";
import { Select } from "/src/components/ui/select.tsx";
import { ModalDialog } from "/src/components/ui/modal-dialog.tsx";
import { Input } from "/src/components/ui/input.tsx";
import { NodeMultiSelectDropdown } from "/src/components/NodeMultiSelectDropdown.tsx";
import { NodeTabMultiSelect } from "/src/components/NodeTabMultiSelect.tsx";
import { SudoPasswordModal } from "/src/components/SudoPasswordModal.tsx";
import "/src/index.css";
window.dismissLayer = handleBack;
window.counts = { toggle: 0, change: 0, select: 0, close: 0, submit: 0, outside: 0, tag: 0, clear: 0 };
const nodes = Array.from({ length: 120 }, (_, i) => ({
  id: "n" + i,
  name: "Node " + i,
  address: "example.invalid",
  protocol: "demo",
  tags: [i < 5 ? "测试" : "other"],
}));
function Fixture() {
  const [open, setOpen] = useState(true),
    [sudoOpen, setSudoOpen] = useState(false),
    [password, setPassword] = useState(""),
    [filters, setFilters] = useState(["utag:Work"]),
    [flag, toggle] = useState(false),
    [checked, check] = useState(false),
    [ids, setIds] = useState(["n18"]);
  return (
    <PrismProvider className="prismray-ui" locale="en-US" mode="dark">
      <button type="button" id="reopen" onClick={() => setOpen(true)}>
        Reopen
      </button>
      <button type="button" id="sudo" onClick={() => setSudoOpen(true)}>
        Authenticate
      </button>
      <SudoPasswordModal open={false} onClose={() => {}} />
      <SudoPasswordModal open={sudoOpen} onClose={() => setSudoOpen(false)} />
      <ModalDialog
        open={open}
        onClose={() => {
          window.counts.close++;
          setOpen(false);
        }}
        className="m-auto w-[350px] p-4 bg-background"
      >
        <form
          className="space-y-3"
          onSubmit={(e) => {
            window.counts.submit++;
            e.preventDefault();
          }}
        >
          <button type="button" id="outside" onClick={() => window.counts.outside++}>
            Outside
          </button>
          <Switch
            id="s"
            checked={flag}
            onCheckedChange={(v) => {
              window.counts.toggle++;
              toggle(v);
            }}
          />
          <label htmlFor="s">toggle</label>
          <Checkbox
            id="c"
            indeterminate={!checked}
            checked={checked}
            onChange={(e) => check(e.target.checked)}
          />
          <Input id="draft" defaultValue="draft" onChange={() => window.counts.change++} />
          <Input
            id="password"
            type="password"
            autoComplete="current-password"
            aria-label="Password"
            ref={(el) => {
              window.passwordField = el;
            }}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            onClear={() => window.counts.clear++}
          />
          <button type="submit" id="save">Save</button>
          <NodeTabMultiSelect
            className="test-filter"
            mode="filter"
            tabs={[
              { id: "all", label: "All", count: 2, kind: "builtin" },
              { id: "utag:Work", label: "Work", tagName: "Work", count: 1, kind: "custom", deletable: true },
            ]}
            selectedTabIds={filters}
            onChangeTabIds={(next) => {
              (window.filterChanges ??= []).push(next);
              setFilters(next);
            }}
            onRenameTab={() => {}}
          />
          <Select
            id="pick"
            name="mode"
            aria-label="Choice"
            defaultValue="a"
            onChange={(e) => {
              window.counts.select++;
              window.pick = e.target.value;
            }}
          >
            <optgroup label="first">
              <option value="a">Alpha</option>
              <option value="b" disabled>
                Beta
              </option>
            </optgroup>
            <optgroup disabled label="locked">
              <option value="c">Charlie</option>
            </optgroup>
            <optgroup label="last">
              <option value="d">Delta</option>
            </optgroup>
          </Select>
          <NodeMultiSelectDropdown
            mode="nodes"
            nodes={nodes}
            subscriptions={[]}
            customNodeTabs={[]}
            triggerId="nodes"
            selectedNodeIds={ids}
            onChangeNodeIds={(arr) => {
              setIds(arr);
              window.ids = arr;
            }}
          />
          <NodeTabMultiSelect
            mode="assign"
            triggerLabel="Tags"
            lockedSources={[{ id: "origin", label: "Locked" }]}
            customTags={["Work"]}
            tagStates={{ Work: "some" }}
            onToggleTag={(tag, v) => {
              window.last = [tag, v];
              window.counts.tag++;
            }}
          />
        </form>
      </ModalDialog>
    </PrismProvider>
  );
}
createRoot(document.getElementById("root")).render(
  <React.StrictMode>
    <Fixture />
  </React.StrictMode>,
);
