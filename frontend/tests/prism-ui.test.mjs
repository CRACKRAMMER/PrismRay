// SPDX-License-Identifier: MPL-2.0

import { PrismProvider } from "@crackrammer/prism-design-react";
import assert from "node:assert/strict";
import { after, test } from "node:test";
import { createElement as h } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer } from "vite";

// Load the real TSX adapters with the same aliases as the app, without a listening port.
const vite = await createServer({
  server: { middlewareMode: true, hmr: false, watch: null },
  optimizeDeps: { noDiscovery: true },
});
after(() => vite.close());

const ui = (name) => vite.ssrLoadModule("/src/components/ui/" + name + ".tsx");
const { Button } = await ui("button");
const { Card } = await ui("card");
const { Input } = await ui("input");
const { Slider } = await ui("slider");
const { Switch } = await ui("switch");
const { Checkbox } = await ui("checkbox");
const { InlineButton, InlineInput, InlineCheckbox, InlineTextarea } = await ui("inline");

test("shared PrismDesign controls preserve form actions and compact sizing", () => {
  const settings = renderToStaticMarkup(
    h(
      PrismProvider,
      { mode: "dark", density: "default", locale: "en-US" },
      h(
        Card,
        { className: "h-full" },
        h(Button, { type: "submit", variant: "outline", size: "sm", disabled: true }, "Apply"),
      ),
    ),
  );
  assert.match(settings, /data-pd-mode="dark"/);
  assert.match(settings, /data-pd-density="default"/);
  assert.match(settings, /data-slot="card"/);
  assert.match(settings, /prism-card[^"]*h-full/);
  assert.match(settings, /data-variant="outlined"/);
  assert.match(settings, /data-size="small"/);
  assert.match(settings, /type="submit"/);
  assert.match(settings, /disabled=""/);
  assert.match(renderToStaticMarkup(h(Button, { variant: "destructive" })), /data-preset="danger"/);
  const link = renderToStaticMarkup(h(Button, { asChild: true }, h("a", { href: "#target" }, "Go")));
  assert.match(link, /^<a /);
  assert.doesNotMatch(link, /<button/);
});

test("shared input keeps one clear action", () => {
  const field = (props) => renderToStaticMarkup(h(Input, { defaultValue: "example", ...props }));
  const text = field({ clearLabel: "Clear field", className: "w-32" });
  assert.match(text, /data-slot="input"/);
  assert.equal(text.match(/<button/g)?.length, 1);
  assert.match(text, /aria-label="Clear field"/);
  assert.doesNotMatch(field({ readOnly: true }), /<button/);
  assert.doesNotMatch(field({ defaultValue: "" }), /<button/);
  assert.match(field({ type: "number", defaultValue: 12, min: 1 }), /min="1"/);
});

test("password uses PrismInput without a reveal button or extra clear action", () => {
  const field = (props) =>
    renderToStaticMarkup(
      h(Input, {
        type: "password",
        autoComplete: "current-password",
        size: 24,
        defaultValue: "example",
        clearLabel: "Clear field",
        ...props,
      }),
    );
  const password = field();
  assert.match(password, /data-slot="input"/);
  assert.match(password, /data-pd-component="Input"/);
  assert.match(password, /type="password"/);
  assert.match(password, /autocomplete="current-password"/i);
  assert.match(password, /\bsize="24"/);
  assert.doesNotMatch(password, /data-slot="password-input"|visibilityToggle|htmlSize/i);
  assert.equal(password.match(/<button/g)?.length, 1);
  assert.match(password, /aria-label="Clear field"/);
  for (const props of [{ defaultValue: "" }, { readOnly: true }, { disabled: true }, { clearable: false }]) {
    assert.doesNotMatch(field(props), /<button/);
  }
});

test("shared slider preserves native range semantics and nonzero-minimum fill", () => {
  const slider = renderToStaticMarkup(h(Slider, { min: 20, max: 96, defaultValue: 58, step: 1 }));
  assert.match(slider, /data-slot="slider"/);
  assert.match(slider, /type="range"/);
  assert.match(slider, /--slider-progress:50.00%/);
  assert.match(slider, /value="58"/);
});

test("switch and mixed checkbox keep a single form control and preserve labels", () => {
  const field = renderToStaticMarkup(h(Switch, { id: "toggle", checked: true, disabled: true }));
  assert.match(field, /role="switch"/);
  assert.match(field, /id="toggle"/);
  assert.match(field, /checked=""/);
  assert.match(field, /disabled=""/);
  assert.doesNotMatch(field, /<label|<button/);
  const check = renderToStaticMarkup(h(Checkbox, { size: "sm", indeterminate: true, name: "batch" }));
  assert.match(check, /data-slot="checkbox"/);
  assert.match(check, /prism-checkbox-sm/);
  assert.doesNotMatch(check, /indeterminate=|<label/);
});

test("inline controls keep the host layout, native attributes and button semantics", () => {
  const markup = renderToStaticMarkup(
    h(
      "form",
      {},
      h(InlineButton, { role: "option", "aria-selected": true, className: "row" }, "Choice"),
      h(InlineInput, { type: "number", min: 1, step: 2 }),
      h(InlineCheckbox, { defaultChecked: true }),
      h(InlineTextarea, { rows: 4, defaultValue: "draft" }),
    ),
  );
  assert.equal(markup.match(/data-ray-inline=/g)?.length, 4);
  assert.match(markup, /type="button"/);
  assert.match(markup, /aria-selected="true"/);
  assert.match(markup, /type="number"/);
  assert.match(markup, /step="2"/);
  assert.match(markup, /type="checkbox"/);
  assert.match(markup, /rows="4"/);
  assert.match(markup, />draft<\/textarea>/);
  assert.doesNotMatch(markup, /<label/);
});
