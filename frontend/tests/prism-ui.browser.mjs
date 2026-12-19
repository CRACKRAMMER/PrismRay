// SPDX-License-Identifier: MPL-2.0

// Optional browser regression suite. Supply a Playwright installation from
// the test host with NODE_PATH. No browser tooling ships in the app bundle.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { createServer } from "vite";

const { chromium, firefox } = createRequire(import.meta.url)("playwright");
const root = fileURLToPath(new URL("../", import.meta.url));
const server = await createServer({
  root,
  configFile: false,
  resolve: { alias: { "@": root + "src" } },
  esbuild: { jsx: "automatic" },
  server: { host: "127.0.0.1", hmr: false, watch: null },
  plugins: [
    {
      name: "isolated-ui-store",
      enforce: "pre",
      resolveId(id) {
        if (id.endsWith("/store/appStore.ts")) return "\0test-store";
        if (id.endsWith("/lib/api.ts")) return "\0test-api";
      },
      load(id) {
        if (id === "\0test-api")
          return `
            export const formatApiError = (error) => error.message;
            export const api = {
              cacheSudo: () => new Promise((_, reject) => {
                window.rejectSudo = () => reject(new Error("Test rejection"));
              }),
            };
          `;
        if (id === "\0test-store")
          return 'export const useAppStore=()=>({tr:(key)=>key,locale:"en-US",highLatencyMs:150})';
      },
    },
  ],
});
await server.listen();
try {
  for (const engine of [chromium, firefox]) {
    const browser = await engine.launch({
      headless: true,
      firefoxUserPrefs: engine === firefox ? { "network.proxy.type": 0 } : undefined,
      executablePath: engine === chromium ? process.env.CHROMIUM_PATH : undefined,
    });
    try {
      const page = await browser.newPage({ viewport: { width: 768, height: 850 } });
      page.setDefaultTimeout(8500);
      const errors = [];
      page.on("pageerror", (e) => errors.push(e.message));
      await page.route("**/src/main.tsx", (route) =>
        route.fulfill({
          contentType: "application/javascript",
          body: "import '/tests/prism-ui.fixture.jsx'",
        }),
      );
      await page.goto(server.resolvedUrls.local[0], { timeout: 22000 });
      const el = (x) => page.locator(x),
        press = (x) => page.keyboard.press(x);
      const resize = async (width) => {
        await page.setViewportSize({ width, height: 850 });
        await page
          .locator(width < 768 ? "dialog.bottom-sheet[open]" : "[popover]:popover-open")
          .first()
          .waitFor();
      };
      const counts = () => page.evaluate(() => window.counts);
      await el("#s").click();
      await el("label[for=s]").click();
      await el("#s").press("Enter");
      await el("#s").press("Space");
      assert.equal((await counts()).toggle, 4);
      assert.equal((await counts()).submit, 0);
      assert.equal(await el("#s").isChecked(), false);
      assert(await el("#c").evaluate((e) => e.indeterminate));
      await el("#c").click();
      assert(await el("#c").isChecked());

      const filter = el(".test-filter [aria-haspopup=listbox]");
      const rename = page.getByRole("button", { name: "proxies.renameTab Work" });
      await filter.click();
      await el(".test-filter [aria-label='proxies.clearSelectedNodes']").click();
      assert.deepEqual(await page.evaluate(() => window.filterChanges), [[]]);
      assert.match(await filter.innerText(), /All \(2\)/);
      assert.equal(await filter.getAttribute("aria-expanded"), "true");
      await rename.click();
      await press("Escape");
      await rename.waitFor();
      await rename.click();
      const draftName = el(".node-multiselect-popover input");
      await draftName.fill("Unfinished");
      await el("#outside").click();
      await el(".node-multiselect-popover").waitFor({ state: "detached" });
      assert.equal(await filter.getAttribute("aria-expanded"), "false");
      assert(await filter.evaluate((el) => document.activeElement === el));
      assert.equal((await counts()).outside, 0);
      await filter.click();
      assert.equal(await draftName.inputValue(), "Unfinished");
      await press("Escape");
      await rename.waitFor();
      await press("Escape");
      await el(".node-multiselect-popover").waitFor({ state: "detached" });

      await el("#pick").press("ArrowDown");
      await press("ArrowDown");
      assert.equal(await el("button[role=option]:disabled").count(), 2);
      assert(
        await el("[role=listbox]").evaluate(
          (e) => !!e.closest("dialog[open]") && !!getComputedStyle(e).getPropertyValue("--pd-accent"),
        ),
      );
      await press("Enter");
      assert.equal(await page.evaluate(() => window.pick), "d");
      assert.equal((await counts()).select, 1);
      await el("#pick").click();
      await press("Escape");
      assert.equal(await el("dialog[open]").count(), 1);
      assert.equal(await page.evaluate(() => document.activeElement.id), "pick");
      await el("#pick").click();
      await el("#outside").click();
      await el(".custom-select-popover").waitFor({ state: "detached" });
      assert.equal((await counts()).outside, 0);
      assert.equal(await el("dialog[open]").count(), 1);
      await el("#outside").click();
      assert.equal((await counts()).outside, 1);
      await el("#pick").click();
      await page.mouse.click(1, 1);
      await el(".custom-select-popover").waitFor({ state: "detached" });
      assert.equal((await counts()).close, 0, "outer dialog must stay open after first outside click");
      const host = el("dialog[open]");
      const assertRetained = async () => {
        await el(".custom-select-popover").waitFor({ state: "detached" });
        assert.equal(await host.getAttribute("closedby"), "any");
        assert.equal(await el("#draft").inputValue(), "draft");
        assert.equal((await counts()).submit, 0);
        assert.equal((await counts()).close, 0);
      };
      await assertRetained();
      for (const end of ["pointercancel", "blur"]) {
        await el("#pick").click();
        await el(".custom-select-popover").waitFor();
        await host.dispatchEvent("pointerdown", { pointerId: 42, button: 0 });
        assert.equal(await host.getAttribute("closedby"), "closerequest");
        if (end === "blur") await page.evaluate(() => window.dispatchEvent(new Event("blur")));
        else await host.dispatchEvent(end, { pointerId: 42 });
        await assertRetained();
      }
      await el("#pick").click();
      await el("#save").click();
      await assertRetained();
      await el("#save").click();
      assert.equal((await counts()).submit, 1);

      const password = el("#password");
      await password.fill("example");
      assert.equal(await password.getAttribute("type"), "password");
      assert.equal(await password.getAttribute("autocomplete"), "current-password");
      assert(await password.evaluate((el) => el === window.passwordField));
      await press("Tab");
      assert.equal(await page.evaluate(() => document.activeElement.id), "save");
      await password.locator("..").getByRole("button").click();
      assert.equal(await password.inputValue(), "");
      assert.equal((await counts()).clear, 1);
      assert.equal(await page.evaluate(() => document.activeElement.id), "password");
      await password.fill("example");
      await press("Enter");
      assert.equal((await counts()).submit, 2);

      await el("#nodes").click();
      const search = el("input[role=combobox]");
      await search.fill("测试");
      assert.equal(await el("[role=option]").count(), 5);
      await search.evaluate((e) => {
        e.dispatchEvent(
          new KeyboardEvent("keydown", { key: "Enter", isComposing: true, bubbles: true }),
        );
        e.dispatchEvent(
          new KeyboardEvent("keydown", { key: "Escape", isComposing: true, bubbles: true }),
        );
      });
      assert.equal(await page.evaluate(() => window.ids), undefined);
      await search.press("ArrowDown");
      await press("Enter");
      assert.deepEqual(await page.evaluate(() => window.ids), ["n18", "n1"]);
      for (const width of [767, 768, 390]) {
        await resize(width);
        assert.equal(await search.inputValue(), "测试");
        await page.waitForFunction(() => document.activeElement?.matches("input[role=combobox]"));
        assert.equal(await el("dialog[open]").count(), width < 768 ? 2 : 1);
        assert.equal(await el("[role=option][aria-selected=true]").count(), 1);
      }
      await page.getByText(/proxies.filterAllSelected/).click();
      await page.getByText(/proxies.filterAllSelected/).click();
      assert.deepEqual(await page.evaluate(() => window.ids), ["n18", "n1", "n0", "n2", "n3", "n4"]);
      assert(await page.evaluate(() => window.dismissLayer()));
      await el(".bottom-sheet[open]").waitFor({ state: "detached" });
      assert.equal(await el("dialog[open]").count(), 1);
      assert.equal(await el("#draft").inputValue(), "draft");
      assert.equal(await page.evaluate(() => document.activeElement.id), "nodes");
      await page.getByText("Tags", { exact: true }).click();
      await page.getByText("Locked", { exact: true }).click();
      assert.equal((await counts()).tag, 0);
      await el("[role=checkbox][aria-checked=mixed]").click();
      assert.deepEqual(await page.evaluate(() => window.last), ["Work", true]);
      assert.equal((await counts()).tag, 1);
      await press("Escape");
      await el(".bottom-sheet[open]").waitFor({ state: "detached" });
      assert.equal(await el("dialog[open]").count(), 1);
      await el("#pick").click();
      await resize(768);
      assert.equal(await el("dialog[open]").count(), 1);
      await el(".custom-select-popover").waitFor();
      await resize(767);
      assert.equal(await el("dialog[open]").count(), 2);
      await press("Escape");
      await el(".bottom-sheet[open]").waitFor({ state: "detached" });
      assert.equal(await el("dialog[open]").count(), 1);
      assert.equal(await el("#draft").inputValue(), "draft");
      await el("#draft").locator("..").getByRole("button").click();
      assert.equal(await el("#draft").inputValue(), "");
      assert.equal((await counts()).change, 1);
      assert.equal(await page.evaluate(() => document.activeElement.id), "draft");
      await press("Escape");
      await page.locator("dialog[open]").waitFor({ state: "detached" });
      assert.equal((await counts()).close, 1);
      await el("#reopen").click();
      assert.equal(await host.getAttribute("closedby"), "any");
      assert(await page.evaluate(() => window.dismissLayer()));
      await host.waitFor({ state: "detached" });
      assert.equal((await counts()).close, 2);
      assert.equal(await page.evaluate(() => window.dismissLayer()), false);

      // Cached tabs can mount multiple dialogs. The visible label must target
      // its own field, and Back must not close a pending request.
      await el("#sudo").click();
      const sudo = host.getByLabel("sudoModal.passwordLabel", { exact: true });
      await page.waitForFunction(() =>
        document.activeElement?.matches("dialog[open] input[type=password]"),
      );
      await sudo.fill("example");
      await sudo.press("Enter");
      await el("dialog[open] input:disabled").waitFor();
      assert(await page.evaluate(() => window.dismissLayer()));
      assert.equal(await sudo.inputValue(), "example");
      await page.evaluate(() => window.rejectSudo());
      await host.getByText("Test rejection").waitFor();
      assert(
        await sudo.evaluate((field) => field === document.activeElement),
        "a rejected request returns keyboard focus to the password field",
      );
      assert.equal(await sudo.inputValue(), "example");
      assert(await page.evaluate(() => window.dismissLayer()));
      await host.waitFor({ state: "detached" });
      assert.equal(await page.evaluate(() => window.dismissLayer()), false);
      // Match the native Android bridge. WebView 134 must never attempt
      // native light dismissal on either side of a nested modal.
      await page.evaluate(() => { window.PrismRayAndroid = { isAndroid: () => true }; });
      await el("#reopen").click();
      await el("#pick").click();
      await el(".bottom-sheet[open]").waitFor();
      assert.equal(await el('dialog[open][closedby="closerequest"]').count(), 2);
      await page.mouse.click(3, 3);
      await el(".bottom-sheet[open]").waitFor({ state: "detached" });
      assert.equal(await el("dialog[open]").count(), 1);
      assert.equal((await counts()).close, 2);
      await page.mouse.click(3, 3);
      await host.waitFor({ state: "detached" });
      assert.equal((await counts()).close, 3);
      assert.deepEqual(errors, []);
      console.log(engine.name(), "PrismRay UI interactions passed");
    } finally {
      await browser.close();
    }
  }
} finally {
  await server.close();
}
