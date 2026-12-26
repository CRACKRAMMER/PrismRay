// SPDX-License-Identifier: MPL-2.0
// Isolated app views with synthetic records. As in prism-ui.browser.mjs,
// supply Playwright from the host via NODE_PATH, with optional CHROMIUM_PATH.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { createServer } from "vite";

const { chromium, firefox } = createRequire(import.meta.url)("playwright");
const root = fileURLToPath(new URL("../", import.meta.url));
const server = await createServer({
  root,
  cacheDir: "node_modules/.vite-editors",
  optimizeDeps: { entries: ["tests/editors.fixture.jsx"] },
  configFile: false,
  resolve: { alias: { "@": root + "src" } },
  esbuild: { jsx: "automatic" },
  server: { host: "127.0.0.1", hmr: false, watch: null },
  plugins: [
    {
      name: "editor-test-store",
      enforce: "pre",
      resolveId(id) {
        if (id.endsWith("/store/appStore.ts")) return "\0editor-store";
      },
      load(id) {
        if (id === "\0editor-store") return "export const useAppStore = () => window.store;";
      },
    },
  ],
});
const button = (host, name) => host.getByRole("button", { name, exact: true });
const dialog = (page) => page.locator("dialog[open]");
const saved = (page) => page.evaluate(() => window.saved);
async function afterRefresh(page) {
  const rev = await page.locator("main").getAttribute("data-revision");
  await page.evaluate(() => window.store.refreshAll());
  await page.waitForFunction((old) => document.querySelector("main").dataset.revision !== old, rev);
}
async function openAction(page, action, item) {
  if (page.viewportSize().width < 768) {
    const row = page.locator(".SwipeReveal").filter({ hasText: item });
    const trigger = button(row, "mobile.actions");
    const panel = row.locator(".SwipeReveal-panel");
    await row.locator(".SwipeReveal-panel[inert]").waitFor({ state: "attached" });
    assert.equal(await trigger.getAttribute("aria-controls"), await panel.getAttribute("id"));
    await trigger.click();
    await button(row, action).click();
  } else {
    await button(page, action + " " + item).click();
  }
}

const tests = {
  async routing(page) {
    const dns = page.getByLabel("routing.localDns");
    const profile = page.getByRole("combobox", { name: "profiles.title" });
    await page.getByText("routing.awaitingProfile").waitFor();
    assert.equal(await dns.count(), 0);
    assert.equal(await button(page, "action.save").count(), 0);
    assert.equal(await page.evaluate(() => window.guard), null);
    await page.evaluate(() => { window.store.retryRouting = true; });
    await button(page, "action.refresh").click();
    assert.equal(await dns.inputValue(), "local");
    assert(await profile.isEnabled());
    await dns.fill("draft");
    assert(await profile.isDisabled());
    await button(page, "profiles.manage").click();
    assert(await button(dialog(page), "action.apply").isDisabled());
    assert(await button(dialog(page), "action.delete Default").isDisabled());
    await page.keyboard.press("Escape");
    await dialog(page).waitFor({ state: "detached" });
    await afterRefresh(page);
    assert.equal(await dns.inputValue(), "draft");
    const filter = page.getByLabel("routing.fakeIpFilter");
    await filter.fill(".test");
    await filter.press(",");
    await page.keyboard.insertText(" .invalid");
    assert.equal(await filter.inputValue(), ".test, .invalid");
    await openAction(page, "action.edit", "Rule1");
    const form = dialog(page);
    await form.getByLabel("Rule Name").fill("Edited");
    await page.evaluate(() => {
      window.store.routing = { ...window.store.routing, mode: "global" };
    });
    await afterRefresh(page);
    assert.equal(await form.getByLabel("Rule Name").inputValue(), "Edited");
    assert.equal(await dns.inputValue(), "draft");
    const port = form.getByLabel("Dest Ports");
    for (const invalid of ["80abc", "1.5", "65536", "443, 0"]) {
      await port.fill(invalid);
      await button(form, "action.save").click();
      assert(await port.evaluate((e) => !e.validity.valid));
    }
    await port.fill("443, 65535");
    const range = form.getByLabel("routing.portRange");
    await range.fill("9000:8000");
    await button(form, "action.save").click();
    assert(await range.evaluate((e) => !e.validity.valid));
    await range.fill("8000-9000");
    const source = form.getByLabel("routing.sourcePort");
    await source.fill("65536");
    await button(form, "action.save").click();
    assert(await source.evaluate((e) => !e.validity.valid));
    await source.fill("1234");
    const regex = form.getByLabel("routing.domainRegex");
    assert.equal(await regex.inputValue(), "^a{1,3}$\n^b[,c]$");
    await button(form, "action.save").click();
    await button(page, "action.save").click();
    assert(await profile.isDisabled());
    assert(await page.evaluate(() => window.guard.isBusy()));
    const payload = await saved(page);
    assert.equal(payload.mode, "global");
    assert.equal(payload.local_dns, "draft");
    assert.deepEqual(payload.custom_rules[0].port, [443, 65535]);
    assert.deepEqual(payload.custom_rules[0].port_range, ["8000:9000"]);
    assert.deepEqual(payload.custom_rules[0].source_port, [1234]);
    assert.deepEqual(payload.custom_rules[0].domain_regex, ["^a{1,3}$", "^b[,c]$"]);
    assert.deepEqual(payload.fake_ip_filter, [".test", ".invalid"]);
    await dns.fill("discard me");
    await page.evaluate(() => window.finishRouting());
    await page.waitForFunction(() => window.notice === "Routing policy saved" && window.guard.isDirty());
    assert.equal(await dns.inputValue(), "discard me");
    await page.evaluate(() => {
      window.guard.discard();
      window.setActive(false);
    });
    await page.locator("main[data-active=false]").waitFor();
    await page.evaluate(() => window.setActive(true));
    await page.locator("main[data-active=true]").waitFor();
    assert.equal(await dns.inputValue(), "draft");
    assert(await profile.isEnabled());
    await button(page, "profiles.manage").click();
    await button(form, "action.delete Next").click();
    await button(page, "action.cancel").click();
    assert.equal(await page.evaluate(() => window.deleted), undefined);
    await button(form, "action.delete Next").click();
    await button(page.getByRole("dialog", { name: "profiles.confirmDelete" }), "action.delete").click();
    assert.deepEqual(await page.evaluate(() => window.deleted), ["next"]);
    await page.evaluate(() => {
      window.store.profiles.push({ id: "fallback", name: "Fallback", mode: "rule" });
    });
    await afterRefresh(page);
    await button(form, "action.delete Default").click();
    await button(page.getByRole("dialog", { name: "profiles.confirmDelete" }), "action.delete").click();
    await page.getByText("routing.awaitingProfile").waitFor();
    assert.equal(await page.evaluate(() => window.store.activeProfileId), "fallback");
    assert.equal(await dns.count(), 0);
  },
  async proxies(page) {
    await openAction(page, "action.edit", "Example");
    const form = dialog(page);
    const name = form.getByLabel("Name", { exact: true });
    await name.fill("Draft");
    await button(form, "proxies.tabFavorites").click();
    await page.waitForFunction(() => window.saved?.favorite);
    assert.equal(await name.inputValue(), "Draft");
    await button(form, "QR").click();
    await page.getByRole("img", { name: "Example" }).waitFor();
    await page.evaluate(() => {
      window.PrismRayAndroid = {
        copyToClipboard: (text) => {
          window.copied = text;
          return true;
        },
      };
    });
    await button(page, "action.copy").click();
    assert.equal(await page.evaluate(() => window.copied), "example");
    await page.evaluate(() => {
      delete window.PrismRayAndroid;
    });
    await page.keyboard.press("Escape");
    await name.waitFor();
    assert.equal(await name.inputValue(), "Draft");
    const reserved = form.getByLabel(/Reserved/);
    await reserved.fill("1, 2, 256");
    await button(form, "action.save").click();
    assert(await reserved.evaluate((e) => !e.validity.valid));
    await reserved.fill("");
    await button(form, "action.save").click();
    await form.waitFor({ state: "detached" });
    const payload = await saved(page);
    assert.equal(payload.name, "Draft");
    assert(payload.favorite);
    assert.deepEqual(payload.reserved, []);
    await button(page, "proxies.addGroup").click();
    await form.getByLabel("Group Name", { exact: true }).fill("Draft group");
    await button(form, "action.save").click();
    await page.keyboard.press("Escape");
    await form.waitFor({ state: "detached" });
    await openAction(page, "action.edit", "Draft");
    await name.fill("Another draft");
    await page.evaluate(() => window.finishGroup());
    await page.waitForFunction(() => window.notice === "Policy group created");
    assert.equal(await name.inputValue(), "Another draft");
    for (const reject of [false, true]) {
      await page.evaluate((fail) => {
        window.store.holdQr = true;
        window.store.rejectQr = fail;
      }, reject);
      await button(form, "QR").click();
      await page.evaluate(() => {
        window.store.activeTab = "routing";
      });
      await afterRefresh(page);
      await page.evaluate(() => window.finishQr());
      await page.evaluate(() => {
        window.store.activeTab = "proxies";
      });
      await afterRefresh(page);
      assert.equal(await form.count(), 1);
      assert.equal(await page.evaluate(() => window.notice), "Policy group created");
    }
    await page.keyboard.press("Escape");
    await form.waitFor({ state: "detached" });
    await page.evaluate(() => {
      const [node] = window.store.nodes;
      window.store.nodes.push(
        { ...node, id: "duplicate", name: "Same", favorite: false },
        { ...node, id: "other", name: "Different", reserved: [1, 2, 3] },
        { ...node, id: "chained", name: "Another", detour_id: "other" },
      );
    });
    await afterRefresh(page);
    const deduplicate = button(page, "proxies.deduplicate (1)");
    await deduplicate.click();
    await button(form, "action.cancel").click();
    assert.equal(await page.evaluate(() => window.deleted), undefined);
    await deduplicate.click();
    await page.evaluate(() => {
      window.store.tailscaleDetourId = "duplicate";
    });
    await button(form, "action.delete").click();
    await page.waitForFunction(() => window.notice === "proxies.dedupChanged");
    assert.equal(await page.evaluate(() => window.deleted), undefined);
    await page.evaluate(() => {
      window.store.tailscaleDetourId = "";
    });
    await afterRefresh(page);
    await deduplicate.click();
    await button(form, "action.delete").click();
    assert.deepEqual(await page.evaluate(() => window.deleted), ["duplicate"]);
    await page.evaluate(() => {
      window.store.activeTab = "routing";
      window.store.pendingAction = "quick-create:node";
    });
    await afterRefresh(page);
    assert.equal(await form.count(), 0);
    assert.equal(await page.evaluate(() => window.store.pendingAction), "quick-create:node");
    await page.evaluate(() => {
      window.store.activeTab = "proxies";
    });
    await afterRefresh(page);
    await name.waitFor();
    assert.equal(await name.inputValue(), "");
    assert.equal(await page.evaluate(() => window.store.pendingAction), null);
    await page.keyboard.press("Escape");
    await form.waitFor({ state: "detached" });
    await page.evaluate(() => {
      const relay = { id: "relay", name: "Relay", protocol: "socks", address: "relay.invalid", port: 1080 };
      window.store.nodes = [
        { id: "v", name: "Imported", protocol: "vless", network: "tcp", address: "node.invalid",
          port: 443, uuid: "00000000-0000-4000-a000-000000000001", vless_encryption: "none", detour_id: "relay" },
        relay,
      ];
    });
    await afterRefresh(page);
    await openAction(page, "action.edit", "Imported");
    const detour = form.getByRole("combobox", { name: "node.detourLabel" });
    assert(await detour.isEnabled());
    assert.match(await detour.innerText(), /Relay/);
    await name.fill("Renamed");
    await button(form, "action.save").click();
    await form.waitFor({ state: "detached" });
    assert.equal((await saved(page)).name, "Renamed");
    assert.equal((await saved(page)).detour_id, "relay");
  },
  async subscriptions(page) {
    const form = dialog(page);
    const raw = page.getByLabel("subs.rawContent");
    await raw.fill("example");
    const url = page.locator("form").filter({ has: raw }).getByLabel("subs.url");
    await url.fill("https://example.invalid/feed");
    assert(await button(page, "action.import").isDisabled());
    await url.clear();
    assert(await button(page, "action.import").isEnabled());
    await page
      .locator("button")
      .filter({ hasText: /1 warnings?/i })
      .click();
    await form.getByText("Feed warning").waitFor();
    assert.equal(await form.getByText("Unrelated entry").count(), 0);
    await page.keyboard.press("Escape");
    await button(page, "subs.diagnosticDrawer (1)").click();
    await form.getByText("Unrelated entry").waitFor();
    await page.keyboard.press("Escape");
    await openAction(page, "subs.edit", "Feed");
    const name = form.getByLabel("subs.name");
    await name.fill("New name");
    await button(form, "subs.shareQr").click();
    await form.getByRole("img", { name: "Feed" }).waitFor();
    await page.keyboard.press("Escape");
    await name.waitFor();
    assert.equal(await name.inputValue(), "New name");
    await button(form, "action.save").click();
    await page.keyboard.press("Escape");
    await form.waitFor({ state: "detached" });
    await openAction(page, "subs.edit", "Feed");
    await name.fill("New draft");
    await page.evaluate(() => window.finishSave());
    await page.waitForFunction(() => window.notice === "subs.saved");
    assert.equal(await name.inputValue(), "New draft");
    await page.keyboard.press("Escape");
    await openAction(page, "action.refresh", "Feed");
    assert(await button(page, "subs.refreshAll").isDisabled());
    await page.evaluate(() => window.finishRefresh());
    await page.waitForFunction(() => window.notice === "Subscription refreshed");
    await button(page, "subs.refreshAll").locator("xpath=self::button[not(@disabled)]").waitFor();
    assert(await button(page, "subs.refreshAll").isEnabled());
    await openAction(page, "action.delete", "Feed");
    await form.getByText(/all nodes imported/).waitFor();
    await page.keyboard.press("Escape");
    await form.waitFor({ state: "detached" });
    assert.equal(await page.evaluate(() => window.deleted), undefined);
    await openAction(page, "action.delete", "Feed");
    await button(form, "action.delete").click();
    assert.deepEqual(await page.evaluate(() => window.deleted), ["feed"]);
  },
};
await server.listen();
try {
  await server.warmupRequest("/tests/editors.fixture.jsx");
  await server.waitForRequestsIdle();
  for (const engine of [chromium, firefox]) {
    const browser = await engine.launch({
      headless: true,
      firefoxUserPrefs: engine === firefox ? { "network.proxy.type": 0 } : undefined,
      executablePath: engine === chromium ? process.env.CHROMIUM_PATH : undefined,
    });
    try {
      const page = await browser.newPage();
      const errors = [];
      page.on("pageerror", (e) => errors.push(e.message));
      page.setDefaultTimeout(20000);
      await page.route("**/*", (route) => {
        const url = new URL(route.request().url());
        if (url.hostname !== "127.0.0.1" || url.pathname.startsWith("/api/")) return route.abort();
        if (url.pathname === "/src/main.tsx")
          return route.fulfill({
            contentType: "application/javascript",
            body: "import '/tests/editors.fixture.jsx'",
          });
        return route.continue();
      });
      await page.goto(server.resolvedUrls.local[0], { timeout: 75000 });
      await page.waitForFunction(() => typeof window.openEditorTab === "function");
      for (const width of [1280, 390]) {
        await page.setViewportSize({ width, height: 850 });
        for (const [tab, test] of Object.entries(tests)) {
          try {
            await page.evaluate((name) => window.openEditorTab(name), tab);
            await page.locator(`main[data-tab="${tab}"]`).waitFor();
            await test(page);
            assert.deepEqual(errors, []);
            console.log(engine.name(), width, tab, "passed");
          } catch (error) {
            console.error(engine.name(), width, tab, errors, error);
            process.exitCode = 1;
            errors.length = 0;
          }
        }
      }
    } finally {
      await browser.close();
    }
  }
} finally {
  await server.close();
}
