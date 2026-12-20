// SPDX-License-Identifier: MPL-2.0
// Use a built frontend, a release prismray-server and host-provided Playwright.
// Tests use a fresh loopback-only server with synthetic telemetry.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";

const playwright = createRequire(import.meta.url)("playwright");
const repo = fileURLToPath(new URL("../../", import.meta.url));
const web = resolve(process.env.PRISMRAY_WEB_DIR || join(repo, "frontend/dist"));
const binary = resolve(process.env.PRISMRAY_TEST_BINARY || join(repo, "target/release/prismray-server"));
const probe = createServer().listen(0, "127.0.0.1");
await once(probe, "listening");
const { port } = probe.address();
const origin = "http://127.0.0.1:" + port;
await new Promise((resolve) => probe.close(resolve));
const cwd = await mkdtemp(join(tmpdir(), "prismray-ui-"));
await writeFile(join(cwd, "settings.json"), JSON.stringify({ server: { host: "127.0.0.1", port } }));
const env = { ...process.env, HOME: cwd, XDG_CONFIG_HOME: cwd, PRISMRAY_BOOTSTRAP_TOKEN: "browser-fixture" };
for (const name of ["DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS"]) delete env[name];
const server = spawn(binary, ["--web-dir", web], { cwd, env, stdio: "ignore" });
const button = (target, name) => target.getByRole("button", { name, exact: typeof name === "string" }).first();

async function exercise(browser, engine, storageState) {
  const context = await browser.newContext({
    storageState,
    viewport: { width: 1280, height: 860 },
    locale: "en-US",
    reducedMotion: "reduce",
  });
  const errors = [];
  const page = await context.newPage();
  page.setDefaultTimeout(15000);
  page.on("pageerror", (error) => errors.push(error.message));
  await context.addInitScript(() => {
    localStorage.setItem("prismray.autoUpdateCheck", "0");
    localStorage.setItem("prismray-locale", "en-US");
    localStorage.setItem("prismray-conn-columns", JSON.stringify(["target", "duration", "source", "action"]));
  });
  const unexpected = [];
  await context.route("**/*", (r) => {
    const url = new URL(r.request().url());
    if (url.origin !== origin) return r.abort();
    if (r.request().method() !== "GET") {
      unexpected.push([r.request().method(), url.pathname]);
      return r.abort();
    }
    return r.continue();
  });

  // The native WebView can focus before the core has published its endpoint.
  const startup = await context.newPage();
  startup.on("pageerror", (error) => errors.push(error.message));
  startup.setDefaultTimeout(15000);
  const endpoints = [];
  startup.on("request", (req) => {
    if (req.url().includes("/api/auth/status")) endpoints.push(req.url());
  });
  await startup.addInitScript(() => {
    window.__TAURI_INTERNALS__ = {
      invoke(command) {
        if (command !== "backend_connection") return Promise.resolve(null);
        return new Promise((resolve, reject) => {
          window.ready = () => resolve({ url: location.origin + "/api", token: "" });
          window.timeout = () => reject("backend_start_timeout");
        });
      },
    };
  });
  await startup.route("**/api/auth/status", (r) => r.fulfill({ json: { initialized: false } }));
  await startup.goto(origin);
  await startup.waitForFunction(() => !!window.timeout);
  await startup.evaluate(() => window.dispatchEvent(new Event("focus")));
  await delay(100);
  assert.deepEqual(endpoints, []);
  await startup.evaluate(() => window.timeout());
  await startup.getByText(/taking longer than expected/).waitFor();
  await startup.evaluate(() => {
    window.ready = undefined;
  });
  await button(startup, "Retry Connection").click();
  await startup.waitForFunction(() => !!window.ready);
  await startup.evaluate(() => window.ready());
  await startup.locator("#auth-password").waitFor();
  assert.deepEqual(endpoints, [origin + "/api/auth/status"]);
  await startup.close();

  let stream;
  await page.routeWebSocket(/\/api\/connections(\?|$)/, (ws) => {
    stream = ws;
  });
  let logStream;
  await page.routeWebSocket(/\/api\/logs(\?|$)/, (ws) => {
    logStream = ws;
  });
  await page.route(origin + "/api/process/status", async (r) => {
    const response = await r.fetch();
    const status = await response.json();
    status.capabilities = { ...status.capabilities, router_tproxy: { supported: true } };
    await r.fulfill({ response, json: status });
  });
  await page.route(origin + "/api/router/tproxy", (r) => {
    if (r.request().method() !== "GET") return r.fallback();
    return r.fulfill({
      json: {
        config: {
          enabled: false,
          mode: "tproxy",
          lan_iface: "",
          lan_subnet: "",
          bypass_start_ip: "",
          bypass_end_ip: "",
          bypass_src_cidrs: [],
          extra_bypass_src: [],
          extra_bypass_dst: ["198.51.100.0/24"],
          tproxy_listen: "127.0.0.1",
          tproxy_port: 10808,
          dns_enabled: false,
          dns_listen: "127.0.0.1",
          dns_port: 5353,
          fwmark: "1",
          outbound_mark: 2,
          route_table: 100,
          route_pref: 100,
          disable_hwnat: false,
        },
        status: { backend_type: "linux-desktop", active: false },
      },
    });
  });
  // Keep both profile activation and the failed read local to the browser.
  let activeId = "default";
  let routingOffline = false;
  let acceptQuickWrite = false;
  let finishQuickWrite;
  const pendingWrite = new Promise((resolve) => { finishQuickWrite = resolve; });
  let finishActivation;
  const activation = new Promise((resolve) => { finishActivation = resolve; });
  const profiles = () => ({
    active_id: activeId,
    profiles: ["default", "second"].map((id) => ({
      id,
      active: id === activeId,
      name: id === "default" ? "Default" : "Second",
      mode: "rule",
      custom_rule_count: 0,
      referenced_outbounds: [],
      fake_ip: false,
      kill_switch: false,
      bypass_cn: false,
      block_ads: false,
    })),
  });
  await page.route(origin + "/api/profiles", (r) =>
    r.request().method() === "GET" ? r.fulfill({ json: profiles() }) : r.fallback(),
  );
  await page.route(origin + "/api/profiles/second/activate", async (r) => {
    if (r.request().method() !== "POST") return r.fallback();
    await activation;
    activeId = "second";
    routingOffline = true;
    return r.fulfill({ json: profiles() });
  });
  await page.route(origin + "/api/routing", async (r) => {
    if (acceptQuickWrite && r.request().method() === "PUT") {
      acceptQuickWrite = false;
      await pendingWrite;
      return r.fulfill({ json: r.request().postDataJSON() });
    }
    if (r.request().method() !== "GET") return r.fallback();
    if (routingOffline) return r.fulfill({ status: 503, json: { error: "offline" } });
    if (activeId !== "second") return r.continue();
    const response = await r.fetch();
    const policy = await response.json();
    return r.fulfill({ response, json: { ...policy, local_dns: "192.0.2.54" } });
  });
  await page.goto(origin);
  const hero = page.locator("main .prism-hero-surface").first();
  const manage = button(hero, "Manage Profiles");
  await manage.waitFor();
  await page.setViewportSize({ width: 780, height: 360 });
  await page.evaluate(() => {
    const root = document.documentElement;
    root.dataset.androidInsets = "24,24";
    root.style.setProperty("--prismray-inset-top", "24px");
    root.style.setProperty("--prismray-inset-bottom", "24px");
    root.style.setProperty("--prismray-inset-left", "45px");
    root.style.setProperty("--prismray-inset-right", "0px");
  });
  const profileBox = await manage.boundingBox();
  const modes = await hero.getByRole("group", { name: "Routing Mode" }).boundingBox();
  assert(profileBox.y + profileBox.height <= modes.y || profileBox.x + profileBox.width <= modes.x);
  await page.evaluate(() => { delete document.documentElement.dataset.androidInsets; });
  await page.setViewportSize({ width: 1280, height: 860 });
  const navigate = async (name) => {
    if (page.viewportSize().width < 768) {
      await page.locator('nav[aria-label="Mobile navigation"] > button').last().click();
    }
    await button(page, name).click();
  };
  await navigate(/Connections/);
  await button(page, "Pause").waitFor();
  for (let n = 0; !stream && n < 100; n++) await delay(50);
  const sample = (id, secs) => ({
    id,
    metadata: {
      host: id + ".invalid",
      destinationPort: "443",
      sourceIP: "2001:db8::1",
      sourcePort: "4321",
      network: "tcp",
    },
    upload: 10,
    download: 0,
    start: new Date(Date.now() - 1000 * secs).toISOString(),
    chains: ["DIRECT"],
    rule: "default",
  });
  const rows = [sample("older", 240), sample("newer", 30)];
  const send = (connections, uploadTotal) =>
    stream.send(JSON.stringify({ uploadTotal, downloadTotal: 0, connections }));
  send(rows, 111);
  const table = page.locator("table:visible").first();
  await table.getByText("older.invalid:443", { exact: true }).first().waitFor();
  assert.match(await table.innerText(), /\[2001:db8::1\]:4321/);
  const sort = button(table, "Duration");
  await sort.click();
  const first = table.locator("tbody tr").first();
  assert.match(await first.innerText(), /newer\.invalid/);
  await sort.click();
  assert.match(await first.innerText(), /older\.invalid/);
  await button(page, "Pause").click();
  send([], 222);
  await page.getByRole("tab", { name: /Recently Closed.*2/ }).waitFor();
  assert.match(await table.innerText(), /older\.invalid/);
  assert.match(await page.locator('[data-tab-active="true"]').innerText(), /111 B/);
  await button(page, "Resume").click();
  await table.waitFor({ state: "hidden" });
  await page.getByRole("tab", { name: /Recently Closed/ }).click();
  await table.waitFor();
  assert.match(await first.innerText(), /older\.invalid/);
  // Hold reads and writes independently so a slow response cannot erase a later edit.
  let releaseRead, releaseWrite;
  const read = new Promise((resolve) => {
    releaseRead = resolve;
  });
  const write = new Promise((resolve) => {
    releaseWrite = resolve;
  });
  let savedHealth;
  let saves = 0;
  await page.route(origin + "/api/health-settings", async (r) => {
    if (r.request().method() === "PUT") {
      saves++;
      await write;
      savedHealth = r.request().postDataJSON();
    } else if (r.request().method() === "GET") {
      await read;
      if (!savedHealth) return r.continue();
    } else return r.fallback();
    return r.fulfill({ json: savedHealth });
  });
  await navigate(/Settings & Logs/);
  const health = page.getByLabel("Probe URL (204)", { exact: true });
  await health.waitFor();
  assert(await health.isDisabled());
  releaseRead();
  const enabledHealth = () => page.locator("#settings-health input:enabled").first().waitFor();
  await enabledHealth();
  const committed = "https://saved.invalid/";
  await health.fill(committed);
  const pending = page.waitForRequest(
    (r) => r.url() === origin + "/api/health-settings" && r.method() === "PUT",
  );
  await button(page.locator("#settings-health"), "Save").click();
  await pending;
  assert(await health.isDisabled());
  releaseWrite();
  await enabledHealth();
  assert.equal(saves, 1);
  assert.equal(savedHealth.url, committed);
  assert.equal(await health.inputValue(), committed);
  await page.getByLabel("Listener Name", { exact: true }).waitFor();
  const log = page.locator("#settings-logs");
  for (let n = 0; !logStream && n < 100; n++) await delay(50);
  const sendLog = (seq, level, message) =>
    logStream.send(
      JSON.stringify({
        core: "demo",
        timestamp: new Date().toISOString(),
        seq,
        level,
        message,
      }),
    );
  for (let i = 1; i <= 220; i++) sendLog(i, i === 2 ? "fatal" : "info", "event-" + i);
  await log.getByText("event-220", { exact: true }).waitFor();
  await button(log, "Log snapshot").click();
  const grid = log.getByRole("grid");
  await grid.waitFor();
  assert.equal(await grid.getAttribute("aria-rowcount"), "221");
  assert((await grid.getByRole("row").count()) < 25);
  sendLog(221, "warning", "new-arrival");
  const cell = grid.getByRole("gridcell").first();
  await cell.click();
  await page.keyboard.press("End");
  const detail = log.locator("pre");
  await detail.getByText(/event-1$/).waitFor();
  await page.keyboard.press("ArrowUp");
  await detail.getByText(/event-2$/).waitFor();
  assert.equal(await grid.getAttribute("aria-rowcount"), "221");
  await log.getByRole("combobox", { name: "Filter by log level" }).click();
  await page.getByRole("option", { name: "ERROR", exact: true }).click();
  await detail.getByText(/FATAL.*event-2/).waitFor();
  assert.equal(await grid.getAttribute("aria-rowcount"), "2");
  await log.getByRole("combobox", { name: "Filter by log level" }).click();
  await page.getByRole("option", { name: "ALL", exact: true }).click();
  const search = log.getByPlaceholder("Filter logs...");
  await search.fill("new-arrival");
  await log.getByText("No logs match your filters").waitFor();
  await button(log, "Resume").click();
  await log.getByText("new-arrival").waitFor();
  await search.fill("");
  await button(log, "Log snapshot").click();
  await page.evaluate(() => {
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: undefined });
    document.execCommand = () => {
      throw new Error("clipboard unavailable");
    };
  });
  const copy = button(log, "Copy");
  await copy.click();
  await page
    .getByText(/Copy failed/)
    .first()
    .waitFor();
  assert.equal(await page.locator("textarea[readonly]").count(), 0);
  assert(await copy.evaluate((e) => e === document.activeElement));
  const savedWidth = await page.evaluate(() => localStorage.getItem("prismray.sidebarWidth"));
  assert(Number(savedWidth) >= 192);
  for (const width of [320, 390, 768, 1280]) {
    await page.setViewportSize({ width, height: 860 });
    await grid.scrollIntoViewIfNeeded();
    await delay(180);
    const box = await grid.boundingBox();
    assert(box.x >= 0 && box.x + box.width <= width + 1, JSON.stringify({ width, box }));
    assert((await search.boundingBox()).width >= 130, "usable search width at " + width);
    assert(await grid.evaluate((el) => el.scrollWidth <= el.clientWidth + 1), "log messages fit at " + width);
    assert.equal(await page.evaluate(() => localStorage.getItem("prismray.sidebarWidth")), savedWidth);
    if (process.env.PRISMRAY_UI_SHOTS) {
      await page.screenshot({ path: join(process.env.PRISMRAY_UI_SHOTS, engine + "-" + width + ".png") });
    }
  }
  // A late response from the compiled-config preview must not reopen it.
  let release;
  const slow = new Promise((resolve) => {
    release = resolve;
  });
  let reads = 0;
  await page.route("**/api/config/compiled", async (r) => {
    const request = ++reads;
    if (request === 1) await slow;
    await r
      .fulfill({ json: { engine: "test", redacted: true, config: JSON.stringify({ request }) } })
      .catch(() => {});
  });
  const inspect = button(page, /Inspect Compiled Config/);
  const preview = page.getByRole("dialog", { name: /Compiled sing-box/ });
  const firstRead = page.waitForRequest("**/api/config/compiled");
  await inspect.click();
  await firstRead;
  await button(preview, "Close").click();
  await preview.waitFor({ state: "hidden" });
  await inspect.click();
  await preview.getByText(/"request":2/).waitFor();
  release();
  await delay(180);
  assert.match(await preview.innerText(), /"request":2/);
  await page.evaluate(() => {
    document.execCommand = (action) => {
      window.copiedInside = document.querySelector("dialog[open] textarea[readonly]")?.value;
      return action === "copy";
    };
  });
  await button(preview, "Copy").click();
  assert.equal(await page.evaluate(() => window.copiedInside), '{"request":2}');
  assert.equal(await preview.locator("textarea[readonly]").count(), 0);
  await page.keyboard.press("Escape");
  await preview.waitFor({ state: "hidden" });
  const original = await health.inputValue();
  await health.fill("https://draft.invalid/");
  await navigate(/Overview/);
  const modal = page.locator("dialog[open]").last();
  await button(modal, "Stay").click();
  assert.equal(await health.inputValue(), "https://draft.invalid/");
  await navigate(/Overview/);
  await button(modal, "Discard").click();
  await navigate(/Settings & Logs/);
  await health.waitFor();
  assert.equal(await health.inputValue(), original);
  const bypass = page.locator('input[id*="-tproxy-extra-dst"]:visible').first();
  await bypass.waitFor();
  {
    const previous = await bypass.inputValue();
    assert.equal(previous, "198.51.100.0/24");
    await bypass.fill("192.0.2.0/24");
    await navigate(/Overview/);
    await button(modal, "Stay").click();
    assert.equal(await bypass.inputValue(), "192.0.2.0/24");
    await navigate(/Overview/);
    await button(modal, "Discard").click();
    await navigate(/Settings & Logs/);
    await bypass.waitFor();
    assert.equal(await bypass.inputValue(), previous);
  }
  await navigate(/Overview/);
  await health.waitFor({ state: "hidden" });
  // A background GET from the previous revision must not undo a completed save.
  let releasePorts;
  const oldPorts = new Promise((resolve) => {
    releasePorts = resolve;
  });
  const settingsUrl = origin + "/api/settings";
  let savedPort;
  await page.route(settingsUrl, async (r) => {
    if (r.request().method() === "GET") {
      const response = await r.fetch();
      await oldPorts;
      return r.fulfill({ response });
    }
    if (r.request().method() !== "PUT") return r.fallback();
    const saved = r.request().postDataJSON();
    savedPort = saved.sing_box.mixed_port;
    return r.fulfill({ json: { saved, applied_live: false, restart_required: true } });
  });
  const reading = page.waitForRequest((r) => r.url() === settingsUrl && r.method() === "GET");
  await navigate(/Settings & Logs/);
  await reading;
  const mixed = page.getByLabel("Mixed Proxy Port", { exact: true }).filter({ visible: true });
  await mixed.fill("28188");
  const form = mixed.locator("xpath=ancestor::form");
  const applied = page.waitForResponse((r) => r.url() === settingsUrl && r.request().method() === "PUT");
  await button(form, "Save").click();
  await applied;
  await form.locator("fieldset:enabled").waitFor();
  assert.equal(savedPort, 28188);
  const delivered = page.waitForResponse((r) => r.url() === settingsUrl && r.request().method() === "GET");
  releasePorts();
  await (await delivered).finished();
  await page.evaluate(
    () => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))),
  );
  assert.equal(await mixed.inputValue(), "28188");

  // Mode shortcuts write the entire policy. Both paths must preserve a draft.
  await navigate(/Routing & DNS/);
  const dns = page.getByLabel("Local Direct DNS", { exact: true });
  const picker = page.getByRole("combobox", { name: "Routing Scene Profiles" }).first();
  await picker.click();
  const activating = page.waitForRequest("**/api/profiles/second/activate");
  await page.getByRole("option", { name: /Second/ }).click();
  await activating;
  const global = button(page.locator("aside"), "Global");
  assert(await global.isDisabled());
  finishActivation();
  const unavailable = page.getByText(/Routing settings haven't loaded yet/).filter({ visible: true });
  await unavailable.waitFor();
  assert.equal(await dns.count(), 0);
  await navigate(/Overview/);
  await unavailable.waitFor();
  assert(await button(hero, "Global").isDisabled());
  for (const name of ["Outage Fallback Policy", "WebRTC Guard"]) {
    assert(await page.getByRole("combobox", { name, exact: true }).isDisabled());
  }
  await navigate(/Routing & DNS/);
  routingOffline = false;
  await button(page.locator('[data-tab-active="true"]'), "Refresh").click();
  await dns.waitFor();
  assert.equal(await dns.inputValue(), "192.0.2.54");
  assert.match(await picker.innerText(), /Second/);
  await navigate(/Overview/);
  const heroGlobal = button(hero, "Global");
  acceptQuickWrite = true;
  const putting = page.waitForRequest((r) => r.url() === origin + "/api/routing" && r.method() === "PUT");
  await heroGlobal.click();
  const payload = (await putting).postDataJSON();
  assert.equal(payload.mode, "global");
  assert.equal(payload.local_dns, "192.0.2.54");
  assert(await picker.isDisabled());
  assert(await global.isDisabled());
  assert(await page.getByRole("combobox", { name: "WebRTC Guard" }).isDisabled());
  finishQuickWrite();
  await hero.locator("button[aria-pressed]:enabled").first().waitFor();
  await navigate(/Routing & DNS/);
  await dns.fill("192.0.2.53");
  const blocked = page.getByText("Finish editing or saving your routing settings before switching modes.", {
    exact: true,
  });
  await global.click();
  await blocked.waitFor();
  assert.equal(await dns.inputValue(), "192.0.2.53");
  assert.equal(await global.getAttribute("aria-pressed"), "false");
  await button(page.locator("[aria-live]").filter({ has: blocked }).last(), "Close").click();
  await blocked.waitFor({ state: "hidden" });
  await page.keyboard.press("Control+k");
  await page.getByPlaceholder("Type a page, action, policy group, or node...").fill("mode global");
  await page.getByRole("option", { name: /Routing Mode -> Global/ }).click();
  await blocked.waitFor();
  assert.equal(await dns.inputValue(), "192.0.2.53");
  assert.equal(await global.getAttribute("aria-pressed"), "false");
  await checkAndroidSidebar(page);
  assert.deepEqual(unexpected, []);
  assert.deepEqual(errors, []);
  await context.close();
  console.log(engine, "startup, connections, log snapshots, clipboard and discard passed");
}

// A short Android display still selects the desktop layout in landscape.
async function checkAndroidSidebar(page) {
  for (const [width, height, left, right] of [[851, 392, 49, 0], [780, 360, 0, 49]]) {
    await page.setViewportSize({ width, height });
    await page.evaluate(([left, right]) => {
      const root = document.documentElement;
      root.dataset.androidInsets = "24,24";
      for (const [edge, size] of Object.entries({ top: 24, bottom: 24, left, right })) {
        root.style.setProperty("--prismray-inset-" + edge, size + "px");
      }
    }, [left, right]);
    const sidebar = page.locator("aside.prism-sidebar");
    const bounds = await sidebar.boundingBox();
    assert.equal(bounds.x, left);
    assert.equal(bounds.y, 24);
    assert.equal(bounds.height, height - 48);
    const content = await page.locator("#prismray-scroll-root").boundingBox();
    assert.equal(content.x + content.width, width - right);
    const entries = sidebar.locator("nav button");
    assert.equal(await entries.count(), 6);
    for (const entry of await entries.all()) {
      assert(await entry.evaluate((el) => {
        el.scrollIntoView({ block: "center", behavior: "instant" });
        const box = el.getBoundingClientRect();
        const hit = document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2);
        return box.top >= 24 && box.bottom <= innerHeight - 24 && el.contains(hit);
      }), "Every landscape navigation entry must scroll into the safe area");
    }
  }
  await page.setViewportSize({ width: 392, height: 851 });
  await page.getByRole("navigation", { name: "Mobile navigation" }).waitFor();
  assert.equal(await page.getByLabel("Local Direct DNS", { exact: true }).inputValue(), "192.0.2.53");
}

try {
  const request = await playwright.request.newContext({ baseURL: origin });
  for (let i = 0; i < 150; ++i) {
    if (server.exitCode !== null) throw new Error("Server unavailable");
    if (
      await request
        .get("/")
        .then((r) => r.ok())
        .catch(() => false)
    )
      break;
    await delay(100);
  }
  const init = await request.post("/api/auth/initialize", {
    data: { bootstrap_token: env.PRISMRAY_BOOTSTRAP_TOKEN, password: "test-only-password" },
    headers: { Origin: origin, "X-PrismRay-CSRF": "1" },
  });
  assert.equal(init.status(), 200);
  const state = await request.storageState();
  await request.dispose();
  for (const engine of ["chromium", "firefox"]) {
    const browser = await playwright[engine].launch(
      engine === "chromium"
        ? { executablePath: process.env.CHROMIUM_PATH }
        : { firefoxUserPrefs: { "network.proxy.type": 0 } },
    );
    try {
      await exercise(browser, engine, state);
    } finally {
      await browser.close();
    }
  }
} finally {
  if (server.exitCode === null && server.signalCode === null) {
    const exit = once(server, "exit");
    server.kill();
    await exit;
  }
  await rm(cwd, { recursive: true, force: true });
}
