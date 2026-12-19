// SPDX-License-Identifier: MPL-2.0
//
// Run against a booted, disposable Android emulator and a fresh PrismRay debug APK.
// ANDROID_SERIAL=emulator-5554 NODE_PATH=<Playwright host>/node_modules \
//   node frontend/tests/prism-ui.android.mjs path/to/app-debug.apk
// The test refuses physical devices and existing installations. It does not start a VPN.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { setTimeout as sleep } from "node:timers/promises";

// Put Android build-tools (aapt) and platform-tools (adb) on PATH.
const { chromium } = createRequire(import.meta.url)("playwright");
const pkg = "com.crackrammer.prismray";
const serial = process.env.ANDROID_SERIAL;
const apk = process.argv[2];
assert.match(serial ?? "", /^emulator-\d+$/);
assert.match(apk ?? "", /debug\.apk$/);
const info = execFileSync("aapt", ["dump", "badging", apk], {
  encoding: "utf8",
});
assert.match(info, /^package: name='com\.crackrammer\.prismray'/m);
assert.match(info, /^application-debuggable/m);
const index = readFileSync(
  new URL("../dist/index.html", import.meta.url),
  "utf8",
);
const entry = index.match(/src="(\/assets\/index-[^"]+\.js)"/)?.[1];
assert.ok(entry, "Build the frontend before testing");

const adb = (...args) =>
  execFileSync("adb", ["-s", serial, ...args], {
    encoding: "utf8",
    timeout: 60000,
  }).trim();
const shell = (...args) => adb("shell", ...args);
const back = () => shell("input", "keyevent", "KEYCODE_BACK");
const log = (step, fields = {}) =>
  console.log(JSON.stringify({ step, ...fields }));

async function waitUntil(predicate, label) {
  for (let i = 0; i < 60; i++) {
    const result = await predicate();
    if (result) return result;
    await sleep(250);
  }
  throw new Error("Timeout waiting for " + label);
}

async function run(page) {
  page.setDefaultTimeout(30000);
  // Keep setup independent of keyboard animation. Outside tap and Back use device input.
  const click = (locator) => locator.evaluate((el) => el.click());
  const fill = (locator, value) =>
    locator.evaluate((el, text) => {
      Object.getOwnPropertyDescriptor(
        HTMLInputElement.prototype,
        "value",
      ).set.call(el, text);
      el.dispatchEvent(new Event("input", { bubbles: true }));
    }, value);
  await page.waitForFunction(() => window.PrismRayAndroid?.isAndroid());
  await page.waitForFunction(() => document.querySelector("nav"));
  assert.equal(
    await page.evaluate(
      (path) =>
        Array.from(document.scripts).some(
          (s) => s.src && new URL(s.src).pathname === path,
        ),
      entry,
    ),
    true,
  );
  log("native bridge and production entry", { entry });
  const btn = (name) => page.getByRole("button", { name }).first();
  await click(btn(/Proxies|节点与分组/));
  const add = btn(/Add Node|Add or Import Node|新增节点|新建或导入节点/);
  await page.waitForFunction(() =>
    [...document.querySelectorAll("button")].some(
      (el) =>
        el.getClientRects().length &&
        /Add Node|Add or Import Node|Quick Create|新增节点|新建或导入节点|快速创建/.test(
          el.textContent + el.title,
        ),
    ),
  );
  if (!(await add.isVisible())) await click(btn(/Quick Create|快速创建/));
  await click(add);
  const host = page
    .locator("dialog[open]")
    .filter({ has: page.locator("form input[required]") })
    .first();
  const draft = host.locator("input[required]").first();
  const picker = host.getByRole("combobox").first();
  const list = page.locator("dialog.bottom-sheet[open] [role=listbox]");
  const submit = host.locator("button[type=submit]");
  await host.evaluate((dialog) => {
    window.uiTest = { backs: 0, submits: 0 };
    window.addEventListener("prismray-back", (event) => {
      if (event.defaultPrevented) window.uiTest.backs++;
    });
    dialog.querySelector("form").addEventListener(
      "submit",
      (event) => {
        event.preventDefault();
        event.stopImmediatePropagation();
        window.uiTest.submits++;
      },
      true,
    );
  });
  await fill(draft, "Local draft");
  await fill(host.locator("input[required]").nth(1), "example.invalid");
  await sleep(700);
  await click(picker);
  await click(page.getByRole("option", { name: "HTTP", exact: true }));
  await sleep(700);
  await click(picker);
  await list.waitFor();
  assert.deepEqual(
    await page
      .locator("dialog[open]")
      .evaluateAll((els) => els.map((el) => el.getAttribute("closedby"))),
    ["closerequest", "closerequest"],
  );
  log("both sheets use explicit backdrop handling");
  const assertDraft = async (backs) => {
    await list.waitFor({ state: "hidden" });
    await page.waitForFunction(
      () => document.activeElement?.getAttribute("role") === "combobox",
    );
    assert.equal(await page.locator("dialog[open]").count(), 1);
    assert.equal(await draft.inputValue(), "Local draft");
    assert.deepEqual(await page.evaluate(() => window.uiTest), {
      backs,
      submits: 0,
    });
  };
  await sleep(650);
  back();
  await assertDraft(1);
  log("system Back closes only the sheet and restores focus");
  await sleep(700);
  await click(picker);
  await list.waitFor();
  await page.waitForFunction(
    () =>
      document
        .querySelector("dialog.bottom-sheet[open]")
        ?.getBoundingClientRect().top > 80,
  );
  await sleep(650);
  const tap = await page.evaluate(() => [
    Math.round((innerWidth * devicePixelRatio) / 2),
    Math.round(64 * devicePixelRatio),
  ]);
  shell("input", "tap", ...tap.map(String));
  await assertDraft(1);
  log("outside tap keeps draft without submitting");
  const password = host.locator("input[type=password]");
  await fill(password, "fixture-only");
  const clear = password.locator("..").locator("button");
  await clear.waitFor();
  assert.equal(await clear.count(), 1);
  assert.equal(await password.evaluate((el) => el.labels.length), 1);
  await click(clear);
  assert.equal(await password.inputValue(), "");
  assert.equal(
    await password.evaluate(
      (el) => el === document.activeElement && el.type === "password",
    ),
    true,
  );
  log("masked field, associated label and single clear action");
  // A clear action focuses the field. A visible IME owns the next Back.
  await sleep(600);
  const keyboardShown = () =>
    /mInputShown=true/.test(shell("dumpsys", "input_method"));
  if (keyboardShown()) {
    back();
    await waitUntil(() => !keyboardShown(), "keyboard dismissal");
    assert.deepEqual(await page.evaluate(() => window.uiTest), {
      backs: 1,
      submits: 0,
    });
    assert.equal(await draft.inputValue(), "Local draft");
    log("keyboard consumed Back before the dialog");
  }
  await submit.focus();
  await click(submit);
  assert.deepEqual(await page.evaluate(() => window.uiTest), {
    backs: 1,
    submits: 1,
  });
  log("separate save submits once (intercepted)");
  await sleep(650);
  back();
  await host.waitFor({ state: "hidden" });
  assert.equal(await page.locator("dialog[open]").count(), 0);
  assert.deepEqual(await page.evaluate(() => window.uiTest), {
    backs: 2,
    submits: 1,
  });
  assert.match(
    shell("dumpsys", "window")
      .split("\n")
      .find((s) => s.includes("mCurrentFocus=")) ?? "",
    /com\.crackrammer\.prismray\//,
  );
  log("second Back closes parent and keeps app in foreground");
}

assert.equal(shell("getprop", "ro.kernel.qemu"), "1");
assert.equal(shell("getprop", "sys.boot_completed"), "1");
assert.equal(shell("pm", "list", "packages", pkg), "", "Use an empty emulator");
log("emulator", {
  release: shell("getprop", "ro.build.version.release"),
  abi: shell("getprop", "ro.product.cpu.abi"),
});
let browser, port;
assert.match(adb("install", "--no-incremental", apk), /Success/);
try {
  if (Number(shell("getprop", "ro.build.version.sdk")) >= 33)
    shell("pm", "grant", pkg, "android.permission.POST_NOTIFICATIONS");
  shell("am", "start", "-W", "-n", pkg + "/.MainActivity");
  const pid = shell("pidof", "-s", pkg);
  assert.match(pid, /^\d+$/);
  const socket = "webview_devtools_remote_" + pid;
  await waitUntil(
    () => shell("cat", "/proc/net/unix").includes("@" + socket),
    "debug WebView",
  );
  port = adb("forward", "tcp:0", "localabstract:" + socket);
  browser = await chromium.connectOverCDP("http://127.0.0.1:" + port, {
    timeout: 15000,
    noDefaults: true,
  });
  const page = await waitUntil(() => browser.contexts()[0]?.pages()[0], "page");
  log("WebView", {
    version: browser.version(),
    width: await page.evaluate(() => innerWidth),
  });
  let timer;
  try {
    await Promise.race([
      run(page),
      new Promise((_, reject) => {
        timer = setTimeout(
          () => reject(new Error("Unresponsive WebView")),
          90000,
        );
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
} finally {
  await browser?.close().catch(() => {});
  try {
    if (port) adb("forward", "--remove", "tcp:" + port);
  } finally {
    assert.match(adb("uninstall", pkg), /Success/);
    log("uninstalled test app");
  }
}
