# Tauri + React + Typescript

This template should help get you started developing with Tauri, React and Typescript in Vite.

## Recommended IDE Setup

- [VS Code](https://code.visualstudio.com/) + [Tauri](https://marketplace.visualstudio.com/items?itemName=tauri-apps.tauri-vscode) + [rust-analyzer](https://marketplace.visualstudio.com/items?itemName=rust-lang.rust-analyzer)

## PrismRay UI regression tests

Run from the repository root. The lockfile uses the original React, Headless, Tokens and Grid tarballs in `frontend/vendor` from the [PrismDesign 1.1.0 release](https://github.com/CRACKRAMMER/PrismDesign/releases/tag/v1.1.0). Keep those four files together when building from a clean checkout.

```sh
npm --prefix frontend ci
npm --prefix frontend test
npm --prefix frontend run build
cargo build --release --locked -p prismray-server
```

The browser tests use host-provided Playwright and its Chromium and Firefox builds. Set `NODE_PATH` to the host directory containing the Playwright package if needed. Set `CHROMIUM_PATH` to override the Chromium executable. Run one suite at a time.

```sh
node frontend/tests/prism-ui.browser.mjs
node frontend/tests/editors.browser.mjs
node frontend/tests/preflight.browser.mjs
```

The first suite exercises shared controls and native dialogs. The editor suite uses simulated data to check draft handling, validation and confirmation. The preflight suite serves the production build on a temporary loopback port, uses synthetic connections and logs, and intercepts settings writes. Set `PRISMRAY_TEST_BINARY` or `PRISMRAY_WEB_DIR` to run it with a different server binary or built frontend.
