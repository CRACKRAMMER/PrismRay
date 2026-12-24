# 使用 GitHub Actions 构建 Release (v2.1.0)

工作流：
- `.github/workflows/build.yml`（`Build desktop packages and draft release`）：跨平台原生安装包与草稿 Release
- `.github/workflows/arch-repo.yml`（`Build Arch Linux Pacman repository`）：原生 Arch Linux Pacman 统一软件源（`CRACKRAMMER/arch-repo`）与 `.pkg.tar.zst`
- `.github/workflows/homebrew-tap.yml`（`Publish Homebrew Cask to tap`）：在 Release 正式发布后自动同步 `Casks/prismray.rb` 与 `Casks/prismray-lite.rb` 到 `CRACKRAMMER/homebrew-tap`

## 触发与产物矩阵

- **手动触发（分支）**：先运行 `.github/workflows/ci.yml`（Rust workspace 测试 + Clippy + `backend/singbox-android` Go `-race`/`vet` + Frontend `npm test`/`npm run build` + Headless Web/Desktop/Subscription 集成测试 + Tauri `--locked` 测试 + `tests/e2e/` 分层端到端测试），随后并行为以下目标构建并直出独立安装包（桌面端同时输出 **Full 内置 `sing-box` + `Xray` 版** 与 **Lite 精简壳体版**；生成 Release 附件时统一加上 `v<VERSION>` 前缀）：
  - `linux-x64`：`prismray-v<VERSION>-linux-x64-{full,lite}.deb`、`prismray-v<VERSION>-linux-x64-{full,lite}.rpm`、`prismray-v<VERSION>-linux-x64-{full,lite}.AppImage`
  - `windows-x64`：`prismray-v<VERSION>-windows-x64-{full,lite}.exe`（NSIS）、`prismray-v<VERSION>-windows-x64-{full,lite}.msi`（WiX）
  - `macos-arm64`：`prismray-v<VERSION>-macos-arm64-{full,lite}.dmg`
  - `headless-linux-x64` / `headless-linux-arm64`：`prismray-v<VERSION>-headless-linux-*.tar.gz`（压缩包内顶层目录保持 `prismray-headless-linux-{x64,arm64}/`，内置静态 musl Rust `prismray-server` + `sing-box` + `web/` 静态前端 + `prismray-server.service`）
  - `android-arm64`：`prismray-v<VERSION>-android-arm64.apk`（包名 `com.crackrammer.prismray`，Rust 控制面进程内嵌于 `libfrontend_lib.so` + `libsingbox.so` / `libxray.so` / `libhev-socks5-tunnel.so` + 全流量 TUN + 原生扫码）
- **Arch Linux Pacman 统一源（`.github/workflows/arch-repo.yml`）**：
  - 在 `archlinux:base-devel` 容器内原生构建 `prismray` 与 `prismray-server` 的 `.pkg.tar.zst`
  - 配置仓库 Secret `ARCH_REPO_TOKEN`（对 `CRACKRAMMER/arch-repo` 具备 `Contents: Read and write` 的 Fine-grained PAT）时，自动拉取 `CRACKRAMMER/arch-repo` 现有 `gh-pages` 进行**多项目增量合并**（仅替换 `prismray` / `prismray-server` 旧版本，完整保留其他项目的 `.pkg.tar.zst`、`.sig`、其他架构目录及 `CNAME`），并发布至 `[crackrammer]`（`https://crackrammer.github.io/arch-repo/arch/$arch`）；可通过仓库变量 `ARCH_REPO_SLUG` / `ARCH_REPO_NAME` / `ARCH_PAGES_URL` 覆盖默认值
  - 未配置 `ARCH_REPO_TOKEN` 时（如社区 Fork），自动回退为当前仓库 `gh-pages` 独立源 `[prismray]`
  - 配置仓库 Secret `ARCH_GPG_PRIVATE_KEY`（及可选 `ARCH_GPG_PASSPHRASE`）时自动启用 GPG 签名并导出 `<repo_name>.gpg`（多项目共享 `CRACKRAMMER/arch-repo` 时请使用同一把 GPG 密钥）；未配置时降级为 HTTPS 无签名源
  - 构建任务记录站点分支的提交。读取失败时中止，只有明确不存在分支时才初始化空站点。发布任务检查远端仍为记录的提交。如果其他项目已更新站点，请从构建任务开始重新运行并合并最新内容。
  - 如对应 `v<VERSION>` Release 已存在，上传两份 `.pkg.tar.zst`、独立清单 `ARCH-SHA256SUMS.txt` 和已启用的签名文件。标签构建已上传完整附件时，正式发布事件跳过重复构建。
- **macOS Homebrew Tap（`.github/workflows/homebrew-tap.yml`）**：
  - 仅在 GitHub Release **正式发布（`published`）** 或手动 `workflow_dispatch` 时运行，确保 Cask 下载地址不会指向尚未公开的草稿 Release
  - 配置仓库 Secret `HOMEBREW_TAP_TOKEN`（对 `CRACKRAMMER/homebrew-tap` 具备 `Contents: Read and write` 的 Fine-grained PAT）时，自动下载 Release 的 `SHA256SUMS.txt`，识别带版本号的 `prismray-v<VERSION>-macos-arm64-{full,lite}.dmg`（兼容旧版无版本号文件名），调用 `scripts/update_homebrew_cask.py` 更新 `Casks/prismray.rb`（Full）与 `Casks/prismray-lite.rb`（Lite）并推送至 `CRACKRAMMER/homebrew-tap`（可通过变量 `HOMEBREW_TAP_REPO` 覆盖目标仓库）
  - 未配置 `HOMEBREW_TAP_TOKEN` 时跳过，不阻断社区 Fork 构建
- **推送 `v*` 标签（例如 `v2.1.0`）**：校验 tag 与所有清单版本严格一致，全部任务通过后自动创建或更新 **draft + prerelease**，附带所有平台带版本号的独立安装包与 `SHA256SUMS.txt`（绝不覆盖已公开发布的 Release）。

## 版本一致性要求

`scripts/release.py`（`RELEASE_VALIDATE_ONLY=1`）强校验 `v<VERSION>` 与以下所有文件中的版本一致：

1. `Cargo.toml`（`[workspace.package].version`）
2. `frontend/package.json`（`"version"`）
3. `frontend/package-lock.json`（根 `"version"` 与 `packages[""]["version"]`）
4. `frontend/src-tauri/tauri.conf.json`（`"version"`）
5. `frontend/src-tauri/Cargo.toml`（`[package].version`，需同时更新根 `Cargo.lock` 与 `frontend/src-tauri/Cargo.lock` 并通过 `cargo check --locked`）
6. `packaging/arch/{prismray,prismray-server}/PKGBUILD`（`pkgver`，预发布版本号中的连字符替换为点）

两份 Cargo 锁文件都包含本地 `prismray-core`。根锁文件另含 `prismray-server`，Tauri 锁文件另含 `prismray`。预检会逐项核对这四个条目。仅执行预检可在仓库根目录运行以下命令，示例采用当前已发布版本。

```sh
GITHUB_REF_NAME=v2.1.0 GITHUB_SHA=$(git rev-parse HEAD) RELEASE_VALIDATE_ONLY=1 python3 scripts/release.py
```

生成草稿后先下载待测文件和对应清单。桌面端、无桌面端和 Android 共 15 个安装包使用 `SHA256SUMS.txt`。两个 Arch 软件包使用 `ARCH-SHA256SUMS.txt`。在同一目录运行对应命令，确认每个待测文件均显示 `OK`。随后在目标真机上测试，再从 GitHub Releases 页面发布。

```sh
sha256sum -c --ignore-missing SHA256SUMS.txt
sha256sum -c --ignore-missing ARCH-SHA256SUMS.txt
```

## 本地打包与 Android 正式签名

不触发 GitHub Actions 时，可直接在 Linux 开发机运行本地统一打包脚本，产物默认输出至已忽略的 `releases/` 目录并生成 `SHA256SUMS.txt`：

```sh
# 打包 Linux Full AppImage + Headless (x64/arm64) + Android arm64 APK
python3 scripts/build_local_release.py

# 仅打包指定目标
python3 scripts/build_local_release.py --targets linux-appimage,android
```

### Android Release 签名配置

- **本地构建**：在被 `.gitignore` 忽略的 `keystore/keystore.properties` 中提供 `storeFile`、`storePassword`、`keyAlias`、`keyPassword`（或通过环境变量 `PRISMRAY_ANDROID_KEYSTORE_PATH` / `PRISMRAY_ANDROID_KEYSTORE_PASSWORD` / `PRISMRAY_ANDROID_KEY_ALIAS` / `PRISMRAY_ANDROID_KEY_PASSWORD`），`build_local_release.py` 会自动构建经 R8 混淆与签名的正式 Release APK；未配置密钥时回退为 Debug APK 以便开发调试。
- **GitHub Actions**：在仓库 Secrets 配置 `ANDROID_KEYSTORE_BASE64`、`ANDROID_KEYSTORE_PASSWORD`、`ANDROID_KEY_ALIAS` 与 `ANDROID_KEY_PASSWORD` 即可在 CI 中自动产出正式签名 Release APK。缺少签名配置时使用调试包。CI 校验 Gradle 元数据、所需原生库和 APK 签名，发布说明按本次构建归档记录的类型生成。归档内的 `prismray-android-arm64.variant` 仅供发布任务读取。
