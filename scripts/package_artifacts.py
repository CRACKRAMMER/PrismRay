# SPDX-License-Identifier: MPL-2.0
"""Collect standalone CI installers without bundling local settings, node data or caches."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shutil
import zipfile

PLATFORMS = {
    "linux-x64": ("x86_64-unknown-linux-gnu", (".deb", ".rpm", ".AppImage")),
    "windows-x64": ("x86_64-pc-windows-msvc", (".exe", ".msi")),
    "macos-arm64": ("aarch64-apple-darwin", (".dmg",)),
    "android-arm64": ("aarch64-linux-android", (".apk",)),
}
SEMVER_RE = re.compile(r'^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?$')
ANDROID_LIBRARIES = ("libfrontend_lib.so", "libsingbox.so", "libxray.so", "libhev-socks5-tunnel.so")


def compute_android_version_code(version: str, local_seq: int | None = None) -> int:
    """Mirror frontend/src-tauri/gen/android/app/build.gradle.kts monotonic versionCode formula."""
    match = SEMVER_RE.fullmatch(version.strip())
    if not match:
        raise ValueError(f'Invalid semver version: {version!r}')
    major, minor, patch = int(match.group(1)), int(match.group(2)), int(match.group(3))
    if local_seq is not None and not (1 <= local_seq <= 998):
        raise ValueError(f'local_seq must be in 1..998, got {local_seq}')
    offset = local_seq if local_seq is not None else 999
    return major * 10_000_000 + minor * 100_000 + patch * 1_000 + offset


def _matches_gradle_output(path: Path, variant: str, version: str, code: int | None) -> bool:
    metadata = path.with_name("output-metadata.json")
    if not metadata.is_file():
        return False
    data = json.loads(metadata.read_text(encoding="utf-8"))
    return (
        data.get("applicationId") == "com.crackrammer.prismray"
        and data.get("variantName", "").lower().endswith(variant)
        and any(
            entry.get("outputFile") == path.name
            and entry.get("versionName") == version
            and entry.get("versionCode") == code
            for entry in data.get("elements", [])
        )
    )


def _verify_android_libraries(path: Path) -> None:
    with zipfile.ZipFile(path) as archive:
        files = {entry.filename for entry in archive.infolist() if entry.file_size > 0}
    for library in ANDROID_LIBRARIES:
        if f"lib/arm64-v8a/{library}" not in files:
            raise ValueError(f"{path.name} lacks the ARM64 library {library}")
    if any(name.endswith("/libprismray.so") for name in files):
        raise ValueError(f"{path.name} includes a legacy control plane library")


def select_android_apk(
    candidates: list[Path], build_type: str = "", version: str = "", code: int | None = None,
) -> Path:
    """Allow only the requested Gradle output, even if an older APK remains on disk."""
    if build_type not in ("", "release", "debug"):
        raise ValueError(f"Unexpected Android build type {build_type!r}")
    for variant in ([build_type] if build_type else ["release", "debug"]):
        for abi in ("universal", "arm64"):
            for path in candidates:
                name = path.name.lower()
                if abi not in name or not name.endswith(f"-{variant}.apk"):
                    continue
                if version:
                    if not _matches_gradle_output(path, variant, version, code):
                        continue
                    _verify_android_libraries(path)
                return path
    raise FileNotFoundError(f"No matching Android ARM64 APK for {build_type or 'release/debug'} {version} ({code})")


def _select_installer(candidates: list[Path], suffix: str) -> Path:
    matching = [p for p in candidates if p.suffix == suffix]
    if not matching:
        raise FileNotFoundError(f"No {suffix} installer found")
    if len(matching) > 1:
        names = ", ".join(p.name for p in matching)
        raise ValueError(f"Ambiguous {suffix} installers found ({len(matching)}): {names}")
    return matching[0]


def package(
    root: Path, platform: str, target: str, variant: str = "", android_build_type: str = "",
) -> list[Path]:
    expected_target, suffixes = PLATFORMS[platform]
    if target != expected_target:
        raise ValueError(f"{platform} requires {expected_target}, got {target}")
    clean_variant = variant.strip().lower()
    if clean_variant not in ("", "lite", "full"):
        raise ValueError(f"Unsupported variant {variant!r} (expected '', 'lite', or 'full')")
    if android_build_type and platform != "android-arm64":
        raise ValueError("Android build type requires the android-arm64 platform")

    output = root / "artifacts"
    output.mkdir(parents=True, exist_ok=True)

    if platform == "android-arm64":
        bundle_dir = (
            root
            / "frontend"
            / "src-tauri"
            / "gen"
            / "android"
            / "app"
            / "build"
            / "outputs"
            / "apk"
        )
        candidates = sorted(p for p in bundle_dir.rglob("*.apk") if p.is_file())
    else:
        bundle_dir = root / "frontend" / "src-tauri" / "target" / target / "release" / "bundle"
        candidates = sorted(p for p in bundle_dir.rglob("*") if p.is_file() and p.suffix in suffixes)

    suffix_tag = f"-{clean_variant}" if clean_variant else ""
    name = f"prismray-{platform}{suffix_tag}"
    exported: list[Path] = []
    for suffix in suffixes:
        if suffix == ".apk":
            version, code = "", None
            if android_build_type:
                version = json.loads((root / "frontend/package.json").read_text(encoding="utf-8"))["version"]
                code = compute_android_version_code(version)
            installer = select_android_apk(candidates, android_build_type, version, code)
        else:
            installer = _select_installer(candidates, suffix)
        destination = output / f"{name}{suffix}"
        shutil.copy2(installer, destination)
        if suffix == ".AppImage":
            destination.chmod(0o755)
        exported.append(destination)
    return exported


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", required=True, choices=PLATFORMS)
    parser.add_argument("--target", required=True)
    parser.add_argument("--variant", default="", choices=("", "lite", "full"))
    parser.add_argument("--android-build-type", default="", choices=("release", "debug"))
    args = parser.parse_args()
    for path in package(Path(__file__).resolve().parents[1], args.platform, args.target, args.variant, args.android_build_type):
        print(path)
