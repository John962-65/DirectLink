"""Apply a release tag in the CI checkout and collect native installers and the daemon."""
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile

repo = Path(__file__).resolve().parents[1]


def use_tag_version(tag):
    version = tag.removeprefix("v")
    match = re.fullmatch(r"([0-9]+\.[0-9]+\.[0-9]+)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?", version)
    if not match:
        raise SystemExit("Installer versions require a semantic version tag, e.g. v1.2.3")
    manifest = repo / "Cargo.toml"
    head, section, package = manifest.read_text().partition("[workspace.package]")
    package, count = re.subn(r'^version = "[^"]+"$', f'version = "{version}"', package, count=1, flags=re.M)
    if not section or not count:
        raise SystemExit("Workspace version missing")
    manifest.write_text(head + section + package)
    for path in [repo / "apps/desktop/package.json", repo / "apps/desktop/src-tauri/tauri.conf.json"]:
        data = json.loads(path.read_text(encoding="utf-8"))
        data["version"] = version
        if path.name == "tauri.conf.json" and version != match[1]:
            # WiX ProductVersion is numeric. The app and asset names keep the full tag.
            windows = data["bundle"].setdefault("windows", {})
            windows.setdefault("wix", {})["version"] = match[1]
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    # Keep locked registry dependencies when updating the versions of our own workspace packages.
    subprocess.run(["cargo", "update", "--workspace"], cwd=repo, check=True)


def collect_deb(src, dest):
    version = subprocess.check_output(["dpkg-deb", "--field", src, "Version"], text=True).strip()
    base, separator, metadata = version.partition("+")
    if "-" not in base:
        shutil.copy2(src, dest)
        return
    # Debian orders a tilde before the final release, e.g. 0.1.0~rc.1 < 0.1.0.
    deb_version = base.replace("-", "~", 1) + separator + metadata
    with tempfile.TemporaryDirectory() as directory:
        package = Path(directory) / "package"
        subprocess.run(["dpkg-deb", "--raw-extract", src, package], check=True)
        control = package / "DEBIAN/control"
        text, count = re.subn(r"^Version: .+$", f"Version: {deb_version}", control.read_text(encoding="utf-8"), flags=re.M)
        if count != 1:
            raise SystemExit("Expected one Debian Version field")
        control.write_text(text, encoding="utf-8")
        subprocess.run(["dpkg-deb", "--root-owner-group", "--build", package, dest], check=True)


def collect():
    root = repo / "target"
    build = root / "release"
    dest = root / "release-assets"
    platform_name, bundles = {
        "linux": ("linux", {"deb": "*.deb", "appimage": "*.AppImage"}),
        "darwin": ("macos", {"dmg": "*.dmg"}),
        "win32": ("windows", {"msi": "*.msi", "nsis": "*.exe"}),
    }[sys.platform]
    arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(platform.machine().lower(), platform.machine().lower())
    suffix = ".exe" if sys.platform == "win32" else ""
    assets = [(build / ("directlinkd" + suffix), f"directlinkd-{platform_name}-{arch}{suffix}")]
    for folder, pattern in bundles.items():
        matches = list((build / "bundle" / folder).glob(pattern))
        if len(matches) != 1:
            raise SystemExit(f"Expected one {folder} installer, found {len(matches)}")
        assets.append((matches[0], matches[0].name))
    if sys.platform == "linux":
        assets.append((repo / "LICENSE", "DirectLink-LICENSE.txt"))
        assets.append((repo / "THIRD_PARTY_NOTICES.md", "THIRD_PARTY_NOTICES.md"))
    dest.mkdir(exist_ok=True)
    for src, name in assets:
        if not src.is_file() or not src.stat().st_size:
            raise SystemExit(f"Missing release asset {name}")
        if src.suffix == ".deb":
            collect_deb(src, dest / name)
        else:
            shutil.copy2(src, dest / name)


if __name__ == "__main__":
    if sys.argv[1:] == ["version"]:
        use_tag_version(os.environ["GITHUB_REF_NAME"])
    elif sys.argv[1:] == ["collect"]:
        collect()
    else:
        raise SystemExit("Usage: release-assets.py version|collect")
