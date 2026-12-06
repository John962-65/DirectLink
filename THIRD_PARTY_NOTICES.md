# Third-party notices

## EasyTier 2.6.4

DirectLink bundles the official, unmodified `easytier-core` and `easytier-cli` executables as separate processes. EasyTier is licensed under the GNU Lesser General Public License, version 3 (LGPL-3.0). The LGPL text and its incorporated GNU GPL version 3 accompany the desktop resources. Distributions from this repository pin the archive and executable SHA-256 values for each target. [Corresponding source at v2.6.4](https://github.com/EasyTier/EasyTier/tree/v2.6.4) · [Source archive](https://github.com/EasyTier/EasyTier/archive/refs/tags/v2.6.4.tar.gz) · [Upstream binaries](https://github.com/EasyTier/EasyTier/releases/tag/v2.6.4) · [Pinned hashes](scripts/easytier-lock.json) · [LGPL](apps/desktop/src-tauri/resources/EasyTier-LICENSE.txt) · [GPL](apps/desktop/src-tauri/resources/GPL-3.0.txt)

DirectLink 以独立子进程调用 EasyTier 2.6.4。上方链接提供本版本完整源码、许可证与对应官方发布包。相同版本且接口兼容的可执行文件可放在自选目录，使用 `--sidecar-dir`（CLI）或 `DIRECTLINK_SIDECAR_DIR`（桌面）指定。

## Windows Npcap runtime

The upstream x64 Windows core imports `Packet.dll`. The copy in the upstream archive identifies Npcap and Insecure.Com LLC as its supplier. Public DirectLink installers use a separately installed Npcap runtime in WinPcap API-compatible mode. Npcap has separate terms for redistribution. [Npcap installation and DLL locations](https://npcap.com/guide/npcap-users-guide.html) · [Npcap redistribution](https://npcap.com/oem/)

## External clients and build dependencies

RustDesk, SSH, Microsoft Remote Desktop, VNC and Input Leap are launched from the user's installation. The Rust and frontend dependency versions are recorded in their lockfiles. Each dependency retains its upstream license. [Rust dependency lock](Cargo.lock) · [Frontend dependency lock](apps/desktop/pnpm-lock.yaml)
