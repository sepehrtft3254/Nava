# Third-party components

Nava is an independent Windows and macOS client. It is not affiliated with or endorsed by the projects below.

* **sing-box 1.14.8**, copyright nekohasekai and contributors. GNU GPL version 3 or later, with an additional naming restriction. Unmodified official executable. License: `cores/SING-BOX-LICENSE.txt` and `LICENSE.txt`. Exact source: <https://github.com/SagerNet/sing-box/tree/v1.14.8>. Source archive: <https://github.com/SagerNet/sing-box/archive/refs/tags/v1.14.8.tar.gz>.
* **Xray-core 26.11.9**, copyright XTLS contributors. Mozilla Public License 2.0. Unmodified official executable. License: `cores/XRAY-LICENSE.txt`. Exact source: <https://github.com/XTLS/Xray-core/tree/v26.11.9>.
* **Wintun 0.14.1** (Windows only), copyright WireGuard LLC. Official, digitally signed redistributable. The prebuilt DLL is distributed under its accompanying license, `cores/WINTUN-LICENSE.txt`. <https://www.wintun.net/>.
* **.NET 10**, copyright .NET Foundation and contributors. MIT and component licenses; included in self-contained builds. <https://github.com/dotnet/runtime>. See the included .NET third-party notices.

All core release downloads are pinned by SHA-256. Wintun's Authenticode signature is checked when preparing the Windows bundle. macOS builds add local ad-hoc code signatures to the upstream executables, then record their signed hashes. Both runtimes check executable files against `cores/manifest.json`.

The complete Nava source is included with the distribution in `Nava-Source.zip` and can be rebuilt using `scripts/Build.ps1`. Upstream core source and notices must accompany any further distribution as required by their respective licenses. The included source archives are unmodified upstream source; Nava runs the core executables as separate processes.
