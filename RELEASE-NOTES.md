# Nava 1.0.0-preview.4 — Windows and macOS stability

- Bound log ingestion and display to 400 messages, batch UI notifications, recycle visible rows, and defer scrolling until the Diagnostics page is visible. Repeated errors no longer create nested error dialogs; an unexpected UI failure writes `last-error.txt` and shuts down the network cores.
- Keep shared Windows DNS on the existing network in both split modes, regardless of a previously saved global DNS toggle. Restrict the global proxy DNS option to All traffic mode, retaining encrypted proxy DNS as its default. Proxy DNS remains available for identifiable application queries and explicit destination rules.
- Disable strict routing in split modes so Windows DNS on other interfaces is not globally blocked. Unmatched applications use the direct outbound in Only selected apps mode. Destination rules still take priority.
- Preserve the Windows internet interface used before connecting for direct application traffic, including an existing VPN with split default routes. Use more specific TUN internet routes so Nava can still capture selected applications alongside it.
- Match Windows executable names and paths without case sensitivity. Keep separate name/path rules so selecting both does not accidentally require both to match.
- Use warning-level core logging and verify full startup through the authenticated control API. Skip payload sniffing when there are no domain destination rules, parse statistics with less allocation, stop traffic polling outside the visible Overview page, and enable the progress animation only during an operation.
- Release child cores, listeners and runtime files after failed/cancelled startup or an unexpected core exit. Await cleanup on application exit without blocking the UI.
- Retain the compact portable layout. Detect disabled Windows IPv6 before creating the adapter, retain the IPv4-only retry for adapter configuration errors, and use a fresh adapter name on each connection attempt.

## macOS — Apple Silicon and Intel

- Bound pending and displayed diagnostics to 400 messages, batch publication and use lazy rows. Reassemble partial UTF-8 lines before redacting credentials, UUIDs and private links; support clear and export with queued messages included.
- Confirm complete startup through the authenticated control API. A listening port by itself cannot report a successful connection. Cancel helpers and partial startup, await child termination and runtime cleanup before reconnecting or quitting, and release the remaining session after an unexpected core exit.
- Reuse the local control API session, prevent overlapping traffic samples, and stop polling outside the visible, active Overview page. Core hashing and helper waits run away from the UI thread.
- Keep encrypted proxy DNS enabled by default and preserve an explicit DNS preference. For browser traffic use HTTP proxy or SOCKS5 with remote DNS to avoid filtered client-side DNS answers.
- Stamp the actual release version into the application and both DMGs. Include the complete Nava source, verify pinned engine/source archives and package checksums, and require all release artifacts to come from the same source commit.
- macOS retains local HTTP/SOCKS5 mode. Per-app TUN routing and subscription URL fetching remain Windows features. macOS 14 or newer is required; app signing is ad hoc and Apple notarization is not included.

## Windows verification — preview.4

- 53 core checks passed, including real process name/path routing, local HTTP/SOCKS TCP and UDP, configuration validation, cancellation and unexpected-exit cleanup.
- The WPF Diagnostics page survived 32,000 log messages with 16 UI batches and 400 retained messages; navigation, clear/export and asynchronous shutdown passed.
- The administrator TUN test passed three connect/disconnect cycles on the same runtime (Only selected, Except selected, Only selected). Each verified actual Wintun TCP/UDP routing, direct internet and DNS, direct connectivity with the proxy stopped, and restored internet after disconnect. An existing SSHTunnel upstream remained active during the test.
- Windows IPv6 was disabled on the test machine, so these real adapter tests covered IPv4. IPv6-enabled adapter behavior and broad live-provider compatibility remain unverified.

## Preview.3 — Compact Windows package

- Bundle the self-contained .NET/WPF runtime into a compressed executable, preserving native core files under `cores/`.
- Group getting-started instructions, release notes and licenses under `docs/`; group application and upstream source under `source/`.
- Embed debug symbols and publish only English framework satellite resources; do not trim WPF assemblies.
- Preserve the preview.2 TUN fixes below. Native runtime dependencies are extracted to the Windows account's temporary storage on first launch.

## Preview.2 — Windows TUN hotfix

- Retry with an IPv4-only TUN after Windows rejects the adapter's IPv6 address. Preserve selected-app routing and split DNS. Show the IPv6 limitation in the interface.
- Wait for sing-box to confirm complete startup before reporting connected, so opening the proxy port alone cannot hide a TUN startup failure.
- This hotfix requires verification on the affected Windows installation; automated checks do not enable or reconfigure the system TUN adapter.

## Previous preview

Initial Windows x64 portable preview and macOS local-proxy preview of Nava.

- Dedicated Nava icon throughout the app, Windows tray, and executable.
- Dark interface, mint/lavender accents, keyboard focus, settings switches, empty states, and clearer connection feedback.
- Server and subscription import, app routing, destination rules, diagnostics, and encrypted local storage.
- Separate live download and upload charts.

## Download

Download `Nava-1.0.0-preview.4-win-x64.zip`, extract the entire archive into a new folder, and run `Nava.exe`. Exit the previous version from its system tray menu first. Windows 10/11 x64 is required. The .NET runtime is included. Server configuration is supplied by the user.

**Preview limitations:** The app is not code signed. Automated checks use local proxy fixtures and do not guarantee compatibility with every server or routing environment. IPv6 TUN traffic requires IPv6 to be enabled in Windows.

Source is provided in `source/Nava-Source.zip` inside the portable archive and separately beside the download. Exact bundled upstream source archives are included under `source/upstream-source/`. See `docs/licenses/THIRD-PARTY-NOTICES.md` for licenses. `SHA256SUMS.txt` contains download checksums.

## macOS preview

Choose `Nava-1.0.0-preview.4-macos-arm64.dmg` for Apple Silicon or `Nava-1.0.0-preview.4-macos-x64.dmg` for Intel, then drag Nava to Applications. Requires macOS 14 or newer. The native SwiftUI interface supports server-link/file import, Keychain storage, local HTTP/SOCKS5 proxy connections, bounded diagnostics and traffic counters. Configure the destination app's proxy to `127.0.0.1:20808` after connecting.

macOS does not yet support per-app TUN routing or subscription URL downloads. The build verifies the bridge and engine configurations; it does not establish compatibility with every live provider. The app is ad-hoc signed, without Apple Developer ID or notarization. See `macos/INSTALL-fa.md` for installation help.
