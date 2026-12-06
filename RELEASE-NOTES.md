# Nava 1.0.0-preview.1

Initial Windows x64 portable preview and macOS local-proxy preview of Nava.

- Dedicated Nava icon throughout the app, Windows tray, and executable.
- Dark interface, mint/lavender accents, keyboard focus, settings switches, empty states, and clearer connection feedback.
- Server and subscription import, app routing, destination rules, diagnostics, and encrypted local storage.
- Separate live download and upload charts.

## Download

Download `Nava-1.0.0-preview.1-win-x64.zip`, extract the entire archive, and run `Nava.exe`. Windows 10/11 x64 is required. The .NET runtime is included. Server configuration is supplied by the user.

**Preview limitations:** Administrator TUN validation and broad testing against real providers are not complete. The app is not code signed. The existing 40 checks passed on the development system, including local proxy integration; this does not guarantee compatibility with every server or routing environment.

Source is provided in `Nava-Source.zip` and the repository. Exact bundled upstream source archives are attached separately and included under `upstream-source/` inside the portable archive. See `THIRD-PARTY-NOTICES.md` for licenses. `SHA256SUMS.txt` contains download checksums.

## macOS preview

Choose `Nava-1.0.0-preview.1-macos-arm64.dmg` for Apple Silicon or `Nava-1.0.0-preview.1-macos-x64.dmg` for Intel, then drag Nava to Applications. Requires macOS 14 or newer. The native SwiftUI interface supports server-link/file import, Keychain storage, local HTTP/SOCKS5 proxy connections and traffic counters. Configure the destination app's proxy to `127.0.0.1:20808` after connecting.

macOS does not yet support per-app TUN routing or subscription URL downloads. The build verifies the bridge and engine configurations; it does not establish compatibility with every live provider. The app is ad-hoc signed, without Apple Developer ID or notarization. See `macos/INSTALL-fa.md` for installation help.
