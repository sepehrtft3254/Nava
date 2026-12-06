# Nava

<img src="src/Nava.App/Assets/Nava.png" width="88" alt="Nava icon" />

**Your traffic. Your rules.** A desktop proxy client: Windows with per-app routing (WPF/.NET 10), and a native SwiftUI macOS preview with local proxy support.

## دانلود و اجرا

از بخش **Releases** فایل `Nava-1.0.0-preview.1-win-x64.zip` را دانلود و کامل Extract کنید، سپس `Nava.exe` را باز کنید. برنامه برای Windows 10/11 نسخهٔ ۶۴ بیتی است و بستهٔ قابل‌حمل به نصب جداگانهٔ .NET نیاز ندارد. فایل exe را به‌تنهایی از پوشه جدا نکنید.

۱. در **Servers** لینک سرور یا اشتراک خود را وارد کنید.
۲. در **Split tunneling** برنامه‌ها و حالت مسیریابی را انتخاب کنید.
۳. در **Overview** روی Connect بزنید. حالت TUN برای مسیریابی برنامه‌ها نیاز به دسترسی Administrator دارد.
۴. با **Check connection** دسترسی اینترنت از طریق پراکسی را بررسی کنید.

این نسخه پیش‌نمایش است. آزمون نهایی TUN با دسترسی Administrator و اتصال به همهٔ سرویس‌دهنده‌ها هنوز تکمیل نشده است. لینک یا اشتراک سرور همراه برنامه ارائه نمی‌شود. اطلاعات سرورهای شخصی شما در بستهٔ انتشار نیست.

## Features

### نسخهٔ مک

فایل `Nava-1.0.0-preview.1-macos-arm64.dmg` برای Apple Silicon و `Nava-1.0.0-preview.1-macos-x64.dmg` برای Intel است. macOS 14 یا جدیدتر لازم است. برنامه را از DMG به Applications بکشید؛ نصب جداگانهٔ .NET لازم نیست. این نسخه امضای Developer ID و notarization اپل ندارد؛ راهنمای [نصب مک](macos/INSTALL-fa.md) را ببینید.

نسخهٔ مک از واردکردن لینک و فایل تنظیمات، پراکسی محلی HTTP/SOCKS5، نمایش میزان ترافیک و Keychain پشتیبانی می‌کند. TUN، مسیریابی جداگانهٔ برنامه‌ها و دریافت اشتراک از URL فعلاً مخصوص نسخهٔ ویندوز هستند. بعد از اتصال مک، پراکسی برنامهٔ مقصد را روی `127.0.0.1:20808` تنظیم کنید.

### Windows

- Import share links, JSON configurations, Base64 subscriptions, and HTTPS subscriptions.
- VLESS/Reality, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, and other formats supported by the bundled engines. Unsupported variants are reported on import or validation.
- Route only selected applications, everything except selected applications, or all traffic.
- Domain and IP rules, Discord preset, live download/upload charts, diagnostics, and Windows account encrypted storage.
- Bundled Xray, sing-box, and Wintun; no analytics or automatic connection on launch.

## Build

On Windows with PowerShell and the .NET 10 SDK:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/Prepare-Dependencies.ps1 -Part Cores
powershell -ExecutionPolicy Bypass -File scripts/Build.ps1
```

`Build.ps1` creates a self-contained Windows x64 ZIP, a clean source ZIP, upstream source archives, and SHA-256 checksums under `dist/`. The script also accepts `-DotnetPath` to select a local SDK and `-Version` to change the archive version.

To run the existing verification suite:

```powershell
dotnet run --project tests/Nava.Tests/Nava.Tests.csproj -c Release
```

The suite includes configuration validation and local TCP/UDP proxy integration checks. UI review is available with `scripts/Review-Interface.ps1` against a `--demo` instance; demo uses separate settings and a separate instance lock.

On macOS with Xcode command line tools and .NET 10 SDK, run `bash scripts/build-macos.sh arm64` (or `x64` on Intel). This downloads pinned engines, builds the self-contained bridge and native interface, validates core configurations, and creates a DMG under `dist/`. The **Build macOS DMG** GitHub Actions workflow builds both architectures and retains downloadable artifacts. The preview uses ad-hoc code signing; it is not Apple notarized.

## License and third-party code

Nava is distributed under GPL-3.0-or-later, without warranty. See [LICENSE](LICENSE) and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). Bundled engines are separate, unmodified upstream programs with their own licenses. Their exact source archives accompany the downloadable distribution. The portable package includes .NET runtime license and third-party notices.
