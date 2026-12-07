# Nava

<img src="src/Nava.App/Assets/Nava.png" width="88" alt="Nava icon" />

**Your traffic. Your rules.** A desktop proxy client: Windows with per-app routing (WPF/.NET 10), and a native SwiftUI macOS preview with local proxy support.

[Download preview.4 for Windows and macOS](https://github.com/sepehrtft3254/Nava/releases/tag/v1.0.0-preview.4) · [Builds and checks](https://github.com/sepehrtft3254/Nava/actions)

## دانلود و اجرا

بستهٔ ویندوز را کامل Extract کنید، سپس `Nava.exe` را باز کنید. برنامه برای Windows 10/11 نسخهٔ ۶۴ بیتی است و بستهٔ قابل‌حمل به نصب جداگانهٔ .NET نیاز ندارد. فایل exe را به‌تنهایی از پوشه جدا نکنید.

از preview.3 به بعد، بستهٔ ویندوز ساختار زیر را دارد؛ runtime داخل فایل اجرایی بسته‌بندی شده و فقط کتابخانه‌های native مورد نیاز هنگام اجرا در فضای موقت حساب ویندوز استخراج می‌شوند. trimming برای سازگاری WPF غیرفعال است.

```text
Nava.exe
cores/                 # Network engines, Wintun, manifest, core licenses
docs/                  # Getting started, release notes, application/runtime licenses
source/                # Nava source ZIP and exact upstream source archives
```

۱. در **Servers** لینک سرور یا اشتراک خود را وارد کنید.
۲. در **Split tunneling** برنامه‌ها و حالت مسیریابی را انتخاب کنید.
۳. در **Overview** روی Connect بزنید. حالت TUN برای مسیریابی برنامه‌ها نیاز به دسترسی Administrator دارد.
۴. با **Check connection** دسترسی اینترنت از طریق پراکسی را بررسی کنید.

این نسخه پیش‌نمایش است. ۵۳ آزمون هسته، آزمون فشار ۳۲هزار پیام لاگ و آزمون TUN واقعی IPv4 در هر دو حالت Split tunneling و اتصال مجدد پاس شده‌اند. آزمایش TUN با IPv6 فعال و سازگاری با همهٔ سرویس‌دهنده‌ها هنوز تأیید نشده است. لینک یا اشتراک سرور همراه برنامه ارائه نمی‌شود. اطلاعات سرورهای شخصی شما در بستهٔ انتشار نیست.

در preview.4، نمایش لاگ محدود و دسته‌ای است. حالت «فقط برنامه‌های انتخاب‌شده» برای بقیهٔ برنامه‌ها مسیر مستقیم دارد؛ DNS عمومی ویندوز در هر دو حالت Split tunneling از شبکهٔ فعلی استفاده می‌کند و به سلامت پراکسی وابسته نیست. قوانین مقصدی که خودتان اضافه کرده‌اید همچنان بر انتخاب برنامه‌ها اولویت دارند. گزینهٔ DNS سراسری پراکسی فقط در All traffic اعمال می‌شود.

مسیر مستقیم از رابط اینترنت فعلی ویندوز استفاده می‌کند؛ اگر از قبل تونل دیگری فعال باشد، خروجی برنامه‌های خارج از Nava روی همان رابط نگه داشته می‌شود. در ویندوزی که IPv6 غیرفعال است، TUN با IPv4 شروع می‌شود.

## Features

### نسخهٔ مک

فایل `Nava-1.0.0-preview.4-macos-arm64.dmg` برای Apple Silicon و `Nava-1.0.0-preview.4-macos-x64.dmg` برای Intel است. macOS 14 یا جدیدتر لازم است. برنامه را از DMG به Applications بکشید؛ نصب جداگانهٔ .NET لازم نیست. این نسخه امضای Developer ID و notarization اپل ندارد؛ راهنمای [نصب مک](macos/INSTALL-fa.md) را ببینید.

نسخهٔ مک از واردکردن لینک و فایل تنظیمات، پراکسی محلی HTTP/SOCKS5، نمایش میزان ترافیک و Keychain پشتیبانی می‌کند. TUN، مسیریابی جداگانهٔ برنامه‌ها و دریافت اشتراک از URL فعلاً مخصوص نسخهٔ ویندوز هستند. بعد از اتصال مک، پراکسی برنامهٔ مقصد را روی `127.0.0.1:20808` تنظیم کنید.

در preview.4 مک، لاگ‌ها حداکثر ۴۰۰ پیام را به‌صورت دسته‌ای نمایش می‌دهند و قابل خروجی‌گرفتن هستند. شروع اتصال از API هسته تأیید می‌شود؛ لغو اتصال و خروج برنامه تا پاک‌شدن هسته‌ها و فایل‌های موقت صبر می‌کنند. آمارگیری فقط هنگام نمایش Overview فعال است. DNS پراکسی به‌صورت پیش‌فرض روشن است؛ برای جلوگیری از DNS فیلترشده، در برنامهٔ مقصد از HTTP proxy یا SOCKS5 با remote DNS استفاده کنید.

### Windows

- Import share links, JSON configurations, Base64 subscriptions, and HTTPS subscriptions.
- VLESS/Reality, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, and other formats supported by the bundled engines. Unsupported variants are reported on import or validation.
- Route only selected applications, everything except selected applications, or all traffic.
- Domain and IP rules, Discord preset, live download/upload charts, diagnostics, and Windows account encrypted storage.
- Bundled Xray, sing-box, and Wintun; no analytics or automatic connection on launch.

## اگر IP تغییر کرد اما سایتی باز نشد

در ویندوز، Disconnect کنید و در Settings → Routing & DNS گزینهٔ **Proxy DNS by default in All traffic mode** را روشن کنید، سپس دوباره وصل شوید. DNS مستقیم ممکن است برای سایت‌های مسدودشده آدرس داخلی اشتباه برگرداند. کروم را کامل ببندید و باز کنید؛ برای پاک‌کردن کش DNS ویندوز می‌توانید `ipconfig /flushdns` اجرا کنید. تنظیم DNS سراسری در دو حالت Split tunneling اعمال نمی‌شود تا مسیر مستقیم بقیهٔ برنامه‌ها به پراکسی وابسته نشود.

## Build

On Windows with PowerShell and the .NET 10 SDK:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/Prepare-Dependencies.ps1 -Part Cores
powershell -ExecutionPolicy Bypass -File scripts/Build.ps1
```

`Build.ps1` creates a compressed, self-contained Windows x64 executable in a portable ZIP, a clean source ZIP, upstream source archives, and SHA-256 checksums under `dist/`. WPF assemblies are bundled without trimming. The package contains only `Nava.exe` and the `cores/`, `docs/`, and `source/` directories at its root. The script accepts `-DotnetPath` to select a local SDK and `-Version` to change the application and archive version.

To run the existing verification suite:

```powershell
dotnet run --project tests/Nava.Tests/Nava.Tests.csproj -c Release
```

The suite includes configuration validation and local TCP/UDP proxy integration checks. UI review is available with `scripts/Review-Interface.ps1` against a `--demo` instance; demo uses separate settings and a separate instance lock.

The suite also checks actual Windows process routing against a deliberately unavailable proxy, including names and paths with different casing, and cleanup after cancellation or core failure. Run `dotnet run --project tests/Nava.App.Tests/Nava.App.Tests.csproj -c Release` for a real WPF Diagnostics stress test with 32,000 log messages, navigation, clear/export and async exit. These ordinary suites do not change Windows network routes. A separate administrator-only TUN integration test is available via `Nava.Tests.exe --tun-tests <project-root> <report-file>`; it temporarily creates the real adapter and verifies TCP, UDP, direct internet/DNS, proxy failure and disconnect with a local SOCKS fixture.

On macOS with Xcode command line tools, Python 3 and .NET 10 SDK, run `bash scripts/build-macos.sh arm64` (or `x64` on Intel). This downloads pinned engines, builds the self-contained bridge and native interface, validates core configurations, runs the native runtime suite, and creates a DMG under `dist/`. The suite covers 32,000-message log bursts, fragmented UTF-8/redaction, helper pipe pressure and cancellation, actual local TCP/UDP, reconnects, readiness, startup failure, unexpected exit and runtime cleanup. The **Build macOS DMG** GitHub Actions workflow tests both architectures. The release workflow requires macOS artifacts from the same source commit as Windows, verifies checksums and assembles a draft release. The preview uses ad-hoc code signing; it is not Apple notarized.

## License and third-party code

Nava is distributed under GPL-3.0-or-later, without warranty. See [LICENSE](LICENSE) and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). Bundled engines are separate, unmodified upstream programs with their own licenses. Their exact source archives accompany the downloadable distribution. The portable package includes .NET runtime license and third-party notices.
