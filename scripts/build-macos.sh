#!/bin/bash
set -euo pipefail

arch="${1:-arm64}"
version="${2:-1.0.0-preview.1}"
case "$version" in ''|*[!0-9A-Za-z.+-]*) echo 'Invalid version' >&2; exit 1;; esac
case "$arch" in
  arm64) rid=osx-arm64; goarch=arm64; xray_archive=Xray-macos-arm64-v8a.zip
    sing_hash=89026ec3dc441b8d0c78f2ca80c7d01629e89b389324eec21d1273902ce564f6
    xray_hash=233f0c66681cd0726f81a6b2b6ed6a5710869e312047b522e46ed53035bebd26;;
  x64) rid=osx-x64; goarch=amd64; xray_archive=Xray-macos-64.zip
    sing_hash=9b17083faf6a9641653f2ad40e21397061cff2268b2d6937b36406f37d26dad7
    xray_hash=488963e676e06f5e48547f9dd38116aaca8de4234959b4272ae8f284e658dfd0;;
  *) echo 'Architecture must be arm64 or x64' >&2; exit 1;;
esac
root="$(cd "$(dirname "$0")/.." && pwd)"
stage="$(mktemp -d "${TMPDIR:-/tmp}/nava-build.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
app="$stage/image/Nava.app"
resources="$app/Contents/Resources"
mkdir -p "$app/Contents/MacOS" "$resources/cores" "$root/dist"
download() { curl --fail --location --retry 3 --output "$2" "$1"; }
verify() { printf '%s  %s\n' "$1" "$2" | shasum -a 256 --check; }
sing_archive="sing-box-1.14.8-darwin-$goarch.tar.gz"
download "https://github.com/SagerNet/sing-box/releases/download/v1.14.8/$sing_archive" "$stage/sing.tar.gz"
verify "$sing_hash" "$stage/sing.tar.gz"
tar -xzf "$stage/sing.tar.gz" -C "$stage"
cp "$stage/sing-box-1.14.8-darwin-$goarch/sing-box" "$resources/cores/"
download "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/$xray_archive" "$stage/xray.zip"
mkdir "$stage/xray"
verify "$xray_hash" "$stage/xray.zip"
ditto -xk "$stage/xray.zip" "$stage/xray"
cp "$stage/xray/xray" "$resources/cores/"
chmod +x "$resources/cores/sing-box" "$resources/cores/xray"

dotnet publish "$root/src/Nava.Bridge/Nava.Bridge.csproj" -c Release -r "$rid" --self-contained true \
  -p:PublishSingleFile=false -p:PublishTrimmed=false -o "$resources/bridge"
swiftarch="$arch"; if [ "$arch" = x64 ]; then swiftarch=x86_64; fi
xcrun swiftc -parse-as-library -swift-version 5 -O -target "$swiftarch-apple-macosx14.0" \
  "$root/macos/Nava.swift" -o "$app/Contents/MacOS/Nava" \
  -framework SwiftUI -framework AppKit -framework Security -framework CryptoKit -framework Network
cp "$root/macos/Info.plist" "$app/Contents/Info.plist"
mkdir "$stage/Nava.iconset"
for size in 16 32 128 256 512; do
  sips -z "$size" "$size" "$root/src/Nava.App/Assets/Nava.png" --out "$stage/Nava.iconset/icon_${size}x${size}.png" >/dev/null
  twice=$((size * 2))
  sips -z "$twice" "$twice" "$root/src/Nava.App/Assets/Nava.png" --out "$stage/Nava.iconset/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$stage/Nava.iconset" -o "$resources/Nava.icns"
for file in LICENSE THIRD-PARTY-NOTICES.md README.md RELEASE-NOTES.md; do cp "$root/$file" "$resources/"; done
cp "$root/cores/"*LICENSE*.txt "$resources/cores/"
mkdir -p "$resources/upstream-source"
for spec in 'SagerNet/sing-box v1.14.8 sing-box-v1.14.8.tar.gz' 'XTLS/Xray-core v26.11.9 Xray-core-v26.11.9.tar.gz'; do
  read -r repo tag name <<< "$spec"
  if [ -f "$root/upstream-source/$name" ]; then cp "$root/upstream-source/$name" "$resources/upstream-source/";
  else download "https://github.com/$repo/archive/refs/tags/$tag.tar.gz" "$resources/upstream-source/$name"; fi
done
# Sign native dependencies before recording their runtime integrity hashes.
find "$resources/bridge" -name '*.dylib' -exec codesign --force --sign - {} \;
for file in "$resources/bridge/NavaBridge" "$resources/cores/sing-box" "$resources/cores/xray"; do
  codesign --force --sign - "$file"
done
python3 - "$resources/cores" <<'PY'
import hashlib, json, pathlib, sys
folder = pathlib.Path(sys.argv[1])
entries = [{"file": name, "sha256": hashlib.sha256((folder / name).read_bytes()).hexdigest()}
           for name in ("sing-box", "xray")]
(folder / 'manifest.json').write_text(json.dumps(entries, indent=2))
PY
codesign --force --sign - "$app"
codesign --verify --deep --strict "$app"
bash "$root/scripts/test-macos.sh" "$app"
ln -s /Applications "$stage/image/Applications"
cp "$root/macos/INSTALL-fa.md" "$stage/image/INSTALL-fa.md"
name="Nava-$version-macos-$arch"
hdiutil create -volname Nava -srcfolder "$stage/image" -ov -format UDZO "$root/dist/$name.dmg"
hdiutil verify "$root/dist/$name.dmg"
(cd "$root/dist" && shasum -a 256 "$name.dmg" > "$name.sha256")
echo "DMG ready: $root/dist/$name.dmg"
