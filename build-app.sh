#!/bin/bash
# Builds PanaSetup.app — a double-click launches the server and opens the browser, with NO terminal
# and NO pop-up windows. This is a real native application (Cocoa): it lives in the Dock, and on
# quit (Cmd-Q / Dock → "Quit") the server stops. The Python files live inside the bundle.
#
# Requires Xcode Command Line Tools (clang). Install with: xcode-select --install
#
# Usage:
#   ./build-app.sh            # → <sources>/PanaSetup.app
#   ./build-app.sh /path      # → /path/PanaSetup.app
set -e
SRC="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$SRC}"
APP="$OUT/PanaSetup.app"

mkdir -p "$OUT"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

# --- native Cocoa binary ---
clang -fobjc-arc -framework Cocoa -mmacosx-version-min=10.13 \
  -o "$APP/Contents/MacOS/PanaSetup" "$SRC/panasetup_stub.m"

# --- resources into the bundle (server + UI + icon) ---
cp "$SRC/panasetup.py" "$SRC/index.html" "$APP/Contents/Resources/"
[ -f "$SRC/PanaSetup.icns" ] && cp "$SRC/PanaSetup.icns" "$APP/Contents/Resources/"

# --- Info.plist ---
cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>PanaSetup</string>
  <key>CFBundleDisplayName</key><string>PanaSetup</string>
  <key>CFBundleIdentifier</key><string>com.tinewewo.panasetup</string>
  <key>CFBundleVersion</key><string>1.0</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleExecutable</key><string>PanaSetup</string>
  <key>CFBundleIconFile</key><string>PanaSetup</string>
  <key>LSMinimumSystemVersion</key><string>10.13</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST

xattr -dr com.apple.quarantine "$APP" 2>/dev/null || true
touch "$APP"

echo "✅ Built: $APP"
echo "   Double-click to launch. Quitting the app (Cmd-Q / Dock → \"Quit\") stops the server."
