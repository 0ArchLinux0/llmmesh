#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
OUT_DIR="${OUT_DIR:-$ROOT_DIR/dist}"
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
APP_NAME="llmmesh.app"
APP_DIR="$OUT_DIR/$APP_NAME"
VERSION="${VERSION:-0.3.0-dev}"
COMMIT="$(git -C "$ROOT_DIR" rev-parse --short HEAD 2>/dev/null || echo "dev")"
DATE="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
LDFLAGS="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}"

mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"

ARCH="${GOARCH:-arm64}"
echo "Building darwin/${ARCH} llmmesh-desktop (CGO_ENABLED=1)..."
(
  cd "$ROOT_DIR/desktop"
  CGO_ENABLED=1 GOOS=darwin GOARCH="$ARCH" go build -trimpath -ldflags "$LDFLAGS" -o "$APP_DIR/Contents/MacOS/llmmesh-desktop" .
)
chmod +x "$APP_DIR/Contents/MacOS/llmmesh-desktop"

cat > "$APP_DIR/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>llmmesh</string>
  <key>CFBundleDisplayName</key>
  <string>llmmesh</string>
  <key>CFBundleIdentifier</key>
  <string>com.llmmesh.desktop</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleExecutable</key>
  <string>llmmesh-desktop</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>LSUIElement</key>
  <true/>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
EOF

echo "Built macOS bundle: $APP_DIR"

if command -v hdiutil >/dev/null 2>&1 && [[ "${CREATE_DMG:-0}" == "1" ]]; then
  DMG_PATH="$OUT_DIR/llmmesh-desktop-${VERSION}-darwin-${ARCH}.dmg"
  hdiutil create -volname "llmmesh" -srcfolder "$APP_DIR" -ov -format UDZO "$DMG_PATH"
  echo "Built DMG: $DMG_PATH"
fi
