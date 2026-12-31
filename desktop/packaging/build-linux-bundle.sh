#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
OUT_DIR="${OUT_DIR:-$ROOT_DIR/dist}"
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
VERSION="${VERSION:-0.3.0-dev}"
ARCH="${GOARCH:-amd64}"
BUNDLE_NAME="llmmesh-desktop-${VERSION}-linux-${ARCH}"
STAGE_DIR="$OUT_DIR/$BUNDLE_NAME"
COMMIT="$(git -C "$ROOT_DIR" rev-parse --short HEAD 2>/dev/null || echo "dev")"
DATE="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
LDFLAGS="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}"

rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR"

echo "Building linux/${ARCH} llmmesh-desktop..."
(
  cd "$ROOT_DIR/desktop"
  CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -ldflags "$LDFLAGS" -o "$STAGE_DIR/llmmesh-desktop" .
)
chmod +x "$STAGE_DIR/llmmesh-desktop"

cat > "$STAGE_DIR/llmmesh-desktop.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=llmmesh
Comment=Zero-proxy local LLM cluster control plane
Exec=llmmesh-desktop
Terminal=false
Categories=Development;System;
EOF

cat > "$STAGE_DIR/install.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
BIN_DIR="${HOME}/.local/bin"
APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
mkdir -p "$BIN_DIR" "$APP_DIR"
install -m 0755 "$SRC_DIR/llmmesh-desktop" "$BIN_DIR/llmmesh-desktop"
sed "s|^Exec=.*|Exec=${BIN_DIR}/llmmesh-desktop|" "$SRC_DIR/llmmesh-desktop.desktop" > "$APP_DIR/llmmesh-desktop.desktop"
echo "Installed llmmesh-desktop to $BIN_DIR/llmmesh-desktop"
EOF
chmod +x "$STAGE_DIR/install.sh"

tar -C "$OUT_DIR" -czf "$OUT_DIR/${BUNDLE_NAME}.tar.gz" "$BUNDLE_NAME"
echo "Built Linux portable bundle: $OUT_DIR/${BUNDLE_NAME}.tar.gz"
