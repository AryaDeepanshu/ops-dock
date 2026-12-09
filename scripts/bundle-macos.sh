#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_NAME="OpsDock"
UNIVERSAL=0
MAKE_ZIP=0
MAKE_DMG=0

for arg in "$@"; do
    case "$arg" in
        --universal) UNIVERSAL=1 ;;
        --zip) MAKE_ZIP=1 ;;
        --dmg) MAKE_DMG=1 ;;
        *)
            echo "Unknown flag: $arg" >&2
            echo "Usage: $0 [--universal] [--zip] [--dmg]" >&2
            exit 1
            ;;
    esac
done

cd "$ROOT_DIR"
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"

VERSION="$(grep '^version =' Cargo.toml | head -1 | cut -d'"' -f2)"
BUNDLE_DIR="$ROOT_DIR/target/release/${APP_NAME}.app"
CONTENTS_DIR="$BUNDLE_DIR/Contents"
MACOS_DIR="$CONTENTS_DIR/MacOS"
RESOURCES_DIR="$CONTENTS_DIR/Resources"

if [ "$UNIVERSAL" -eq 1 ]; then
    cargo build --release --target aarch64-apple-darwin
    cargo build --release --target x86_64-apple-darwin
    BIN_PATH="$ROOT_DIR/target/release/ops-dock-universal"
    lipo -create \
        "$ROOT_DIR/target/aarch64-apple-darwin/release/ops-dock" \
        "$ROOT_DIR/target/x86_64-apple-darwin/release/ops-dock" \
        -output "$BIN_PATH"
    ARCH_TAG="universal"
else
    cargo build --release
    BIN_PATH="$ROOT_DIR/target/release/ops-dock"
    ARCH_RAW="$(uname -m)"
    ARCH_TAG="$ARCH_RAW"
fi

rm -rf "$BUNDLE_DIR"
mkdir -p "$MACOS_DIR" "$RESOURCES_DIR"

cp "$BIN_PATH" "$MACOS_DIR/$APP_NAME"
chmod +x "$MACOS_DIR/$APP_NAME"
cp "$ROOT_DIR/assets/AppIcon.icns" "$RESOURCES_DIR/AppIcon.icns"

cat > "$CONTENTS_DIR/Info.plist" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>OpsDock</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>com.opsdock.app</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>OpsDock</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${VERSION}</string>
    <key>LSMinimumSystemVersion</key>
    <string>12.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
EOF

SIGN_ID="${APPLE_SIGN_IDENTITY:--}"
codesign --force --deep --sign "$SIGN_ID" "$BUNDLE_DIR"
echo "Bundled $BUNDLE_DIR (v${VERSION}, ${ARCH_TAG})"

DIST_DIR="$ROOT_DIR/target/dist"
if [ "$MAKE_ZIP" -eq 1 ] || [ "$MAKE_DMG" -eq 1 ]; then
    mkdir -p "$DIST_DIR"
fi

if [ "$MAKE_ZIP" -eq 1 ]; then
    ZIP_PATH="$DIST_DIR/${APP_NAME}-${VERSION}-macos-${ARCH_TAG}.zip"
    rm -f "$ZIP_PATH" "${ZIP_PATH}.sha256"
    ditto -c -k --keepParent "$BUNDLE_DIR" "$ZIP_PATH"
    (cd "$DIST_DIR" && shasum -a 256 "$(basename "$ZIP_PATH")" > "$(basename "${ZIP_PATH}.sha256")")
    echo "Created $ZIP_PATH"
fi

if [ "$MAKE_DMG" -eq 1 ]; then
    DMG_PATH="$DIST_DIR/${APP_NAME}-${VERSION}-macos-${ARCH_TAG}.dmg"
    STAGE_DIR="$DIST_DIR/dmg-stage"
    rm -rf "$STAGE_DIR" "$DMG_PATH" "${DMG_PATH}.sha256"
    mkdir -p "$STAGE_DIR"
    cp -R "$BUNDLE_DIR" "$STAGE_DIR/"
    ln -s /Applications "$STAGE_DIR/Applications"
    hdiutil create -volname "$APP_NAME" -srcfolder "$STAGE_DIR" -ov -format UDZO "$DMG_PATH" >/dev/null
    rm -rf "$STAGE_DIR"
    (cd "$DIST_DIR" && shasum -a 256 "$(basename "$DMG_PATH")" > "$(basename "${DMG_PATH}.sha256")")
    echo "Created $DMG_PATH"
fi
