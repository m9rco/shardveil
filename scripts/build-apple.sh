#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APPLE_DIR="$ROOT_DIR/apple"
DERIVED_DATA="$APPLE_DIR/DerivedData"
DIST_DIR="$APPLE_DIR/dist"
CMD="${1:-help}"

if [ -z "${DEVELOPER_DIR:-}" ] && [ "$(xcode-select -p 2>/dev/null || true)" = "/Library/Developer/CommandLineTools" ] && [ -d "/Applications/Xcode.app/Contents/Developer" ]; then
  export DEVELOPER_DIR="/Applications/Xcode.app/Contents/Developer"
fi

ensure_xcodegen() {
  if ! command -v xcodegen >/dev/null 2>&1; then
    echo "ERROR: xcodegen is required (install via 'brew install xcodegen')" >&2
    exit 1
  fi
  (cd "$APPLE_DIR" && xcodegen generate)
}

case "$CMD" in
  generate)
    ensure_xcodegen
    echo "Generated $APPLE_DIR/ShardVeil.xcodeproj"
    ;;

  test)
    (cd "$APPLE_DIR/ShardVeilKit" && swift test)
    ;;

  ios-device)
    ensure_xcodegen
    xcodebuild \
      -project "$APPLE_DIR/ShardVeil.xcodeproj" \
      -scheme ShardVeil-iOS \
      -configuration Release \
      -destination "generic/platform=iOS" \
      -derivedDataPath "$DERIVED_DATA" \
      CODE_SIGNING_ALLOWED=NO \
      CODE_SIGNING_REQUIRED=NO \
      CODE_SIGN_IDENTITY="" \
      build
    echo "Built iOS app: $DERIVED_DATA/Build/Products/Release-iphoneos/ShardVeil.app"
    ;;

  ipa)
    ensure_xcodegen
    xcodebuild \
      -project "$APPLE_DIR/ShardVeil.xcodeproj" \
      -scheme ShardVeil-iOS \
      -configuration Release \
      -destination "generic/platform=iOS" \
      -derivedDataPath "$DERIVED_DATA" \
      CODE_SIGNING_ALLOWED=NO \
      CODE_SIGNING_REQUIRED=NO \
      CODE_SIGN_IDENTITY="" \
      build
    APP_PATH="$DERIVED_DATA/Build/Products/Release-iphoneos/ShardVeil.app"
    mkdir -p "$DIST_DIR"
    STAGE="$(mktemp -d)"
    trap 'rm -rf "$STAGE"' EXIT
    mkdir -p "$STAGE/Payload"
    cp -R "$APP_PATH" "$STAGE/Payload/ShardVeil.app"
    (cd "$STAGE" && zip -qry "$DIST_DIR/ShardVeil-iOS-unsigned.ipa" Payload)
    echo "Packaged unsigned IPA: $DIST_DIR/ShardVeil-iOS-unsigned.ipa"
    ;;

  ios-simulator)
    ensure_xcodegen
    xcodebuild \
      -project "$APPLE_DIR/ShardVeil.xcodeproj" \
      -scheme ShardVeil-iOS \
      -configuration Debug \
      -destination "generic/platform=iOS Simulator" \
      -derivedDataPath "$DERIVED_DATA" \
      CODE_SIGNING_ALLOWED=NO \
      build
    ;;

  macos)
    ensure_xcodegen
    xcodebuild \
      -project "$APPLE_DIR/ShardVeil.xcodeproj" \
      -scheme ShardVeil-macOS \
      -configuration Release \
      -destination "generic/platform=macOS" \
      -derivedDataPath "$DERIVED_DATA" \
      CODE_SIGNING_ALLOWED=NO \
      CODE_SIGNING_REQUIRED=NO \
      CODE_SIGN_IDENTITY="" \
      build
    echo "Built macOS app: $DERIVED_DATA/Build/Products/Release/ShardVeil.app"
    ;;

  macos-zip)
    ensure_xcodegen
    xcodebuild \
      -project "$APPLE_DIR/ShardVeil.xcodeproj" \
      -scheme ShardVeil-macOS \
      -configuration Release \
      -destination "generic/platform=macOS" \
      -derivedDataPath "$DERIVED_DATA" \
      CODE_SIGNING_ALLOWED=NO \
      CODE_SIGNING_REQUIRED=NO \
      CODE_SIGN_IDENTITY="" \
      build
    APP_PATH="$DERIVED_DATA/Build/Products/Release/ShardVeil.app"
    mkdir -p "$DIST_DIR"
    # Ad-hoc sign so macOS users can run cleanly after removing quarantine
    codesign --force --deep --sign - "$APP_PATH" || true
    (cd "$(dirname "$APP_PATH")" && zip -qry "$DIST_DIR/ShardVeil-macOS.zip" "ShardVeil.app")
    echo "Packaged macOS app: $DIST_DIR/ShardVeil-macOS.zip"
    ;;

  install)
    UDID="${2:-}"
    if [ -z "$UDID" ]; then
      echo "Usage: $0 install <DEVICE_UDID>" >&2
      exit 1
    fi
    ensure_xcodegen
    rm -rf "$DERIVED_DATA/Build/Products/Release-iphoneos/ShardVeil.app"
    xcodebuild \
      -project "$APPLE_DIR/ShardVeil.xcodeproj" \
      -scheme ShardVeil-iOS \
      -configuration Release \
      -destination "id=${UDID}" \
      -derivedDataPath "$DERIVED_DATA" \
      -allowProvisioningUpdates \
      build
    xcrun devicectl device install app --device "$UDID" "$DERIVED_DATA/Build/Products/Release-iphoneos/ShardVeil.app"
    ;;

  *)
    cat <<EOF
Usage: $0 <command>
  generate       Generate apple/ShardVeil.xcodeproj via XcodeGen
  test           Run pure-Swift ShardVeilKit unit tests
  ios-device     Unsigned Release build for iOS 17+ (arm64)
  ipa            Build and package ShardVeil-iOS-unsigned.ipa
  ios-simulator  Debug build for iOS Simulator
  macos          Unsigned Release build for macOS 14+ (Universal/native)
  macos-zip      Build, ad-hoc sign, and package ShardVeil-macOS.zip
  install <UDID> Build & install signed iOS app to a connected iPhone/iPad
EOF
    ;;
esac
