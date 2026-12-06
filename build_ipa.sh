#!/usr/bin/env bash
set -euo pipefail

if [ -z "${THEOS:-}" ]; then
  echo "ERROR: THEOS environment variable is not set."
  exit 1
fi

# Pick an SDK that retains 32-bit armv7 .tbd symbols
SDK_VER="latest"
for candidate in 9.3 10.3 11.2 12.4 13.7; do
  if [ -d "$THEOS/sdks/iPhoneOS${candidate}.sdk" ]; then
    SDK_VER="$candidate"
    break
  fi
done
echo "==> Using iPhoneOS SDK: $SDK_VER (deployment target 9.0, arch armv7)"

make -C PacketTunnel clean || true
make -C PacketTunnel TARGET="iphone:clang:${SDK_VER}:9.0" ARCHS=armv7

make -C App clean || true
make -C App TARGET="iphone:clang:${SDK_VER}:9.0" ARCHS=armv7

APP_BUNDLE="App/.theos/obj/WireGuard9.app"
APPEX_BUNDLE="PacketTunnel/.theos/obj/PacketTunnel.appex"

if [ ! -d "$APP_BUNDLE" ] || [ ! -d "$APPEX_BUNDLE" ]; then
  echo "ERROR: Build artifacts missing!"
  exit 1
fi

rm -rf build_ipa
mkdir -p build_ipa/Payload
cp -r "$APP_BUNDLE" build_ipa/Payload/WireGuard9.app
mkdir -p build_ipa/Payload/WireGuard9.app/PlugIns
cp -r "$APPEX_BUNDLE" build_ipa/Payload/WireGuard9.app/PlugIns/PacketTunnel.appex

# Sign extension and main app with NetworkExtension + App Group entitlements
LDID_BIN="$(command -v ldid || echo "$THEOS/bin/ldid")"
"$LDID_BIN" -SPacketTunnel/entitlements.plist build_ipa/Payload/WireGuard9.app/PlugIns/PacketTunnel.appex/PacketTunnel
"$LDID_BIN" -SApp/entitlements.plist build_ipa/Payload/WireGuard9.app/WireGuard9

(cd build_ipa && zip -qry ../WireGuard9-iOS9-armv7.ipa Payload)
echo "==> Built WireGuard9-iOS9-armv7.ipa successfully!"
