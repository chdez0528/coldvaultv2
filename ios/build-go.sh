#!/bin/sh
# Builds phone-core/cmd/azael-phone for the iPhone or the iOS Simulator. Xcode runs this before it compiles Swift.
set -eu
export PATH="$PATH:/usr/local/go/bin:/opt/homebrew/bin:/usr/local/bin"
command -v go >/dev/null || { echo "error: Go is missing. Get it from https://go.dev/dl, then build again."; exit 1; }
cd "$SRCROOT/../phone-core"
OUT="$BUILT_PRODUCTS_DIR/go"
MIN="$IPHONEOS_DEPLOYMENT_TARGET"
SYSROOT="$SDKROOT"
CLANG="$(xcrun --sdk "$PLATFORM_NAME" --find clang)"
case "$PLATFORM_NAME" in
  iphoneos) END="" ;;
  iphonesimulator) END="-simulator" ;;
  *) echo "error: $PLATFORM_NAME is not supported"; exit 1 ;;
esac
unset SDKROOT IPHONEOS_DEPLOYMENT_TARGET # Go's own tools run on the Mac
mkdir -p "$OUT"
set --
for A in $ARCHS; do
  case "$A" in arm64) G=arm64 ;; x86_64) G=amd64 ;; *) echo "error: $A is not supported"; exit 1 ;; esac
  F="-target $A-apple-ios$MIN$END -isysroot $SYSROOT"
  GOOS=ios GOARCH=$G CGO_ENABLED=1 CC="$CLANG" CGO_CFLAGS="$F -O2" CGO_LDFLAGS="$F" \
    go build -buildmode=c-archive -trimpath -ldflags "-s -w" -o "$OUT/$A/libazael.a" ./cmd/azael-phone
  cp "$OUT/$A/libazael.h" "$OUT/libazael.h.new"
  set -- "$@" "$OUT/$A/libazael.a"
done
xcrun lipo -create "$@" -output "$OUT/libazael.a"
# Unchanged, so that Swift is not compiled again for nothing
cmp -s "$OUT/libazael.h.new" "$OUT/libazael.h" || cp "$OUT/libazael.h.new" "$OUT/libazael.h"
rm "$OUT/libazael.h.new"
