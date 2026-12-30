#!/bin/sh
# Host tests under ASan and UBSan. LIBS=<prefix> overrides build/libs.
set -e
cd "$(dirname "$0")/.."; P="${LIBS:-$PWD/build/libs}"; mkdir -p build
[ -f "$P/include/sodium.h" ] || { echo "Run scripts/get-libs.sh first"; exit 1; }
INC="-Ifirmware/inc"; for c in app crypto storage coins state_machine wire_protocol ui_flow trezor_crypto; do INC="$INC -Icore/$c/include"; done
DEF="-DCV_USE_TREZOR_CRYPTO=1 -DCV_USE_SECP256K1=1 -DCV_USE_LIBSODIUM=1 -DUSE_KECCAK=1 -DUSE_BIP39_CACHE=0"
SAN="-g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all"
mkdir -p build/obj; rm -f build/obj/*.o
for f in core/trezor_crypto/src/*.c; do ${HOSTCC:-gcc} -std=gnu11 -w $SAN $DEF $INC -c "$f" -o "build/obj/tc_$(basename "$f" .c).o"; done
for f in core/[!tl]*/*.c tests/test_core.c; do ${HOSTCC:-gcc} -std=gnu11 -Wall -Wextra -Werror -Wshadow -Wconversion $SAN $DEF $INC -isystem "$P/include" -c "$f" -o "build/obj/$(basename "$f" .c).o"; done
${HOSTCC:-gcc} $SAN build/obj/*.o -L"$P/lib" -lsecp256k1 -lsodium -lmbedcrypto -o build/test_core
./build/test_core
