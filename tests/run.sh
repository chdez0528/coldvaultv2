#!/bin/sh
# Host tests under ASan and UBSan. LIBS=<prefix> overrides build/libs.
set -e
cd "$(dirname "$0")/.."; P="${LIBS:-$PWD/build/libs}"; mkdir -p build
[ -f "$P/include/sodium.h" ] || { echo "Run scripts/get-libs.sh first"; exit 1; }
INC="-Ifirmware/inc"; for c in app crypto storage coins state_machine wire_protocol ui_flow trezor_crypto; do INC="$INC -Icore/$c/include"; done
M="${SRC:-$PWD/build/src}/mlkem-native/mlkem"; INC="$INC -I$M"
DEF="-DCV_USE_TREZOR_CRYPTO=1 -DCV_USE_SECP256K1=1 -DCV_USE_LIBSODIUM=1 -DUSE_KECCAK=1 -DUSE_BIP39_CACHE=0"
SAN="-g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all"
mkdir -p build/obj; rm -f build/obj/*.o
${HOSTCC:-gcc} -std=gnu11 $SAN -Wall -Icore/app/include -DMLK_CONFIG_FILE='"cv_mlkem.h"' -c "$M/mlkem_native.c" -o build/obj/mlkem.o
# one line per file, compiled side by side
{ for f in core/trezor_crypto/src/*.c; do echo "-w $f -o build/obj/tc_$(basename "$f" .c).o"; done
  for f in core/[!tl]*/*.c tests/test_core.c tests/test_vectors.c; do echo "-Wall -Wextra -Werror -Wshadow -Wconversion -isystem $P/include $f -o build/obj/$(basename "$f" .c).o"; done
} | xargs -P "$(nproc)" -L 1 ${HOSTCC:-gcc} -std=gnu11 $SAN $DEF $INC -c
${HOSTCC:-gcc} $SAN build/obj/*.o -L"$P/lib" -lsecp256k1 -lsodium -lmbedcrypto -o build/test_core
./build/test_core
Q="${SRC:-$PWD/build/src}/slhdsa-c"
${HOSTCC:-gcc} -std=gnu11 $SAN -Wall -Wextra -Werror -I"$Q" -I"$M" -Icore/app/include tests/test_pq.c build/obj/mlkem.o "$Q"/slh_dsa.c "$Q"/slh_sha2.c "$Q"/sha2_256.c "$Q"/sha2_512.c -o build/test_pq
./build/test_pq tests/pq-vectors.txt
