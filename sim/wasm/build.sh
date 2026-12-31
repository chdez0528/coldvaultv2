#!/bin/sh
# Compiles the device application to WebAssembly. SRC=<dir holding mbedtls, secp256k1, libsodium>
set -e
cd "$(dirname "$0")/../.."; S="${SRC:-$PWD/build/src}"; O=build/wasm; rm -rf $O; mkdir -p $O
N=$S/libsodium/src/libsodium
CF="--target=wasm32 -O2 -ffreestanding -nostdlibinc -Icore/libc/include -std=gnu11 -w -DNDEBUG"
DEF="-DCV_USE_TREZOR_CRYPTO=1 -DCV_USE_SECP256K1=1 -DCV_USE_LIBSODIUM=1 -DUSE_KECCAK=1 -DUSE_BIP39_CACHE=0 -DMBEDTLS_CONFIG_FILE=\"cv_mbedtls.h\""
INC="-Ifirmware/inc -Isim/wasm -isystem $S/mbedtls/include -isystem $S/secp256k1/include -isystem $N/include -isystem $N/include/sodium -isystem $S/mlkem-native/mlkem"
for c in app crypto storage coins state_machine wire_protocol ui_flow trezor_crypto; do INC="$INC -Icore/$c/include"; done
i=0; cc() { i=$((i+1)); clang $CF "$@" -o "$O/$i.o"; }
for f in core/*/*.c core/trezor_crypto/src/*.c sim/wasm/sim.c; do cc $DEF $INC -c "$f"; done
for f in aes cipher cipher_wrap constant_time gcm hkdf md pkcs5 platform_util ripemd160 sha256 sha512; do cc $DEF $INC -I$S/mbedtls/library -c $S/mbedtls/library/$f.c; done
cc $INC -DMLK_CONFIG_FILE='"cv_mlkem.h"' -c $S/mlkem-native/mlkem/mlkem_native.c
for f in secp256k1 precomputed_ecmult precomputed_ecmult_gen; do
  cc -DUSE_FORCE_WIDEMUL_INT64=1 -DENABLE_MODULE_RECOVERY=1 -DENABLE_MODULE_EXTRAKEYS=1 -DENABLE_MODULE_SCHNORRSIG=1 -DECMULT_WINDOW_SIZE=4 -DCOMB_BLOCKS=11 -DCOMB_TEETH=6 -I$S/secp256k1/include -c $S/secp256k1/src/$f.c; done
for f in crypto_core/ed25519/ref10/ed25519_ref10 crypto_sign/ed25519/ref10/keypair crypto_sign/ed25519/ref10/sign crypto_sign/ed25519/ref10/open crypto_hash/sha512/cp/hash_sha512_cp crypto_verify/verify crypto_scalarmult/curve25519/scalarmult_curve25519 crypto_scalarmult/curve25519/ref10/x25519_ref10 crypto_core/ed25519/core_ed25519 crypto_scalarmult/ed25519/ref10/scalarmult_ed25519_ref10; do
  cc -DCONFIGURED=1 -DSODIUM_STATIC -Dsodium_misuse=abort -include stdlib.h -I$N/include/sodium -I$N/include -c $N/$f.c; done
wasm-ld --no-entry --gc-sections --strip-all -z stack-size=131072 --stack-first $O/*.o -o app/internal/simdev/device.wasm
ls -l app/internal/simdev/device.wasm
