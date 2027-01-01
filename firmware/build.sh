#!/bin/sh
# Builds the bootloader and the signed app for the board.
#   firmware/build.sh                      development build, public key, never seals
#   ALARM=off firmware/build.sh            the same with the chip's alarm off, for the first start of a new board
#   CHANNEL=required firmware/build.sh     the same, and the SE050 refuses unencrypted commands from then on (permanent)
#   firmware/build.sh release <keyfile> <slh keyfile>    customer build, your keys, seals the chip
#   firmware/build.sh check <file>         does this released .cvf or factory file match the source?
# SRC=<dir holding mbedtls, secp256k1, libsodium> (scripts/get-libs.sh fills build/src)
set -e; export LC_ALL=C   # the same file order on every computer, so the same bytes
[ "$1" != check ] || { [ -f "$2" ] || { echo "Which file? firmware/build.sh check <.cvf or factory file>"; exit 1; }; FILE="$(realpath "$2")"; }
cd "$(dirname "$0")/.."; S="${SRC:-$PWD/build/src}"; N=$S/libsodium/src/libsodium
[ -d "$S/mbedtls" ] || { echo "Run scripts/get-libs.sh first"; exit 1; }
MODE="${1:-dev}"
# Another compiler can make other bytes, and then nobody can compare them.
LLVM=18.1.3
for t in clang ld.lld llvm-objcopy; do
  "$t" --version | grep -Eq "(clang|LLD|LLVM) (version )?$LLVM( |\$)" && continue
  echo "$t is not version $LLVM, which released firmware is built with (Ubuntu 24.04: apt install clang lld llvm)."
  [ "$MODE" = dev ] || exit 1
done
scripts/get-libs.sh verify "$S"
O="$PWD/build/fw-$MODE"; rm -rf "$O"; mkdir -p "$O/a" "$O/b"
V="$(sed -n 's/.*_\(MAJOR\|MINOR\|PATCH\) \([0-9]*\)U/\2/p' core/app/include/cv_version.h | paste -sd.)"
# Firmware before 1.4 cannot read the wallet record of 1.4, so there is no way back below it.
FLOOR="${FLOOR:-1.4.0}"
(cd app && go build -o "$O/sign" ./cmd/azael-sign)
KIND="$MODE"
# The key itself, whatever the file around it looks like. Compiled, because that is what gets used.
keyhex() { clang --target=thumbv8m.main-none-eabi -ffreestanding -fdata-sections -w -c "$1" -o "$O/key.o" && llvm-objcopy -O binary --wildcard --only-section='.rodata*' "$O/key.o" "$O/key.raw" && od -An -v -tx1 "$O/key.raw" | tr -d ' \n'; rm -f "$O/key.o" "$O/key.raw"; }
other() { a="$(keyhex "$1")"; b="$(keyhex "$2")"; [ ${#a} -ge 64 ] && [ ${#b} -ge 64 ] || { echo "Cannot read the key in $2"; exit 1; }; case "$b" in *"$a"*) return 1;; esac; }
if [ "$MODE" = check ]; then if "$O/sign" check dev dev "$FILE" >/dev/null 2>&1; then KIND=dev; else KIND=release; fi; fi
if [ "$KIND" = release ]; then
  if [ "$MODE" = check ]; then
    [ -f "${PUB:=firmware/keys/release_key.c}" ] && [ -f "${PUB_SLH:=firmware/keys/release_slh_key.c}" ] && [ -f "${GENUINE:=firmware/keys/genuine_key.c}" ] && [ -f "${GENUINE_SLH:=firmware/keys/genuine_slh_key.c}" ] || { echo "Cannot check: the maker's public keys are not in firmware/keys."; exit 1; }
  fi
  [ -n "$2" ] && [ -f "${PUB:=firmware/keys/release_key.c}" ] || { echo "Make your key first:  azael-sign keygen <private file> firmware/keys/release_key.c"; exit 1; }
  [ "$MODE" = check ] || [ -n "$3" ] && [ -f "${PUB_SLH:=firmware/keys/release_slh_key.c}" ] || { echo "Make your quantum-safe key first:  azael-sign keygen-slh <private file> firmware/keys/release_slh_key.c"; exit 1; }
  "$O/sign" devkey-slh "$O/devs.c"; other "$O/devs.c" "$PUB_SLH" || { echo "That is the public development key"; exit 1; }
  "$O/sign" devkey "$O/dev.c"; other "$O/dev.c" "$PUB" || { echo "That is the public development key"; exit 1; }
  [ -f "${GENUINE:=firmware/keys/genuine_key.c}" ] || { echo "Make the certificate key first:  azael-sign genuine-key <private file> firmware/keys/genuine_key.c app/internal/genuine/maker.pub"; exit 1; }
  [ -f "${GENUINE_SLH:=firmware/keys/genuine_slh_key.c}" ] || { echo "Make the quantum-safe certificate key first:  azael-sign genuine-key-slh <private file> firmware/keys/genuine_slh_key.c app/internal/genuine/maker-slh.pub"; exit 1; }
  "$O/sign" devgenuine-slh "$O/devgs.c"; other "$O/devgs.c" "$GENUINE_SLH" || { echo "That is the public development certificate key"; exit 1; }
  "$O/sign" devgenuine "$O/devg.c"; other "$O/devg.c" "$GENUINE" || { echo "That is the public development certificate key"; exit 1; }
  KEY="$PUB"; KEY_SLH="$PUB_SLH"; PRIV="$2"; PRIV_SLH="$3"; REL=-DCV_RELEASE
else
  "$O/sign" devkey "$O/dev_key.c"; KEY="$O/dev_key.c"; KEY_SLH="$O/dev_slh_key.c"; "$O/sign" devkey-slh "$KEY_SLH"; PRIV=dev; PRIV_SLH=dev; REL=; GENUINE="$O/dev_genuine.c"; "$O/sign" devgenuine "$GENUINE"; GENUINE_SLH="$O/dev_genuine_slh.c"; "$O/sign" devgenuine-slh "$GENUINE_SLH"
fi
[ "${ALARM:-on}" = on ] || { [ "$KIND" != release ] || { echo "A customer build always has the alarm"; exit 1; }; REL=-DCV_ALARM_OFF; }
# For good on that board's SE050: try it on a spare one first. A customer build always does it.
[ "${CHANNEL:-}" != required ] || [ "$KIND" = release ] || REL="$REL -DCV_CHANNEL_REQUIRED"
BASE="--target=thumbv8m.main-none-eabi -mcpu=cortex-m33 -mfloat-abi=soft -mthumb -Os -g -std=gnu11 -ffreestanding -nostdlibinc -fno-builtin-memcpy -ffunction-sections -fdata-sections -fno-common -DNDEBUG -DSTM32U585xx $REL"
OWN="-Wall -Wextra -Werror -Wshadow -fstack-protector-strong"
DEF="-DCV_USE_TREZOR_CRYPTO=1 -DCV_USE_SECP256K1=1 -DCV_USE_LIBSODIUM=1 -DUSE_KECCAK=1 -DUSE_BIP39_CACHE=0 -DCV_PIN_PBKDF2_ITERS=20000U -DCV_POOL_SIZE=12288U -DMBEDTLS_CONFIG_FILE=\"cv_mbedtls.h\" -DT1oI2C -DT1oI2C_UM11225 -DWITH_PLATFORM_SCP03 -Dsodium_misuse=abort"
INC="-Ifirmware/inc -Ifirmware/port -isystem core/libc/include -isystem third_party/cmsis -isystem third_party/tinyusb/src -isystem third_party/se05x/apdu -isystem third_party/se05x/apdu/scp03 -isystem third_party/se05x/t1oi2c -isystem $S/mbedtls/include -isystem $S/secp256k1/include -isystem $N/include -isystem $N/include/sodium -isystem $S/slhdsa-c -isystem $S/mlkem-native/mlkem"
for c in app crypto storage coins state_machine wire_protocol ui_flow trezor_crypto; do INC="$INC -Icore/$c/include"; done; INC="$INC -Icore/app"
cc() { d=$1; f=$2; shift 2; clang $BASE $DEF $INC "$@" -c "$f" -o "$O/$d/$(basename "$f" .c).o"; }
sod() { cc "$1" "$N/$2.c" -w -DCONFIGURED=1 -DSODIUM_STATIC -include stdlib.h -I"$N/include/sodium"; }

for d in a b; do
  X=; [ $d = b ] && X=-DCV_BOOT
  for f in firmware/drv/*.c "$KEY" "$KEY_SLH"; do cc $d "$f" $OWN $X; done
  for f in tusb common/tusb_fifo device/usbd class/hid/hid_device portable/synopsys/dwc2/dcd_dwc2 portable/synopsys/dwc2/dwc2_common; do cc $d third_party/tinyusb/src/$f.c -w; done
  cc $d core/app/cv_gfx.c $OWN; cc $d core/libc/cv_libc.c -w; cc $d core/libc/cv_sodium_shim.c -w; cc $d core/wire_protocol/cv_wire_proto.c $OWN
  for f in sha256 platform_util; do cc $d "$S/mbedtls/library/$f.c" -w -I"$S/mbedtls/library"; done
  for f in slh_dsa slh_sha2 sha2_256; do cc $d "$S/slhdsa-c/$f.c" -w; done
  for f in crypto_core/ed25519/ref10/ed25519_ref10 crypto_sign/ed25519/ref10/open crypto_sign/ed25519/ref10/sign crypto_hash/sha512/cp/hash_sha512_cp crypto_verify/verify; do sod $d $f; done
done
cc b firmware/boot/main.c $OWN -DCV_BOOT
rm "$O/a/image.o"
cc a "$GENUINE" $OWN; cc a "$GENUINE_SLH" $OWN
SRC="$S" firmware/radio/build.sh "$O/radio"
cc a "$O/radio/radio_image.c" $OWN
for f in firmware/app/*.c firmware/port/*.c core/app/cv_app.c core/app/cv_ble.c core/app/cv_logo.c core/crypto/*.c core/storage/*.c core/coins/*.c core/state_machine/*.c core/ui_flow/*.c; do cc a "$f" $OWN; done
for f in core/trezor_crypto/src/*.c third_party/se05x/apdu/*.c third_party/se05x/apdu/scp03/*.c third_party/se05x/t1oi2c/*.c; do cc a "$f" -w; done
for f in aes cipher cipher_wrap cmac constant_time gcm hkdf md pkcs5 ripemd160 sha512; do cc a "$S/mbedtls/library/$f.c" -w -I"$S/mbedtls/library"; done
cc a "$S/mlkem-native/mlkem/mlkem_native.c" -w -DMLK_CONFIG_FILE='"cv_mlkem.h"'
sod a crypto_sign/ed25519/ref10/keypair
for f in crypto_scalarmult/curve25519/scalarmult_curve25519 crypto_scalarmult/curve25519/ref10/x25519_ref10 crypto_core/ed25519/core_ed25519 crypto_scalarmult/ed25519/ref10/scalarmult_ed25519_ref10; do sod a $f; done
for f in secp256k1 precomputed_ecmult precomputed_ecmult_gen; do
  cc a "$S/secp256k1/src/$f.c" -w -O2 -DUSE_FORCE_WIDEMUL_INT64=1 -DENABLE_MODULE_RECOVERY=1 -DENABLE_MODULE_EXTRAKEYS=1 -DENABLE_MODULE_SCHNORRSIG=1 -DECMULT_WINDOW_SIZE=4 -DCOMB_BLOCKS=11 -DCOMB_TEETH=6; done

ld.lld -L firmware/ld --gc-sections -T boot.ld "$O"/b/*.o -Map "$O/boot.map" -o "$O/boot.elf"
ld.lld -L firmware/ld --gc-sections -T app.ld "$O"/a/*.o -Map "$O/app.map" -o "$O/app.elf"
for x in boot app; do llvm-objcopy -O binary "$O/$x.elf" "$O/$x.bin"; done
if [ "$KIND" = release ]; then CK="$KEY"; CK_SLH="$KEY_SLH"; else CK=dev; CK_SLH=dev; fi
if [ "$MODE" = check ]; then
  exec "$O/sign" compare "$CK" "$CK_SLH" "$FILE" "$O/boot.bin" "$O/app.bin" "$V"
fi
"$O/sign" sign "$PRIV" "$PRIV_SLH" "$O/app.bin" "$V" "$FLOOR" "$O/azael-$V.cvf"
"$O/sign" check "$CK" "$CK_SLH" "$O/azael-$V.cvf"
# First programming of a blank board: bootloader, padding, signed app.
"$O/sign" pack "$O/boot.bin" "$O/azael-$V.cvf" "$O/azael-$V-factory.bin"
llvm-size "$O/boot.elf" "$O/app.elf"; ls -l "$O"/azael-*
