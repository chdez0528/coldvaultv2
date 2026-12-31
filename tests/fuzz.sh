#!/bin/sh
# Fuzzes the host-facing code under ASan and UBSan. LIBS as in run.sh, SECS per run.
set -e
cd "$(dirname "$0")/.."; P="${LIBS:-$PWD/build/libs}"; rm -rf build/fuzz; mkdir -p build/fuzz/c
INC="-Ifirmware/inc"; for c in app crypto storage coins state_machine wire_protocol ui_flow trezor_crypto; do INC="$INC -Icore/$c/include"; done
D="-g -O1 -w -std=gnu11 -DCV_USE_TREZOR_CRYPTO=1 -DCV_USE_SECP256K1=1 -DCV_USE_LIBSODIUM=1 -DUSE_KECCAK=1 -DUSE_BIP39_CACHE=0 -DCV_PIN_PBKDF2_ITERS=100000U"
SAN="-fsanitize=address,undefined -fno-sanitize-recover=undefined"
gcc $D $SAN -fsanitize-coverage=trace-pc $INC -isystem "$P/include" -I"${SRC:-$PWD/build/src}/mlkem-native/mlkem" -c tests/fuzz.c -o build/fuzz/t.o
for f in core/[!tl]*/*.c core/trezor_crypto/src/*.c; do case $f in */cv_app.c|*/cv_ble.c) continue;; esac; echo "$f -o build/fuzz/$(basename "$f" .c).o"; done |
  xargs -P "$(nproc)" -L 1 gcc $D $SAN -fsanitize-coverage=trace-pc $INC -isystem "$P/include" -c
gcc $D -Icore/app/include -DMLK_CONFIG_FILE='"cv_mlkem.h"' -c "${SRC:-$PWD/build/src}/mlkem-native/mlkem/mlkem_native.c" -o build/fuzz/mlkem.o
gcc $D -c tests/fuzz_driver.c -o build/fuzz/driver.o
gcc $SAN build/fuzz/*.o -L"$P/lib" -lsecp256k1 -lsodium -lmbedcrypto -o build/fuzz/fuzz
python3 -I - build/fuzz/c <<'S'
import sys,os
d=sys.argv[1];to='d8da6bf26964af9d7eed9e03e53415d37aa96045'
eth=bytes.fromhex('02f283aa36a705843b9aca008506fc23ac0082520894'+to+'872386f26fc1000080c0')
erc=bytes.fromhex('02f86c0180843b9aca008506fc23ac0082ea6094'+'a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48'+'80b844a9059cbb'+'00'*12+to+'00'*28+'000f4240'+'c0')
sol=bytes([1,0,1,3])+b'\x11'*32+b'\x22'*32+bytes(32)+b'\x33'*32+bytes([1,2,2,0,1,12,2,0,0,0])+(10**9).to_bytes(8,'little')
prev=bytes.fromhex('02000000')+b'\1'+bytes(36)+b'\0'+b'\xff'*4+b'\2'+(10**8).to_bytes(8,'little')+b'\x16\0\x14'+bytes(20)+(5*10**7).to_bytes(8,'little')+b'\x16\0\x14'+bytes(20)+bytes(4)
prev+=bytes(-len(prev)%4)
prev=prev if len(prev)%4==0 and False else bytes.fromhex('02000000')+b'\1'+bytes(36)+b'\2ab'+b'\xff'*4+b'\1'+(10**8).to_bytes(8,'little')+b'\x16\0\x14'+bytes(20)+bytes(4)
assert len(prev)%4==0,len(prev)
btc=b'\1\1'+bytes(32)+bytes(4)+b'\0'+bytes(4)+b'\2'+(6*10**7).to_bytes(8,'little')+b'\0\x16\0\x14'+b'\5'*20+(39990000).to_bytes(8,'little')+b'\1'+bytes(4)
for i,(m,b) in enumerate([*[(m,bytes([len(prev)//4])+prev+btc) for m in (72,77,81,82)],(249,b'\0\2'+bytes(32)),(249,b'\1'+bytes(96+1184)),(248,b'\2\2'+bytes(64+1184)),(1,eth),(1,erc),(2,sol),(0,b'x'*60),(246,b'\0\0\0\2'+bytes.fromhex('058000002c8000003c800000000000000000000000')+eth),(231,b'\1\x10\0\2\0'+bytes.fromhex('038000002c8000003c80000000')),(200,b'\xc0\x1d\0\0\0\x08\0\1\0\0')]): open(f'{d}/s{i}','wb').write(bytes([m])+b)
# one real payment of every other coin
for i,l in enumerate(open('tests/vectors.txt')):
    f=l.split(' ')
    if f[0].isdigit() and int(f[0]) not in (6,10,11): open(f'{d}/v{i}','wb').write(bytes([int(f[0])-1])+bytes.fromhex(f[3]))
S
build/fuzz/fuzz build/fuzz/c "${SECS:-120}"
