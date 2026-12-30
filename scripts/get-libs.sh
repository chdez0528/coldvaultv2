#!/bin/sh
# Builds the pinned host-test libraries into build/libs.
set -e
D="$(cd "$(dirname "$0")/.." && pwd)/build"; P="$D/libs"; mkdir -p "$D/src" "$P"; cd "$D/src"
get() { [ -d "$3" ] || git clone -q --depth 1 --branch "$2" "https://github.com/$1" "$3"; }
get Mbed-TLS/mbedtls v3.6.2 mbedtls
get bitcoin-core/secp256k1 v0.6.0 secp256k1
get jedisct1/libsodium 1.0.20-RELEASE libsodium
(cd mbedtls && git submodule update --init --depth 1 -q && cmake -S . -B b -DENABLE_TESTING=OFF -DENABLE_PROGRAMS=OFF -DCMAKE_INSTALL_PREFIX="$P" && cmake --build b -j8 --target install)
(cd secp256k1 && cmake -S . -B b -DSECP256K1_ENABLE_MODULE_RECOVERY=ON -DSECP256K1_BUILD_TESTS=OFF -DSECP256K1_BUILD_EXHAUSTIVE_TESTS=OFF -DSECP256K1_BUILD_BENCHMARK=OFF -DBUILD_SHARED_LIBS=OFF -DCMAKE_INSTALL_PREFIX="$P" && cmake --build b -j8 --target install)
(cd libsodium && ./configure --prefix="$P" --disable-shared && make -j8 install)
