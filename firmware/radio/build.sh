#!/bin/sh
# Builds the Bluetooth chip's program and turns it into a table the main chip carries.
# SRC=<dir holding NimBLE-Arduino and n-able-Arduino>. Usage: firmware/radio/build.sh <out dir>
set -e; export LC_ALL=C   # the same file order on every computer, so the same bytes
cd "$(dirname "$0")/../.."; S="${SRC:-$PWD/build/src}"; O="$1"; rm -rf "$O"; mkdir -p "$O"
B=$S/n-able-Arduino/cores/nRF5; X=$B/nordic/nrfx; N=$S/NimBLE-Arduino/src
F="--target=thumbv7em-none-eabihf -mcpu=cortex-m4 -mfloat-abi=hard -mfpu=fpv4-sp-d16 -mthumb -Os -g -std=gnu17 -ffreestanding -nostdlibinc -fno-builtin-memcpy -ffunction-sections -fdata-sections -fno-common"
D="-DNRF5 -DNRF52_SERIES -DNRF52840_XXAA -DARDUINO_ARCH_NRF5 -DARDUINO=10800 -DF_CPU=64000000 -DNDEBUG -DCV_POOL_SIZE=8192U -include firmware/radio/libc/extra.h
 -DCONFIG_BT_NIMBLE_MAX_CONNECTIONS=1 -DCONFIG_BT_NIMBLE_MAX_BONDS=0 -DCONFIG_BT_NIMBLE_ROLE_CENTRAL_DISABLED -DCONFIG_BT_NIMBLE_ROLE_OBSERVER_DISABLED
 -DMYNEWT_VAL_BLE_LL_RFMGMT_ENABLE_TIME=0 -DMYNEWT_VAL_BLE_SM_LEGACY=0 -DMYNEWT_VAL_BLE_SM_SC=0 -DMYNEWT_VAL_BLE_HS_LOG_LVL=5 -DMYNEWT_VAL_NIMBLE_CPP_LOG_LEVEL=0"
I="-Ifirmware/radio -isystem firmware/radio/libc -isystem core/libc/include -isystem $B/CMSIS/Include -isystem $B/nimble_config -isystem $X -isystem $X/hal -isystem $X/mdk -isystem $X/soc -isystem $X/drivers/include -isystem $B/freertos -isystem $B -isystem $N
 -isystem $N/nimble/porting/nimble/include -isystem $N/nimble/porting/npl/freertos/include -isystem $N/nimble/nimble/include"
i=0; cc() { i=$((i+1)); clang $F $D $I "$@" -o "$O/$i.o"; }
cc -Wall -Wextra -Werror -c firmware/radio/main.c
cc -w -c core/libc/cv_libc.c
cc -w -c firmware/radio/libc/extra.c
cc -w -c firmware/drv/aeabi.c
cc -Wall -Werror -c firmware/radio/startup.c
cc -w -c "$X/mdk/system_nrf52840.c"
for f in heap_4 list queue tasks timers static_tasks port port_nrf52 port_nrf52_systick; do [ ! -f "$B/freertos/$f.c" ] || cc -w -c "$B/freertos/$f.c"; done
for f in $(find "$N/nimble" -name '*.c' | grep -v "esp_port\|/nrf51/\|/mesh/\|tinycrypt\|/console/\|nrf_store\|_cs\|dtm" | sort); do cc -w -Wno-error=implicit-function-declaration -c "$f"; done
ld.lld --gc-sections -T firmware/radio/radio.ld "$O"/*.o -Map "$O/radio.map" -o "$O/radio.elf"
llvm-objcopy -O binary "$O/radio.elf" "$O/radio.bin"
python3 - "$O" <<'P'
import hashlib, sys
o = sys.argv[1]; d = bytearray(open(o + '/radio.bin', 'rb').read()); d += b'\xff' * (-len(d) % 4)
assert d[0x200:0x208] == bytes(8), 'build number is not where it should be'
d[0x200:0x208] = hashlib.sha256(d).digest()[:8]
open(o + '/radio.bin', 'wb').write(d)
with open(o + '/radio_image.c', 'w') as f:
    f.write('/* Made by firmware/radio/build.sh: the program of the Bluetooth chip. */\n#include "cv_radio.h"\nconst uint32_t cv_radio_image[] = {\n')
    w = [int.from_bytes(d[i:i + 4], 'little') for i in range(0, len(d), 4)]
    for i in range(0, len(w), 8): f.write('    ' + ' '.join('0x%08xU,' % x for x in w[i:i + 8]) + '\n')
    f.write('};\nconst uint32_t cv_radio_words = sizeof(cv_radio_image) / 4U;\n')
print('radio program', len(d), 'bytes')
P
