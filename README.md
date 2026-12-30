# ColdVault for STM32U585

Firmware for the ColdVault PCB v1.0: STM32U585CIU6, NXP SE050C1, Microchip ATECC608B, ST7789 display, nRF52840 radio.

> **Not a wallet yet.** The firmware image is a board self-test. It creates no seed and signs nothing. It has compiled but has never run on hardware.

| Path | What it is |
|---|---|
| `firmware/` | Bring-up self-test: display, buttons, RNG, both secure elements, lock level. Radio held off. |
| `core/` | Portable wallet logic, ported and corrected from the ESP32 version. Host-tested, not yet linked into the firmware. |
| `docs/AUDIT.md` | Board and code audit. Read this first. |
| `docs/PINMAP.md` | Pin map traced from the Gerbers. |

## Build

Needs clang, lld and llvm-objcopy.

    make                      # build/coldvault-bringup.bin
    scripts/get-libs.sh       # once, for the tests
    make test                 # host tests under ASan and UBSan

## Flash over USB

Hold SW1, tap SW2, release SW1. Then:

    dfu-util -a 0 -s 0x08000000:leave -D build/coldvault-bringup.bin

## Rules for this code

- Refuse rather than guess: unfinished features return an error.
- The device computes every hash it signs from data it has shown.
- No RNG, no seed. No secure element, no vault.

`core/trezor_crypto` is MIT (Trezor). `third_party/cmsis` is Apache-2.0 (Arm, ST).
