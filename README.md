# ColdVault for STM32U585

Firmware and companion app for the ColdVault hardware wallet: STM32U585CIU6, NXP SE050C1, Microchip ATECC608B, ST7789 display, nRF52840 radio.

> **Firmware 1.1.0 is complete but has only run on an emulated board.** Test it on real hardware before any real money. See `docs/AUDIT.md`.

| Path | What it is |
|---|---|
| `core/` | The wallet: every screen, setup, restore, PIN vault, signing. Plain C, shared by the simulator and the board. |
| `firmware/boot` | Secure bootloader: checks signatures, installs signed updates over USB. |
| `firmware/app` | Board app: both security chips, storage, factory setup, sealing, on and off, Bluetooth chip loader. |
| `firmware/radio` | Program of the Bluetooth chip. It only passes on encrypted packets. |
| `firmware/drv`, `port` | STM32U585 drivers and the glue for NXP's library. |
| `app/cmd/coldvault` | Companion app for Windows. Balances, receive, send, firmware updates. Never sees words, PIN or keys. |
| `app/cmd/coldvault-simulator` | Runs `core/` compiled to WebAssembly, with a screen and three buttons. |
| `app/cmd/coldvault-sign` | Makes your keys, signs firmware, certifies devices. |
| `hardware/case` | Case for a 3D printer, with a check that every part fits. |
| `tests/board` | Runs the real images on an emulated board. |
| `docs/` | [Audit](docs/AUDIT.md), [manufacturing](docs/MANUFACTURING.md), [board review](docs/BOARD.md), [pin map](docs/PINMAP.md). |

**Coins:** Bitcoin, Solana, and Ethereum with BNB Smart Chain, Polygon, Arbitrum One, Avalanche C-Chain and Base. 1,120 different tokens (1,619 network and token pairs) are built in, each confirmed by at least two public token lists. Anything unknown is refused or shown as unknown, never signed as something else. Not supported: coins with their own chain, such as XRP, ADA, DOGE, TRX and XMR, and tokens on Solana.

**Bluetooth** is off until it is switched on at the device. The link is encrypted from the main chip to the app, and pairing compares a 6-digit code. Firmware updates need the cable.

## Try it without hardware

Build both apps, keep them in the same folder, open **ColdVault** and choose **Open the simulator**. It uses test networks only.

    cd app
    GOOS=windows GOARCH=amd64 go build -ldflags "-H windowsgui" -o ../build/win/ ./cmd/coldvault ./cmd/coldvault-simulator

Needs Windows 10 or 11 with the WebView2 runtime.

## Build and test

    scripts/get-libs.sh      # once: pinned mbedTLS, libsecp256k1, libsodium
    make                     # development firmware (clang, lld, llvm, go)
    make test                # core tests under ASan and UBSan
    make fuzz                # hostile USB input
    make board-test          # the real images on an emulated board
    sim/wasm/build.sh        # rebuild the simulated device after changing core/
    cd app && go test ./...  # app and simulator, end to end

Board tests take several minutes each: `test_board`, `test_update`, `test_leaks`, `test_radio` and, on a customer build, `test_release`.

Customer builds: `docs/MANUFACTURING.md`.

## How a wallet is protected

    PIN --PBKDF2--> pin key --> SE050: right PIN? then releases secret S (8 tries, then never)
                            --> ATECC608B: MAC with a key that never leaves it
    pin key + S + MAC --HKDF--> AES-256-GCM key --> encrypted seed in flash

PINs have 4 to 50 digits. Passphrases are deliberately not supported.

## What is new in 1.1.0

- Bitcoin, six Ethereum-type networks and 1,120 tokens
- Bluetooth, with its own encryption
- Genuine check: the app can tell a certified device from a copy
- Hold the right button for 2 seconds to switch off or on
- PINs up to 50 digits
- A faulty security chip no longer uses up PIN tries

## Rules for this code

- Refuse rather than guess: unfinished features return an error.
- The device computes every hash it signs from data it has shown.
- No RNG, no seed. No secure element, no vault.
- Words and PIN are entered on the device only.

## License

You may read this code, but not copy, change, build, share or sell it without written permission. It is not open source. See [LICENSE](LICENSE).

Code from other projects keeps its own license: `core/trezor_crypto` is MIT (Trezor). `third_party/cmsis` is Apache-2.0 (Arm, ST), `third_party/tinyusb` is MIT, `third_party/se05x` is Apache-2.0 (NXP). The Bluetooth image is built from NimBLE-Arduino (Apache-2.0), FreeRTOS (MIT) and Nordic files (BSD) taken from n-able-Arduino. None of its LGPL files are compiled in. `app/vendor` keeps each library's own license.
