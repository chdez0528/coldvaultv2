# ColdVault for STM32U585

Firmware and companion app for the ColdVault hardware wallet: STM32U585CIU6, NXP SE050C1, Microchip ATECC608B, ST7789 display, nRF52840 radio.

> **Firmware 1.0.0 is complete but has only run on an emulated board.** Test it on real hardware before any real money. See `docs/AUDIT.md`.

| Path | What it is |
|---|---|
| `core/` | The wallet: every screen, setup, restore, PIN vault, signing. Plain C, shared by the simulator and the board. |
| `firmware/boot` | Secure bootloader: checks signatures, installs signed updates over USB. |
| `firmware/app` | Board app: both security chips, storage, factory setup, sealing, sleep. |
| `firmware/drv`, `port` | STM32U585 drivers and the glue for NXP's library. |
| `app/cmd/coldvault` | Companion app for Windows. Balances, receive, send, firmware updates. Never sees words, PIN or keys. |
| `app/cmd/coldvault-simulator` | Runs `core/` compiled to WebAssembly, with a screen and three buttons. |
| `app/cmd/coldvault-sign` | Makes your signing key and signs firmware. |
| `tests/board` | Runs the real images on an emulated board. |
| `docs/` | [Audit](docs/AUDIT.md), [manufacturing](docs/MANUFACTURING.md), [board review](docs/BOARD.md), [pin map](docs/PINMAP.md). |

Networks: Ethereum (ETH, USDC, USDT) and Solana (SOL). Bitcoin is refused until the device can check a full transaction itself. Bluetooth is off.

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

Customer builds: `docs/MANUFACTURING.md`.

## How a wallet is protected

    PIN --PBKDF2--> pin key --> SE050: right PIN? then releases secret S (8 tries, then never)
                            --> ATECC608B: MAC with a key that never leaves it
    pin key + S + MAC --HKDF--> AES-256-GCM key --> encrypted seed in flash

## Rules for this code

- Refuse rather than guess: unfinished features return an error.
- The device computes every hash it signs from data it has shown.
- No RNG, no seed. No secure element, no vault.
- Words and PIN are entered on the device only.

`core/trezor_crypto` is MIT (Trezor). `third_party/cmsis` is Apache-2.0 (Arm, ST), `third_party/tinyusb` is MIT, `third_party/se05x` is Apache-2.0 (NXP). `app/vendor` keeps each library's own license.
