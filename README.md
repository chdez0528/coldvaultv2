# ColdVault for STM32U585

Hardware wallet for the ColdVault PCB v1.0: STM32U585CIU6, NXP SE050C1, Microchip ATECC608B, ST7789 display, nRF52840 radio.

> **Do not use this with real money.** The wallet runs in the simulator on test networks. The image for the board is still a self-test that has never run on hardware. See `docs/AUDIT.md`.

| Path | What it is |
|---|---|
| `core/` | The wallet: every screen, setup, restore, PIN vault, signing. Plain C, shared by the simulator and the board. |
| `app/cmd/coldvault` | Companion app for Windows. Balances, receive, send. Never sees words, PIN or keys. |
| `app/cmd/coldvault-simulator` | Runs `core/` compiled to WebAssembly, with a screen and three buttons. |
| `firmware/` | Board self-test and STM32U585 drivers. `core/` is not linked in yet. |
| `docs/` | Board and code audit, pin map. |

## Try it

Build both apps, keep them in the same folder, open **ColdVault** and choose **Open the simulator**.

    cd app
    GOOS=windows GOARCH=amd64 go build -ldflags "-H windowsgui" -o ../build/win/ ./cmd/...

Needs Windows 10 or 11 with the WebView2 runtime. Networks: Ethereum (ETH, USDC, USDT) and Solana (SOL). The simulator is limited to Sepolia and Devnet. Bitcoin is off until the device can check a full transaction itself.

## Build and test

    make                              # board self-test, needs clang, lld, llvm-objcopy
    scripts/get-libs.sh               # once: pinned mbedTLS, libsecp256k1, libsodium
    make test                         # C tests under ASan and UBSan
    sim/wasm/build.sh                 # rebuild the simulated device after changing core/
    cd app && go test ./...           # end to end: buttons, screen, signatures (3 minutes)

## Flash the self-test over USB

Hold SW1, tap SW2, release SW1. Then:

    dfu-util -a 0 -s 0x08000000:leave -D build/coldvault-bringup.bin

## Rules for this code

- Refuse rather than guess: unfinished features return an error.
- The device computes every hash it signs from data it has shown.
- No RNG, no seed. No secure element, no vault.
- Words and PIN are entered on the device only.

`core/trezor_crypto` is MIT (Trezor). `third_party/cmsis` is Apache-2.0 (Arm, ST). `app/vendor` keeps each library's own license.
