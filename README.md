# Azael for STM32U585

Firmware and companion app for the Azael hardware wallet (called ColdVault before): STM32U585CIU6, NXP SE050C1, Microchip ATECC608B, ST7789 display, nRF52840 radio.

> **Firmware 1.4.0 is complete but has only run on an emulated board.** Test it on real hardware before any real money. See `docs/AUDIT.md`.

| Path | What it is |
|---|---|
| `core/` | The wallet: every screen, setup, restore, PIN vault, signing. Plain C, shared by the simulator and the board. |
| `firmware/boot` | Secure bootloader: checks signatures, installs signed updates over USB. |
| `firmware/app` | Board app: both security chips, storage, factory setup, sealing, on and off, Bluetooth chip loader. |
| `firmware/radio` | Program of the Bluetooth chip. It only passes on encrypted packets. |
| `firmware/drv`, `port` | STM32U585 drivers and the glue for NXP's library. |
| `app/cmd/azael` | Companion app for Windows. Balances, receive, send, firmware updates. Never sees words, PIN or keys. |
| `app/cmd/azael-simulator` | Runs `core/` compiled to WebAssembly, with a screen and three buttons. |
| `app/cmd/azael-sign` | Makes your keys, signs firmware, certifies devices. |
| `hardware/case` | Case for a 3D printer, with a check that every part fits. |
| `tests/board` | Runs the real images on an emulated board. |
| `docs/` | [Audit](docs/AUDIT.md), [manufacturing](docs/MANUFACTURING.md), [board review](docs/BOARD.md), [pin map](docs/PINMAP.md). |

**Coins:** Bitcoin, Litecoin, Dogecoin, Bitcoin Cash, Solana, XRP, Stellar, Tron, Cardano, Polkadot, TON, Sui, Cosmos, NEAR, Aptos, Algorand, Hedera, Filecoin, Tezos, Kaspa, public Zcash, and Ethereum with BNB Smart Chain, Polygon, Arbitrum One, Avalanche C-Chain, Base, OP Mainnet, Linea, Gnosis, Sonic, Cronos and HyperEVM. 1,834 tokens on these Ethereum-type networks, Solana and Tron are built in, each confirmed by at least two public token lists. Anything unknown is refused or shown as unknown, never signed as something else.

Limits worth knowing:

- HYPE works on HyperEVM, not on the HyperCore exchange. Zcash is public (t1) only. DOT is on Asset Hub, where it lives now.
- Cardano uses the same derivation as Ledger devices. Other Cardano wallets show another address for the same words unless they offer that choice.
- A Kaspa payment spends one received amount at a time. ADA that arrived together with Cardano tokens cannot be sent.
- Dogecoin, Bitcoin Cash and Zcash balances come from a free server with a daily limit, so they refresh every ten minutes.
- Not supported: Monero, staking, NFTs, and tokens on Cardano, XRP Ledger, Stellar, TON, Sui, Cosmos, NEAR, Aptos, Algorand, Hedera, Polkadot, Filecoin, Tezos and Kaspa.

**Bluetooth** is off until it is switched on at the device. The link is encrypted from the main chip to the app, and pairing compares a 6-digit code, which you confirm on the device and in the app. Firmware updates need the cable.

## Try it without hardware

Build both apps, keep them in the same folder, open **Azael** and choose **Open the simulator**. It uses test networks only: Bitcoin, Ethereum, Solana, Stellar, Aptos and Algorand.

    cd app
    GOOS=windows GOARCH=amd64 go build -ldflags "-H windowsgui" -o ../build/win/Azael.exe ./cmd/azael
    GOOS=windows GOARCH=amd64 go build -ldflags "-H windowsgui" -o "../build/win/Azael Simulator.exe" ./cmd/azael-simulator

Needs Windows 10 or 11 with the WebView2 runtime.

## Build and test

    scripts/get-libs.sh      # once: pinned mbedTLS, libsecp256k1, libsodium, slhdsa-c, mlkem-native
    make                     # development firmware (clang, lld, llvm, go)
    make test                # core tests under ASan and UBSan
    make fuzz                # hostile USB input
    make board-test          # the real images on an emulated board
    sim/wasm/build.sh        # rebuild the simulated device after changing core/
    cd app && go test ./...  # app and simulator, end to end

Board tests take several minutes each: `test_board`, `test_update`, `test_leaks`, `test_hardening`, `test_radio`, `test_coins` and, on a customer build, `test_release`.

Customer builds: `docs/MANUFACTURING.md`.

## Check a released firmware

On Ubuntu 24.04 (in Windows: WSL), with `clang`, `lld` and `llvm` from Ubuntu, `git`, `make`, `cmake`, `python3` and Go. Check out the source of the version you want to check, then:

    scripts/get-libs.sh
    make check FILE=azael-X.Y.Z.cvf     # or a -factory.bin file

`MATCH` means that the file is exactly what this source builds and that the maker signed it. Customer firmware can be checked once the maker's public keys are in `firmware/keys`. The check covers the file, not what is inside a device you hold.

## How a wallet is protected

    PIN --PBKDF2--> pin key --> SE050: right PIN? then releases secret S (8 tries, then never)
                            --> ATECC608B: MAC of (S, pin key) with a key that never leaves it
    pin key + S + MAC --HKDF--> AES-256-GCM key --> encrypted seed, kept in the SE050 behind the PIN

PINs have 8 to 50 digits. Home, Change PIN sets a new one.

While the wallet is open, the seed stays encrypted in memory. Its key sits in registers that the chip erases when its alarm goes off, and it is decrypted only for the moment a key is needed.

A passphrase is optional: Home, Passphrase, typed on the device only. It is the standard BIP-39 passphrase, up to 50 characters. Every spelling opens a different wallet, so the device shows a code by which to recognise the right one. Locking returns to the normal wallet.

## Quantum computers

Firmware updates carry a second, quantum-safe signature (SLH-DSA, FIPS 205) beside the first, and the device wants both. The Bluetooth link mixes in ML-KEM (FIPS 203). The coins themselves are not quantum-safe: their networks have to change first. See `docs/AUDIT.md`.

## What is new in 1.4.0

- The encrypted seed is kept in the SE050, not in the main chip. It is given out only for the right PIN
- The seed stays encrypted in memory while the wallet is open
- The chip's alarm for voltage, temperature and internal faults locks and restarts the device, and the screen says why. The wallet is kept
- Checks that decide something are done twice, a random moment apart. The signing key is worked out twice, and the payment is compared with what was shown
- Optional passphrase
- The PIN can be changed on the device, and new PINs have at least 8 digits
- Quantum-safe signatures beside the old ones on firmware updates and the maker's certificate, and a quantum-safe key exchange on Bluetooth. Apps have to pair again
- 1.4 is the first version meant for a board. It does not open wallets made by 1.3, and there is no way back to 1.3 once it is installed

## What was new in 1.3.0

- 19 more coins with their own network, six more Ethereum-type networks, and tokens on Solana and Tron
- Memo, comment and destination tag fields for the networks that use them
- For these coins the device writes the payment itself from the facts it shows
- `tests/vectors.txt` and `tests/envelopes.txt`: payments checked against each network's own software, see `tests/make-vectors`

## What was new in 1.1.0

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

You may read this code, and build the firmware privately to check that a released version matches it. You may not otherwise copy, change, build, share or sell it without written permission. It is not open source. See [LICENSE](LICENSE).

Code from other projects keeps its own license: `core/trezor_crypto` is MIT (Trezor). `third_party/cmsis` is Apache-2.0 (Arm, ST), `third_party/tinyusb` is MIT, `third_party/se05x` is Apache-2.0 (NXP). The firmware also contains `slhdsa-c` (Apache-2.0, ISC or MIT; written by Markku-Juhani O. Saarinen in 2023-25 and donated to the slhdsa-c project) and `mlkem-native` (Apache-2.0, ISC or MIT). The Bluetooth image is built from NimBLE-Arduino (Apache-2.0), FreeRTOS (MIT) and Nordic files (BSD) taken from n-able-Arduino. None of its LGPL files are compiled in. `app/vendor` keeps each library's own license. The Inter font in the app is under the SIL Open Font License (`app/cmd/azael/ui/fonts`).
