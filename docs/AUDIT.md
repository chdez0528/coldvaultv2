# Security audit, firmware 1.4.0, 2026-12-31

The line-by-line review below is from 1.1.0. Version 1.3.0 adds the coins listed under "New in 1.3.0", and those were tested as described there.

Scope: everything in this repository that runs on the device (`core/`, `firmware/`), the update path in `app/`, and how the libraries are used. Method: line-by-line review, static analysis, tests under sanitizers, coverage-guided fuzzing, and the real ARM images running on an emulated board with models of both security chips.

The auditor also wrote the code. That finds bugs, but it is not independent. Have an outside firm review it before selling.

## Verdict

- **No open critical or high finding in the code as built and tested here.**
- **Not ready for customers' money yet**, for one reason: it has never run on a physical board. The security chips were modelled from their public documents, and a model cannot prove the real chip agrees.

## Found and fixed

| ID | Severity | Finding | Fix |
|---|---|---|---|
| F1 | Critical | The board image had no wallet in it: no secure element session, storage, USB or update path. | Built: `firmware/`. |
| F2 | High | The MCU counted wrong PINs and trusted its own flash. Writing the flash back after each guess gave unlimited tries. | The SE050 holds a secret it releases only for the right PIN, counts tries itself and stops for good after 8. Tested with the flash restored after every guess. |
| F3 | High | A PIN object that can be deleted can be replaced, which buys new tries (the trap Trezor's Optiga notes describe). | Each wallet gets new object numbers. Without the PIN, nobody may delete the PIN object, not even someone controlling the MCU. |
| F4 | High | After too many wrong PINs the screen said "erased" even if the erase had failed. | A failed erase is reported and tried again at the next attempt. The chip must confirm the secret is gone. |
| F5 | High | Every SE050C1 leaves the factory with the same keys, and NXP publishes them. | Factory setup gives every device its own random channel keys. A power cut in the middle recovers. |
| F6 | Medium | PIN digits stayed in RAM after unlocking. | Wiped before the PIN is checked. A test searches all RAM. |
| F7 | Medium | Leaving setup with "back" kept the 24 words in RAM, and the words could stay on screen forever. | Wiped at once, and after 15 minutes without a key press. |
| F8 | Medium | Damaged storage looked like a new device and invited the user to overwrite it. | Shown as "Storage damaged". |
| F9 | Medium | Token approvals one unit below the maximum were not marked unlimited. | Anything from 2^96 units up is "UNLIMITED", in red. From a billion tokens up, the exact amount is shown in red with the same warning. |
| F10 | Medium | Signatures were not checked before leaving. A glitched one can reveal the key. | Every Ethereum and Solana signature is verified first. |
| F11 | Medium | Key operations were not blinded against power and timing leaks. | libsecp256k1 is re-randomised for every use. |
| F12 | Medium | Found by fuzzing: an unknown command during an address check, then a bad request, crashed the device into a restart. No secret was exposed. | A refused message can no longer change the request on screen. |
| F14 | High | New in 1.1: a security chip that stopped answering cost the owner PIN tries, and 8 of them erase the wallet. | The chip must answer before a try is counted. The screen says "Chip fault". Tested with a dead chip. |
| F13 | Low | PINs such as 0000 or 1234 were accepted. | Refused when setting a PIN. |
| F15 | High | The firmware did not follow the SE050's session rules after a refused PIN, and the chip model did not check them. | The channel to the chip is started afresh after a refusal. The model now follows AN12413, and a board test covers it. To confirm on a real chip. |

## How it protects

| Attack | What stops it |
|---|---|
| Someone loads their own firmware | The bootloader runs only images signed with both of your keys, Ed25519 and SLH-DSA, and checks code and signatures at every start. |
| An old, weaker version is put back | Signed images carry a minimum version. The device refuses anything below it. For anything older than what it runs, the update screen and the Windows app say so in red. |
| Power is cut during an update | The old version stays until the new one is complete and checked. Then installing resumes. |
| A stolen device, PIN guessing | 8 tries, counted inside the SE050, with growing waits. Then the wallet is erased. |
| The flash is copied | It holds no copy of the seed, not even an encrypted one. The SE050 keeps that and gives it out only for the right PIN. It is AES-256-GCM encrypted under a key that needs the PIN, the SE050 and the ATECC608B. |
| The wires to the SE050 are tapped | SCP03: encrypted and authenticated, keys per device. A customer build makes the chip refuse everything else during factory setup, and does not seal unless a plain command is really refused. |
| The computer is infected | Every hash is computed on the device from what the screen showed. Unknown transactions are refused, never signed blind. |
| The debug port or factory loader | Sealing sets RDP level 2, write-protects the bootloader, ignores the BOOT0 button and fixes the start address. A chip with swapped flash banks is not sealed. |
| A false Bitcoin amount or fee | The device reads every previous transaction itself and checks its hash. It works out the change address itself. |
| A fake token with a known name | Only listed contracts get a name and decimals. Others show as unknown. |
| A copied device | The genuine check: a key made inside the SE050 that cannot be read, certified by the maker. |
| Someone in the middle of the Bluetooth link | Keys are committed to before the 6-digit code is shown, so a match cannot be searched for. The person confirms the code on the device and in the app, and neither trusts the other before that. AES-256-GCM with strict counters stops changes and repeats. |
| A hacked Bluetooth chip | It only passes on encrypted packets. It can block the link, but it cannot read or change it, or approve anything. |
| Two devices get the same seed | Seeds mix three independent hardware generators and stop if one fails. |
| Another program on the computer answers in place of the device | A local connection may only be the simulator, which gets test networks only. Certifying a device works by USB only. |
| The network's answer to a payment is lost | The app works out the payment's ID itself and writes it down before sending. It then says that the payment may have been sent, and can repeat the same signed one, which pays only once. |
| The app's files are copied | The pairing key in them is locked by Windows (DPAPI), the iPhone's Keychain or the Android Keystore. |
| A library file placed beside the app | The app loads Windows libraries from the system folder only. |

## Quantum computers

A large quantum computer, which does not exist today, would break Ed25519, X25519 and the P-256 and secp256k1 curves. SHA-256 and AES-256 are expected to hold.

| Part | State |
|---|---|
| Firmware updates | Two signatures over the same header: Ed25519 and SLH-DSA-SHA2-128s (FIPS 205, category 1). Both must be good, so breaking one is not enough. Sealing freezes the bootloader, so this has to be in it before a unit is sealed. |
| Genuine check | The maker's certificate is signed twice as well, Ed25519 and SLH-DSA. **Only partly protected:** the device answers with a P-256 key inside the SE050, and that chip has no quantum-safe signature. Changing that needs another chip. |
| Bluetooth | Every connection mixes X25519 with ML-KEM-768 (FIPS 203). Someone who records it today cannot read it later without breaking both. Apps paired before this have to pair again. |
| The coins | Each network has to choose its own new signature. Until then no wallet can protect a coin whose public key is known. |

- The device checks SLH-DSA with `slhdsa-c`, the tool signs with Cloudflare's CIRCL: two independent programs that have to agree. `slhdsa-c` passes NIST's test cases, but its authors still call it work in progress. It only checks public data here, and a mistake in it cannot weaken the Ed25519 check beside it.
- The two checks take about 13 million instructions per start for each pass, two passes, estimated 0.2 seconds in all at 160 MHz. To be measured on a board.
- The Bluetooth exchange uses `mlkem-native` 2.1.0 on the device and Go's own library in the app. At pairing the app also gets a secret, inside the encrypted channel, that every later connection needs. So a copied or computed X25519 key is not enough to pose as either side.
- What remains: someone who can break X25519 within the minute of pairing could pose as the device towards the app, because the code on both screens does not cover the ML-KEM answer. He could not reach the device or approve anything.
- The bootloader takes 56.3 of its 64 KB, with the alarm.
- Room for the coins' future signatures: about 340 KB of the app's place in flash is free, and 512 KB of memory (SRAM3) is not used at all. ML-DSA-44 has 2,420-byte signatures and SLH-DSA-128s 7,856, while one message holds 2,200, so such answers will need parts, as the certificate has now. That can come by update. No format is guessed here before a network has settled it.

## New in 1.4.0

- The encrypted seed moved from the main chip's flash into the SE050: a 128-byte file, readable only in a session opened with the PIN. The SE050 alone cannot decrypt it. It is written once per PIN and read back before the wallet counts as made, so a power cut during setup leaves an empty device. No new way to lose a wallet: without its SE050 a wallet could not be opened before either. A fault of the chip after it accepted the PIN costs no try. While the wallet is open, the main chip still has to work with the seed: this SE050 cannot derive the coins' keys.
- The seed is held in memory only encrypted, under a key made for each unlock. The key sits in the main chip's backup registers, which the chip erases on an alarm. It is decrypted into the stack for one key derivation, then wiped.
- The PIN can be changed on the device. The new PIN gets its own PIN object, secret and encrypted seed in the SE050; saving the vault record switches over in one step, then the old ones are erased. A PIN object itself can never be erased, so every change keeps a few bytes of the chip's 50 KB for good. A wrong current PIN counts as a try and locks the device. PINs have at least 8 digits.
- Internal alarms: supply voltage, temperature, crypto fault, and the debug port on customer builds. The device locks, restarts and says why. It never erases the wallet. The alarm is armed at the start, or after the next unlock if the last restart was an alarm, so it cannot restart forever.
- The bootloader clears an alarm before it touches memory. The app arms the alarm only if the bootloader has said that it can do this. **Sealing freezes the bootloader, so a unit sealed with an older version works but never gets the alarm.**
- Random waits between the two halves of double checks. The signing key is derived twice and compared. A digest taken when a payment is shown is checked before signing. A certified customer unit that is no longer sealed stops.
- Optional BIP-39 passphrase, typed on the device. The stored record now also holds the words' entropy, under the same encryption. Records made by 1.3 are not read any more.

## New in 1.3.0

19 coins with their own network, six more Ethereum-type networks, and tokens on Solana and Tron.

- The computer sends facts such as receiver, amount and fee. The device writes the payment from them, shows them and signs only what it wrote. Litecoin, Dogecoin and Bitcoin Cash follow the Bitcoin path, with previous transactions checked on the device.
- For 40 payments the device's address, payment bytes, signature and screen text match those of each network's own software. The hashes that Zcash and Kaspa sign match too. All 37 finished transactions the app would broadcast were read back by that software, which confirmed their IDs and, where it can, their signatures.
- The ARM image itself signed one payment for each of the 20 new coin types on the emulated board (`tests/board/test_coins.py`), with the same results.
- Some networks charge a fee that no signature covers. The device then says that the network sets the fee (Tron, Polkadot, TON).
- A Zcash or Kaspa signature covers the amounts it spends, so a false fee makes the payment invalid. Kaspa payments use one input for this reason. Cardano's network refuses a payment whose amounts do not add up.

## Checked

| Check | Result |
|---|---|
| Core tests under ASan and UBSan (`make test`) | 668 checks pass, 40 payments match |
| Fuzzing hostile USB input (`make fuzz`) | 1.1.0: 3.2 million inputs, no failure. 1.3.0, with all 24 coin types: about 165,000 inputs, no failure. 1.4.0: about 485,000 inputs, no failure. Signatures are made only after every page was shown and OK was held |
| Published test phrase on the ARM image | Bitcoin, Ethereum and Solana addresses match. An independent program recovers the right signer. |
| Changed code, header or either signature; one signature missing, from another key or from another version; damaged file; downgrade | All refused |
| SLH-DSA against NIST's test cases and ML-KEM against NIST's test cases (`tests/pq-vectors.txt`) | All as NIST says |
| Power cut at 11 points of an update, 11 of a PIN entry and 4 while a wallet is made | Always starts, wallet always opens. A half-made wallet is an empty device, and setup works again |
| Power cut at 17 points of a PIN change on the ARM image | Exactly one of the two PINs opens the wallet, and nothing of the other is left after the next change |
| Restoring flash and faking the counter between guesses | No extra tries |
| Secrets in RAM after locking, and on both chips' wires, the stretched PIN included | None |
| Seed in RAM while unlocked and idle | Not found |
| Alarms on the ARM image (modelled) | Locks, restarts, says why, keeps the wallet. A flat battery is not reported as an alarm |
| Passphrase on the ARM image | Same wallet as an independent program gives, same code each time, nothing left in memory |
| Bitcoin on the ARM image | Both signatures verified by an independent library. Unproven amounts refused. |
| Bluetooth on the ARM image | Pairing, payment, reconnecting and forgetting work. Changed, repeated and man-in-the-middle messages refused. The Bluetooth chip itself was modelled: its program was built but never run. |
| Companion app updating the real image over the emulated USB port | Works, same wallet afterwards |

Reference points: [Trezor boot stages](https://docs.trezor.io/trezor-firmware/core/misc/boot.html), [Trezor and Optiga](https://docs.trezor.io/trezor-firmware/core/misc/optiga.html), [Ledger PIN](https://donjon.ledger.com/threat-model/os-pin-security-mechanism/) and [genuineness](https://donjon.ledger.com/threat-model/device-genuineness/).

## Open

| ID | Severity | Item |
|---|---|---|
| O1 | Must do | Bring-up on a real board: clocks, screen direction and pinout, USB, both security chips, sleep current. Use unsealed boards. SE050 policy rules, the SE050's P-256 key and the ATECC608B lock are the riskiest guesses, then loading the Bluetooth chip and Bluetooth on Windows. |
| O2 | Must do | Outside audit, including glitching and power analysis of the MCU. |
| O3 | Must do | Genuineness is built, but the repository holds a **public development key**. Make your own certificate key before selling, or anyone can certify a fake. |
| O4 | Medium | The SE050 channel keys sit in MCU flash and rely on RDP level 2. Wrapping them with the STM32's hardware key would help. TrustZone is not used. |
| O5 | Medium | Two signing keys, and both are needed. Losing either ends updates. Two-of-three signing would be better against loss. |
| O6 | Medium | The ATECC608B bus is plain, and error answers on the SE050 bus are not authenticated. Someone with a probe can cause a wrong-PIN count or an erase. What the ATECC608B is sent is worked out from the SE050's secret and the PIN together, so the bus shows nothing by which to test a PIN. |
| O7 | Low | Solana main and test networks look the same in a transaction, so the device shows only "Solana". |
| O8 | Low | Bitcoin, Bluetooth and genuineness are new in 1.1 and need the same outside review as the rest. |
| O9 | Low | Each paired app sends the same identity when it reconnects, so someone nearby could recognise it. The content stays private. |
| O10 | Low | On Base, an extra network fee cannot be known by the device. The app mentions it. |
| O11 | Low | Real servers were not used in payment tests. The answers of about ten were compared with what the app expects. Balances and sending on every network must be tried with small amounts. |
| O12 | By choice | No Shamir shares. |
| O16 | Must do | The encrypted seed in the SE050 has only met a model of the chip, written from NXP's documents. They allow it (files up to 32 KB, reading tied to a PIN object, at least 20 million writes), but do not say what a power cut does to a file being written. On a real board: make, erase and restore wallets with the power pulled at random, then check that space is freed. |
| O13 | Must do | The alarm has only met a model of the chip. On a real board, check which alarm each number stands for, that no alarm comes in normal use (cold, warm, flat battery, plugging in USB, waking from sleep), and that the registers are erased. The limits are the chip's own, so slower or finer attacks can stay below them. |
| O14 | Medium | The alarm has no power of its own: with the battery out it does not watch. A switch that notices an opened case needs a new board. |
| O17 | Must do | Making the SE050 refuse plain commands cannot be undone without this device's keys, and it has only met a model of the chip. Try it on a spare board first: `CHANNEL=required firmware/build.sh`, see `docs/MANUFACTURING.md`. |
| O18 | By choice | While the device is unlocked, any program that can reach it may read addresses, and the device's fixed number, without a question on the screen. It can never sign. A question for every connection would stop that and make daily use slower. |
| O15 | Low | The main chip can also erase SRAM2 at every restart, a permanent setting. Not used until tried on a board. |

## The older ESP32 code (`chdez0528/coldvault`)

| ID | Severity | Finding | Status here |
|---|---|---|---|
| C1 | Critical | **Bitcoin signing can be tricked.** The PC sends the display text and the hash to sign separately. Demonstrated: the screen data read "0.00001000 BTC" while the device signed an unrelated hash chosen by the attacker. | Rebuilt in 1.1: the device reads the whole transaction and the previous ones. |
| C2 | Critical | **"Restore" creates a new random wallet** instead of restoring. Demonstrated. | Fixed: word entry on the device, tested by restoring a wallet on a second simulated unit. |
| C3 | Critical | **Shamir setup creates an ordinary single 12-word seed**, not shares. Demonstrated. | Refused until built. |
| C4 | Critical | **Neither secure element is ever connected.** The setup functions are never called, the SE050 commands are not NXP's, replies are neither verified nor decrypted, and screen, buttons and USB only write log lines. It could not create a wallet on hardware. | Replaced with NXP's own library and a new ATECC608B driver. |
| C5 | High | No ESP-IDF build file enables the crypto back ends. Keccak would silently return zeros. | Missing back ends stop the build. |
| C6 | High | **Bluetooth pairing code can be forged.** The 6-digit code has no commitment step, so a man in the middle can search for a match in under a minute on one PC core (about 46,000 tries per second measured). The firmware's handshake also differs from the app's, so they would not connect. | Rebuilt in 1.1 with a commitment step, see above. |
| C7 | High | PIN attempts are counted by the MCU, which trusts unauthenticated counter replies. | Fixed here, see F2. |
| C8 | Medium | A wipe reported success even when the secure element was never wiped. | Fixed. |
| C9 | Medium | The glitch-protection barrier did not force a second memory read. | Fixed. |
| C10 | Medium | The companion app opens on a simulator with made-up balances, and its backup words are not BIP-39. Never write them down as a real backup. | Not carried over. |

The old suite passed 375 of 375 checks with C1 to C4 present, because it tested against mocks and never asked whether the display matched the signature.
