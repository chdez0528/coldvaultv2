# Security audit, firmware 1.3.0, 2026-12-31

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
| F9 | Medium | Token approvals one unit below the maximum were not marked unlimited. | Anything from 2^96 units up is "UNLIMITED", in red. |
| F10 | Medium | Signatures were not checked before leaving. A glitched one can reveal the key. | Every Ethereum and Solana signature is verified first. |
| F11 | Medium | Key operations were not blinded against power and timing leaks. | libsecp256k1 is re-randomised for every use. |
| F12 | Medium | Found by fuzzing: an unknown command during an address check, then a bad request, crashed the device into a restart. No secret was exposed. | A refused message can no longer change the request on screen. |
| F14 | High | New in 1.1: a security chip that stopped answering cost the owner PIN tries, and 8 of them erase the wallet. | The chip must answer before a try is counted. The screen says "Chip fault". Tested with a dead chip. |
| F13 | Low | PINs such as 0000 or 1234 were accepted. | Refused when setting a PIN. |
| F15 | High | The firmware did not follow the SE050's session rules after a refused PIN, and the chip model did not check them. | The channel to the chip is started afresh after a refusal. The model now follows AN12413, and a board test covers it. To confirm on a real chip. |

## How it protects

| Attack | What stops it |
|---|---|
| Someone loads their own firmware | The bootloader runs only images signed with your Ed25519 key, and checks code and signature at every start. |
| An old, weaker version is put back | Signed images carry a minimum version. The device refuses anything below it. |
| Power is cut during an update | The old version stays until the new one is complete and checked. Then installing resumes. |
| A stolen device, PIN guessing | 8 tries, counted inside the SE050, with growing waits. Then the wallet is erased. |
| The flash is copied | The seed is AES-256-GCM encrypted under a key that needs the PIN, the SE050 and the ATECC608B. |
| The wires to the SE050 are tapped | SCP03: encrypted and authenticated, keys per device. |
| The computer is infected | Every hash is computed on the device from what the screen showed. Unknown transactions are refused, never signed blind. |
| The debug port or factory loader | Sealing sets RDP level 2, write-protects the bootloader and ignores the BOOT0 button. |
| A false Bitcoin amount or fee | The device reads every previous transaction itself and checks its hash. It works out the change address itself. |
| A fake token with a known name | Only listed contracts get a name and decimals. Others show as unknown. |
| A copied device | The genuine check: a key made inside the SE050 that cannot be read, certified by the maker. |
| Someone in the middle of the Bluetooth link | Keys are committed to before the 6-digit code is shown, so a match cannot be searched for. The person confirms the code on the device and in the app, and neither trusts the other before that. AES-256-GCM with strict counters stops changes and repeats. |
| A hacked Bluetooth chip | It only passes on encrypted packets. It can block the link, but it cannot read or change it, or approve anything. |
| Two devices get the same seed | Seeds mix three independent hardware generators and stop if one fails. |
| Another program on the computer answers in place of the device | A local connection may only be the simulator, which gets test networks only. Certifying a device works by USB only. |
| A library file placed beside the app | The app loads Windows libraries from the system folder only. |

## New in 1.4.0

- The seed is held in memory only encrypted, under a key made for each unlock. The key sits in the main chip's backup registers, which the chip erases on an alarm. It is decrypted into the stack for one key derivation, then wiped.
- Internal alarms: supply voltage, temperature, crypto fault, and the debug port on customer builds. The device locks, restarts and says why. It never erases the wallet. The alarm is armed at the start, or after the next unlock if the last restart was an alarm, so it cannot restart forever.
- The bootloader clears an alarm before it touches memory. The app arms the alarm only if the bootloader has said that it can do this. **Sealing freezes the bootloader, so a unit sealed with an older version works but never gets the alarm.**
- Random waits between the two halves of double checks. The signing key is derived twice and compared. A digest taken when a payment is shown is checked before signing. A certified customer unit that is no longer sealed stops.
- Optional BIP-39 passphrase, typed on the device. The stored record now also holds the words' entropy, under the same encryption. Records from 1.3 still open.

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
| Core tests under ASan and UBSan (`make test`) | 505 checks pass, 40 payments match |
| Fuzzing hostile USB input (`make fuzz`) | 1.1.0: 3.2 million inputs, no failure. 1.3.0, with all 24 coin types: about 165,000 inputs, no failure. 1.4.0: about 544,000 inputs, no failure. Signatures are made only after every page was shown and OK was held |
| Published test phrase on the ARM image | Bitcoin, Ethereum and Solana addresses match. An independent program recovers the right signer. |
| Changed code, header or signature; wrong key; damaged file; downgrade | All refused |
| Power cut at 11 points of an update and 11 of a PIN entry | Always starts, wallet always opens |
| Restoring flash and faking the counter between guesses | No extra tries |
| Secrets in RAM after locking, and on both chips' wires | None |
| Seed in RAM while unlocked and idle | Not found |
| Alarms on the ARM image (modelled) | Locks, restarts, says why, keeps the wallet. A flat battery is not reported as an alarm |
| Passphrase on the ARM image | Same wallet as an independent program gives, same code each time, nothing left in memory |
| A wallet made by 1.3.0, opened by 1.4.0 | Opens with the same addresses |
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
| O5 | Medium | One signing key. Losing it ends updates, and leaking it lets anyone sign. Two-of-three signing would be better. |
| O6 | Medium | The ATECC608B bus is plain, and error answers on the SE050 bus are not authenticated. Someone with a probe can cause a wrong-PIN count or an erase, but learns no secret. |
| O7 | Low | Solana main and test networks look the same in a transaction, so the device shows only "Solana". |
| O8 | Low | Bitcoin, Bluetooth and genuineness are new in 1.1 and need the same outside review as the rest. |
| O9 | Low | Each paired app sends the same identity when it reconnects, so someone nearby could recognise it. The content stays private. |
| O10 | Low | On Base, an extra network fee cannot be known by the device. The app mentions it. |
| O11 | Low | Real servers were not used in payment tests. The answers of about ten were compared with what the app expects. Balances and sending on every network must be tried with small amounts. |
| O12 | By choice | No Shamir shares. |
| O13 | Must do | The alarm has only met a model of the chip. On a real board, check which alarm each number stands for, that no alarm comes in normal use (cold, warm, flat battery, plugging in USB, waking from sleep), and that the registers are erased. The limits are the chip's own, so slower or finer attacks can stay below them. |
| O14 | Medium | The alarm has no power of its own: with the battery out it does not watch. A switch that notices an opened case needs a new board. |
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
