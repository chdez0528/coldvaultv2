# Security audit, firmware 1.0.0, 2026-12-30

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
| F13 | Low | PINs such as 0000 or 1234 were accepted. | Refused when setting a PIN. |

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
| Two devices get the same seed | Seeds mix three independent hardware generators and stop if one fails. |

## Checked

| Check | Result |
|---|---|
| Core tests under ASan and UBSan (`make test`) | 397 checks pass |
| Fuzzing hostile USB input (`make fuzz`) | 4.4 million inputs, no failure. 19,463 signatures made, each only after every page was shown and OK was held |
| Published test phrase on the ARM image | Ethereum and Solana addresses match. An independent program recovers the right signer. |
| Changed code, header or signature; wrong key; damaged file; downgrade | All refused |
| Power cut at 11 points of an update and 11 of a PIN entry | Always starts, wallet always opens |
| Restoring flash and faking the counter between guesses | No extra tries |
| Secrets in RAM after locking, and on both chips' wires | None |
| Companion app updating the real image over the emulated USB port | Works, same wallet afterwards |

Reference points: [Trezor boot stages](https://docs.trezor.io/trezor-firmware/core/misc/boot.html), [Trezor and Optiga](https://docs.trezor.io/trezor-firmware/core/misc/optiga.html), [Ledger PIN](https://donjon.ledger.com/threat-model/os-pin-security-mechanism/) and [genuineness](https://donjon.ledger.com/threat-model/device-genuineness/).

## Open

| ID | Severity | Item |
|---|---|---|
| O1 | Must do | Bring-up on a real board: clocks, screen direction and pinout, USB, both security chips, sleep current. Use unsealed boards. SE050 policy rules and the ATECC608B lock are the riskiest guesses. |
| O2 | Must do | Outside audit, including glitching and power analysis of the MCU. |
| O3 | High | No proof of genuineness. A fake device cannot be told from a real one by the app. Ledger and Trezor sign a certificate into each chip at the factory. |
| O4 | Medium | The SE050 channel keys sit in MCU flash and rely on RDP level 2. Wrapping them with the STM32's hardware key would help. TrustZone is not used. |
| O5 | Medium | One signing key. Losing it ends updates, and leaking it lets anyone sign. Two-of-three signing would be better. |
| O6 | Medium | The ATECC608B bus is plain, and error answers on the SE050 bus are not authenticated. Someone with a probe can cause a wrong-PIN count or an erase, but learns no secret. |
| O7 | Low | Solana main and test networks look the same in a transaction, so the device shows only "Solana". |
| O8 | Not built | Bitcoin (refused until the device can read the whole transaction), Bluetooth (radio held off), Shamir shares, passphrases. |

## The older ESP32 code (`chdez0528/coldvault`)

| ID | Severity | Finding | Status here |
|---|---|---|---|
| C1 | Critical | **Bitcoin signing can be tricked.** The PC sends the display text and the hash to sign separately. Demonstrated: the screen data read "0.00001000 BTC" while the device signed an unrelated hash chosen by the attacker. | Bitcoin signing refuses. Needs on-device PSBT parsing. |
| C2 | Critical | **"Restore" creates a new random wallet** instead of restoring. Demonstrated. | Fixed: word entry on the device, tested by restoring a wallet on a second simulated unit. |
| C3 | Critical | **Shamir setup creates an ordinary single 12-word seed**, not shares. Demonstrated. | Refused until built. |
| C4 | Critical | **Neither secure element is ever connected.** The setup functions are never called, the SE050 commands are not NXP's, replies are neither verified nor decrypted, and screen, buttons and USB only write log lines. It could not create a wallet on hardware. | Replaced with NXP's own library and a new ATECC608B driver. |
| C5 | High | No ESP-IDF build file enables the crypto back ends. Keccak would silently return zeros. | Missing back ends stop the build. |
| C6 | High | **Bluetooth pairing code can be forged.** The 6-digit code has no commitment step, so a man in the middle can search for a match in under a minute on one PC core (about 46,000 tries per second measured). The firmware's handshake also differs from the app's, so they would not connect. | Radio code removed; radio held off. |
| C7 | High | PIN attempts are counted by the MCU, which trusts unauthenticated counter replies. | Fixed here, see F2. |
| C8 | Medium | A wipe reported success even when the secure element was never wiped. | Fixed. |
| C9 | Medium | The glitch-protection barrier did not force a second memory read. | Fixed. |
| C10 | Medium | The companion app opens on a simulator with made-up balances, and its backup words are not BIP-39. Never write them down as a real backup. | Not carried over. |

The old suite passed 375 of 375 checks with C1 to C4 present, because it tested against mocks and never asked whether the display matched the signature.
