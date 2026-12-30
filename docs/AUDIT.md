# ColdVault security and board audit, 2026-12-30

Scope: Gerber, BOM and placement files dated 2026-12-30, and `chdez0528/coldvault` at `b445420` (firmware and companion app).
Not covered: the schematic (not supplied), a physical board, RF performance, power analysis or glitching, and the companion `.exe`, which was not compared with its source.

## Verdict

- **Board:** do not order v1.0 yet. Fix B1 to B4 first. No shorts or broken power connections were found.
- **Old firmware:** do not use with real money, on any chip.
- **This repository:** a working wallet in the simulator on test networks. The board image is still a bring-up self-test.

## Board: fix before ordering

| ID | Finding | Fix |
|---|---|---|
| B1 | SWDIO (PA13, pin 34) and SWCLK (PA14, pin 37) have no trace or pad. The only way in is the USB bootloader, so there is no debugger, and a bad boot is hard to diagnose. | Bring SWDIO, SWCLK, NRST, 3V3 and GND to test pads. Lock them in firmware for production (RDP level 2). |
| B2 | One via is drilled twice at (17.6, 105.8), under U5. | Delete the duplicate. |
| B3 | Three via pairs are too close: (22.8, 111.7)/(22.9, 111.7) overlap, (20.5, 111.8)/(20.8, 111.7) are 0.016 mm apart, (27.4, 112.5)/(27.4, 112.9) are 0.10 mm apart. JLCPCB lists 0.2 mm minimum. Each pair is on one net, so this is a drilling risk, not a short. | Merge or move them. |
| B4 | Open vias sit in or touch many small pads, including 0402 parts. Solder can drain into them and leave weak joints. | Move them out, or order filled and capped vias. |

## Board: security

| ID | Severity | Finding | Fix |
|---|---|---|---|
| S1 | High | TAMP1/TAMP2 are bare pads and VBAT is tied to 3V3. With the battery out, nothing detects the case being opened. | Add a case switch or mesh and a separate VBAT cell, or do not claim tamper detection. |
| S2 | High | Both secure element buses are plain I2C on reachable vias. They can be read or altered with a probe. | Encrypted, authenticated sessions with per-device keys. Never ship SE050 default keys. Bury the traces on the next revision. |
| S3 | High | RDP level 2 also disables the USB bootloader, permanently. | Build and test a signed updater before locking any unit. |
| S4 | Medium | The radio is a second processor that the MCU can reprogram. | Treat it as hostile: nothing secret or unauthenticated crosses the UART. The load switch plus physical SW4 is a good design; keep the radio off by default. |

## Board: check or improve

- **U8 rotation:** its footprint family suggests 270 degrees where the file says 90. Check pin 1 in the assembly preview.
- **Battery polarity:** BAT+ is the CN1 pad at y = 103.0, GND is at y = 105.0. JST-PH cells are not wired consistently. There is no reverse or over-discharge protection on the board, so use a protected cell and check polarity.
- **Battery range:** the SS34 diode and LDO dropout mean 3.3 V starts to sag at roughly 3.7 V of battery. A P-channel MOSFET power path would use more of the cell.
- **Thin power traces:** USB 5 V and LDO input narrow to 0.15 mm in places. Widen to 0.4 mm or more.
- **Charger U2:** no input capacitor nearby (C1 is about 40 mm away). Add 4.7 uF at its VDD pin.
- **Crystal:** 15 pF load capacitors suit about 10 pF, and the part is 12.5 pF. Use 18 to 20 pF and the high LSE drive setting.
- **USB sense:** the divider gives 2.5 V at 5.0 V, close to the input threshold. Use 100k over 150k.
- **Solder mask:** the web between SE050 pads is about 0.08 mm and JLCPCB lists 0.10 mm. Reduce mask expansion on U5.
- **Silkscreen:** value text overlaps heavily and some runs off the board. Hide values, keep designators.
- **BOM:** all 73 parts match between BOM and placement. TAMP1/TAMP2 have no part number, so mark them do-not-place. FPC1 has contacts on both sides, but confirm pin 1 against the display's pinout.

## Old code (`chdez0528/coldvault`)

| ID | Severity | Finding | Status here |
|---|---|---|---|
| C1 | Critical | **Bitcoin signing can be tricked.** The PC sends the display text and the hash to sign separately. Demonstrated: the screen data read "0.00001000 BTC" while the device signed an unrelated hash chosen by the attacker. | Bitcoin signing refuses. Needs on-device PSBT parsing. |
| C2 | Critical | **"Restore" creates a new random wallet** instead of restoring. Demonstrated. | Fixed: word entry on the device, tested by restoring a wallet on a second simulated unit. |
| C3 | Critical | **Shamir setup creates an ordinary single 12-word seed**, not shares. Demonstrated. | Refused until built. |
| C4 | Critical | **Neither secure element is ever connected.** The setup functions are never called, the SE050 commands are not NXP's, replies are neither verified nor decrypted, and screen, buttons and USB only write log lines. It could not create a wallet on hardware. | Old driver dropped. New ATECC608B driver covers info, lock state and random. SE050 is presence-checked only. |
| C5 | High | No ESP-IDF build file enables the crypto back ends. Keccak would silently return zeros. | Missing back ends stop the build. |
| C6 | High | **Bluetooth pairing code can be forged.** The 6-digit code has no commitment step, so a man in the middle can search for a match in under a minute on one PC core (about 46,000 tries per second measured). The firmware's handshake also differs from the app's, so they would not connect. | Radio code removed; radio held off. |
| C7 | High | PIN attempts are counted by the MCU, which trusts unauthenticated counter replies. | Open. The secure element itself must refuse after N tries. |
| C8 | Medium | A wipe reported success even when the secure element was never wiped. | Fixed. |
| C9 | Medium | The glitch-protection barrier did not force a second memory read. | Fixed. |
| C10 | Medium | The companion app opens on a simulator with made-up balances, and its backup words are not BIP-39. Never write them down as a real backup. | Not carried over. |

The old suite passed 375 of 375 checks with C1 to C4 present, because it tested against mocks and never asked whether the display matched the signature.

## Open before this holds money

1. SE050 authenticated session with rotated keys, and an SE-enforced PIN limit.
2. ATECC608B configuration and locking (one-time, permanent).
3. Signed bootloader and updates, TrustZone, then RDP level 2.
4. USB HID on the board, linking `core/app` into the board image, Shamir share display.
5. Bitcoin PSBT parsing.
6. Bluetooth: firmware for the nRF52840 and a pairing design that commits to keys before showing the code (see C6).
7. Test on real boards, then an independent audit.
