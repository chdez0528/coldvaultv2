# Board review, PCB v1.0

From the Gerber, BOM and placement files dated 2026-12-30. No schematic and no physical board were available.
B2 and B3 are fixed in the EasyEDA copy `ColdVault_STM32U585_v1_1_fixes` (two more vias drilled inside the USB connector's shell slots were removed there too, and the part labels are hidden). EasyEDA's design check reports 0 errors on it.
B1 was left as is on purpose: see the note under it.

## Fix before ordering

| ID | Finding | Fix |
|---|---|---|
| B1 | SWDIO (PA13, pin 34) and SWCLK (PA14, pin 37) have no trace or pad. The only way in is the USB bootloader, so there is no debugger, and a bad boot is hard to diagnose. | Left off by choice. The bootloader has its own USB update screen, so a bad app can still be replaced. A bad *bootloader* on a sealed unit cannot. |
| B2 | One via is drilled twice at (17.6, 105.8), under U5. | Delete the duplicate. |
| B3 | Three via pairs are too close: (22.8, 111.7)/(22.9, 111.7) overlap, (20.5, 111.8)/(20.8, 111.7) are 0.016 mm apart, (27.4, 112.5)/(27.4, 112.9) are 0.10 mm apart. JLCPCB lists 0.2 mm minimum. Each pair is on one net, so this is a drilling risk, not a short. | Merge or move them. |
| B4 | Open vias sit in or touch many small pads, including 0402 parts. Solder can drain into them and leave weak joints. | Move them out, or order filled and capped vias. |

## Security

| ID | Severity | Finding | Fix |
|---|---|---|---|
| S1 | High | TAMP1/TAMP2 are bare pads and VBAT is tied to 3V3. With the battery out, nothing detects the case being opened. | Add a case switch or mesh and a separate VBAT cell, or do not claim tamper detection. |
| S2 | High | Both secure element buses are plain I2C on reachable vias. They can be read or altered with a probe. | Done for the SE050 in firmware 1.0 (encrypted channel, keys per device). The ATECC608B bus stays plain. Bury the traces on the next revision. |
| S3 | High | RDP level 2 also disables the USB bootloader, permanently. | Done in firmware 1.0. |
| S4 | Medium | The radio is a second processor that the MCU can reprogram. | Treat it as hostile: nothing secret or unauthenticated crosses the UART. The load switch plus physical SW4 is a good design; keep the radio off by default. |

## Check or improve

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
