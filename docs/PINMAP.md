# Pin map (PCB v1.0)

Traced from the copper in the 2026-12-30 Gerbers and matched to the UFQFPN48 pinout. Compare it with the schematic.

| MCU pin | Signal | Goes to |
|---|---|---|
| 1 VBAT | 3V3 | Same rail as VDD, no separate backup supply |
| 2 PC13 | TAMP2 | Bare test pad |
| 3, 4 PC14/15 | LSE | Y1 32.768 kHz, C21/C22 15 pF |
| 5 PH0 | nRF SWDIO | R28 1k, U7 pin 37 |
| 6 PH1 | nRF SWCLK | R29 1k, U7 pin 39 |
| 7 NRST | Reset | R5 10k, C17, Q2 drain |
| 10 PA0 | TAMP1 | Bare test pad |
| 11 PA1 | Radio power enable | U8 ON, R20 100k pull-down |
| 12 PA2 | UART TX | R21 10k, U7 pin 16 P0.08 |
| 13 PA3 | UART RX | R22 10k, U7 pin 14 P0.06 |
| 14 PA4 | LCD CS | FPC1 pin 8 |
| 15 PA5 | LCD SCK | FPC1 pin 9 |
| 16 PA6 | LCD D/C | FPC1 pin 7 |
| 17 PA7 | LCD MOSI | FPC1 pin 10 |
| 18 PB0 | Backlight | Q1 gate, R15 100k pull-down |
| 19 PB1 | LCD reset | FPC1 pin 11 |
| 22 VCAP | Core supply | C25 4.7 uF |
| 26 PB13 | I2C2 SCL | U6 ATECC608B, R9 4.7k |
| 27 PB14 | I2C2 SDA | U6 ATECC608B, R8 4.7k |
| 28 PB15 | SE050 ENA | U5 pin 11, R10 10k pull-down |
| 29 PA8 | nRF reset | R24 10k, U7 pin 26 |
| 30 PA9 | USB 5 V sense | R25/R26 100k/100k divider |
| 31 PA10 | UART flow | R23 10k, U7 pin 22 P0.07 |
| 32, 33 PA11/12 | USB D-/D+ | D3, USB-C |
| **34 PA13** | **SWDIO** | **Not connected** |
| **37 PA14** | **SWCLK** | **Not connected** |
| 40 PB4 | SW2, active low | R12 10k pull-up, also Q2 source |
| 41 PB5 | SW3, active low | R13 10k pull-up |
| 42 PB6 | I2C1 SCL | U5 SE050, R7 4.7k |
| 43 PB7 | I2C1 SDA | U5 SE050, R6 4.7k |
| 44 PH3/BOOT0 | SW1, **active high** | R11 1k from 3V3, R19 10k pull-down, Q2 gate |
| 45 PB8 | UART flow | R27 10k, U7 pin 20 P0.12 |

Unused: PB2, PB3, PB9, PB10, PB12, PA15.

**USB bootloader:** hold SW1, tap SW2, release SW1. SW1 raises BOOT0 and turns Q2 on, so SW2 then also pulls reset low.
