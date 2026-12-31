# What the license covers

Azael (called ColdVault before). Copyright (C) 2026 the Azael owner, https://github.com/chdez0528

Azael is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, version 3. Its text is in [LICENSE](LICENSE).

Azael is distributed in the hope that it will be useful, but **without any warranty**; without even the implied warranty of merchantability or fitness for a particular purpose. See the GNU General Public License for more details.

This covers the firmware, the app, the simulator, the tools, the tests and the documents in this repository, except what is listed below. It starts with the version that added this file. Earlier versions keep the license they came with.

## Not covered

**The Azael and ColdVault names and logos.** The license gives no right to use them as names or trademarks (GPL version 3, section 7e). You may say truthfully that your work is based on Azael. These picture files are not under the GPL:

- `app/cmd/azael/icon.ico`, `app/cmd/azael/ui/icon.png`, `app/cmd/azael/ui/logo.png`
- `app/cmd/azael-simulator/ui/icon.png`
- the icon inside the two `app_windows_amd64.syso` files
- `hardware/brand`
- the mark that `core/app/cv_logo.c` draws, and its copy inside `app/internal/simdev/device.wasm`. The code around it is under the GPL.

You may copy them unchanged as part of an unchanged copy of Azael, or of a program built from one. If you publish a changed version or sell a product, use your own name and logo.

**The case**, in `hardware/case`. It has [its own terms](hardware/case/LICENSE).

**The maker's private keys.** They are not in this repository and never will be. Firmware you build yourself is signed with your own key or the public development key, so a device sold by the maker does not accept it, and the app does not call your device genuine.

## Code from other projects

It keeps its own license. All of these can be combined with GPL version 3.

| Where | What | License |
|---|---|---|
| `core/trezor_crypto` | trezor-crypto | MIT, and the ones listed in its `LICENSE` |
| `third_party/cmsis` | Arm CMSIS, ST device files | Apache-2.0 |
| `third_party/tinyusb` | TinyUSB | MIT |
| `third_party/se05x`, `firmware/port/sm_*.h` | NXP Plug & Trust | Apache-2.0 |
| `firmware/radio/sys/queue.h` | BSD queue macros | BSD-3-Clause |
| `app/vendor` | Go libraries | MIT, BSD, ISC or Apache-2.0, see each folder |
| `app/vendor/.../webviewloader/sdk` | Microsoft WebView2Loader, a compiled file | BSD-3-Clause |
| `app/cmd/*/ui/fonts` | Inter font | SIL Open Font License 1.1 |

Fetched by `scripts/get-libs.sh` and built into the firmware or the simulator:

| What | License |
|---|---|
| Mbed TLS | Apache-2.0 or GPL-2.0-or-later. Used here under Apache-2.0 |
| libsecp256k1 | MIT |
| libsodium | ISC |
| slhdsa-c, by Markku-Juhani O. Saarinen, 2023-25, donated to the slhdsa-c project | Apache-2.0, ISC or MIT |
| mlkem-native | Apache-2.0, ISC or MIT |
| NimBLE-Arduino | Apache-2.0, with a few BSD and public domain files |
| FreeRTOS, from n-able-Arduino | MIT |
| Nordic nrfx and device files, from n-able-Arduino | BSD-3-Clause |

n-able-Arduino also holds LGPL files. None of them are compiled in.
