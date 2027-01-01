# Azael for iPhone

Companion app for the Azael hardware wallet, over Bluetooth. It shows balances, receives and sends. Your words, PIN and keys stay on the device, and every payment is approved there.

> **Not yet run on an iPhone or with a real Azael.** See "What was tested". Do not use it with real money before that.

It stands alone: nothing outside this folder is used or changed. An Azael talks to one app at a time. About 25 seconds after you leave this app, it lets go of the device, so that the Windows app can connect.

## Build

You need a Mac with Xcode 16 or newer, and [Go](https://go.dev/dl) 1.25 or newer.

1. Open `Azael.xcodeproj`.
2. Under Signing & Capabilities, choose your team and your own bundle identifier.
3. Choose your iPhone and press Run. Xcode builds the Go code by itself.

On the iPhone: unlock the Azael, choose Bluetooth, then Pair an app. In the app, tap Pair my Azael and compare the number on both screens.

**Without hardware:** the iOS Simulator has no Bluetooth, so there the app talks to a simulated Azael on the Mac, with test coins. Start it first with `cd core && go run ./cmd/azael-simulator`, and open the address it prints.

## Parts

| Path | What it is |
|---|---|
| `Azael/` | Swift: the window, Bluetooth, the camera. No wallet logic. |
| `core/cmd/azael-ios` | The Go code as a C library. |
| `core/internal/companion` | The screens. They load inside the app, without a local web server. |
| `core/internal/wallet`, `chain` | Balances, payments, QR codes. |
| `core/internal/device`, `phone` | The encrypted connection to the device. |
| `core/testdata` | From the firmware: test payments, the screen font, the maker's public key. |

Most of `core/internal` is a copy of `../app/internal` as of firmware 1.4.0. **A fix there has to be made here too.** The same goes for `maker.pub` and `maker-slh.pub`: until the maker's second key is in `maker-slh.pub`, the app cannot call a device genuine.

Some texts in `device/secure.go`, `genuine` and `slh` hold the product's old name. They are never shown, and the firmware expects exactly these bytes.

## What was tested

- `cd core && go test ./...`: pairing, payments, reconnecting and letting go of the device, against the device's own code in a simulator.
- `Core.swift` and `Radio.swift`, compiled on Linux with a stand-in for Apple's Bluetooth: pairing, an address check, and reconnecting.
- The screens in a browser at iPhone size.

Not tested: the build in Xcode, Apple's Bluetooth, the camera, leaving and returning to the app, and anything on a real iPhone or Azael.

## Before the App Store

- An Apple Developer account. Apple accepts wallet apps only from organizations, not from individuals.
- Apple asks about encryption, because this app has its own.
- Reviewers have no Azael, so they need a video or a device.

## Limits

- Firmware updates need a cable and the Windows app.
- If several Azaels are near with Bluetooth on, the app tries the first one it finds.

The license is the one of the repository. The name, the logo and the app icon are not covered by it, see `../COPYRIGHT.md`. The Inter font is under the SIL Open Font License 1.1.
