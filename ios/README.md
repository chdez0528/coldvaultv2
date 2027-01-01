# Azael for iPhone

Companion app for the Azael hardware wallet, over Bluetooth. It shows balances, receives and sends. Your words, PIN and keys stay on the device, and every payment is approved there.

> **Not yet run on an iPhone or with a real Azael.** See "What was tested". Do not use it with real money before that.

An Azael talks to one app at a time. About 25 seconds after you leave this app, it lets go of the device, so that another app can connect.

## Build

You need a Mac with Xcode 16 or newer, and [Go](https://go.dev/dl) 1.25 or newer.

1. Open `Azael.xcodeproj`.
2. Under Signing & Capabilities, choose your team and your own bundle identifier.
3. Choose your iPhone and press Run. Xcode builds the Go code by itself.

On the iPhone: unlock the Azael, choose Bluetooth, then Pair an app. In the app, tap Pair my Azael and compare the number on both screens.

**Without hardware:** the iOS Simulator has no Bluetooth, so there the app talks to a simulated Azael on the Mac, with test coins. Start it first with `cd ../phone-core && go run ./cmd/azael-simulator`, and open the address it prints.

## Parts

| Path | What it is |
|---|---|
| `Azael/` | Swift: the window, Bluetooth, the camera. No wallet logic. |
| `../phone-core` | The wallet and the screens, shared with the Android app. |

## What was tested

- `cd ../phone-core && go test ./...`: pairing, payments, reconnecting and letting go of the device, against the device's own code in a simulator.
- `Core.swift`, `Radio.swift` and `Safe.swift`, compiled on Linux with stand-ins for Apple's Bluetooth, Keychain and encryption: pairing, an address check, and reconnecting, also after a restart with the locked pairing key.
- The screens in a browser at iPhone size.

Not tested: the build in Xcode, Apple's Bluetooth, the real Keychain, the camera, leaving and returning to the app, and anything on a real iPhone or Azael.

## Before the App Store

- An Apple Developer account. Apple accepts wallet apps only from organizations, not from individuals.
- Apple asks about encryption, because this app has its own.
- Reviewers have no Azael, so they need a video or a device.

## Limits

- Firmware updates need a cable and the Windows app.
- If several Azaels are near with Bluetooth on, the app tries the first one it finds.

The license is the one of the repository. The name, the logo and the app icon are not covered by it, see `../COPYRIGHT.md`.
