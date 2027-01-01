# Azael for Android

Companion app for the Azael hardware wallet, over Bluetooth, for Android 8 and newer. It shows balances, receives and sends. Your words, PIN and keys stay on the device, and every payment is approved there.

> **Not yet used with a real Azael.** See "What was tested". Do not use it with real money before that.

An Azael talks to one app at a time. About 8 seconds after you leave this app, it lets go of the device, so that the Windows or iPhone app can connect. It waits longer while you check a payment on the device.

## Build

You need [Android Studio](https://developer.android.com/studio) and [Go](https://go.dev/dl) 1.25 or newer. It works on Windows, Mac and Linux.

1. In Android Studio, open this folder, `android`. Let it install what it asks for, the NDK too.
2. Connect your phone with USB debugging on, and press Run. The Go code is built by itself.

Without Android Studio: `./gradlew assembleDebug` makes `app/build/outputs/apk/debug/app-debug.apk`.

On the phone: unlock the Azael, choose Bluetooth, then Pair an app. In the app, tap Pair my Azael and compare the number on both screens. Do not pair it in the phone's own Bluetooth settings.

**Without hardware:** in an Android emulator, a debug build talks to a simulated Azael on your computer, with test coins. Start it with `cd phone-core && go run ./cmd/azael-simulator`, open the address it prints, then run `adb reverse tcp:47990 tcp:47990`.

## Parts

| Path | What it is |
|---|---|
| `app/src/main/java` | Kotlin: the window, Bluetooth, the camera. No wallet logic. |
| `../phone-core` | The wallet and the screens, shared with the iPhone app. |

The QR scanner is [ZXing Android Embedded](https://github.com/journeyapps/zxing-android-embedded), Apache License 2.0.

## Before Google Play

- Make your own signing key and keep a backup of it. Never put it in this repository.
- Google asks wallet apps to fill in a financial features declaration, and some countries ask for a license.
- Reviewers have no Azael, so they need a video or a device.

## Limits

- Firmware updates need a cable and the Windows app.
- On Android 11 and older, the system finds Bluetooth devices only with location switched on and allowed. The app does not use the location.
- If several Azaels are near with Bluetooth on, the app tries the first one it finds.

## What was tested

- `cd ../phone-core && go test ./...`: pairing, payments, reconnecting and letting go of the device, against the device's own code in a simulator.
- `Core.kt`, `Radio.kt` and the bridge to Go, run on a desktop Java with a stand-in for Android's Bluetooth: pairing, an address check, and reconnecting.
- The screens in a desktop browser at phone size, through a stand-in for the bridge in `MainActivity.kt`.
- The build, Android's lint, and the app in an Android 12 emulator: it installs, opens and loads the wallet.
- The lock on the stored pairing key, with the Android Keystore of that emulator: an older open file is locked at the next start, and a changed one is refused.

Not tested: the screens inside the Android app, because the emulator at hand could not show any web page, not even in Android's own test browser. Also not Android's Bluetooth, the permission question, the camera, leaving and returning to the app, and anything on a real phone or Azael.

The license is the one of the repository. The name, the logo and the app icon are not covered by it, see `../COPYRIGHT.md`.
