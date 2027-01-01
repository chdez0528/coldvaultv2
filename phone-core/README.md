# The wallet inside the phone apps

Shared by `ios/` and `android/`. Go code, built as a library by each app's own build.

| Path | What it is |
|---|---|
| `cmd/azael-phone` | The library: what Swift and Kotlin may call. |
| `cmd/azael-simulator` | A simulated Azael, to try the apps without hardware. |
| `internal/companion` | The screens. They load inside the app, without a local web server. |
| `internal/wallet`, `chain` | Balances, payments, QR codes. |
| `internal/device`, `phone` | The encrypted connection to the device. |
| `testdata` | From the firmware: test payments, the screen font, the maker's public key. |

`go test ./...` runs everything against the device's own code in the simulator.

Most of `internal` is a copy of `../app/internal` as of firmware 1.4.0, so that the Windows app stays as it is. **A fix there has to be made here too**, and the other way round. It then reaches both phone apps. The same goes for `maker.pub` and `maker-slh.pub`: until the maker's second key is in `maker-slh.pub`, the apps cannot call a device genuine.

Some texts in `device/secure.go`, `genuine` and `slh` hold the product's old name. They are never shown, and the firmware expects exactly these bytes.

The Inter font is under the SIL Open Font License 1.1.
