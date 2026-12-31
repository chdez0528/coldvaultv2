module coldvault/app

go 1.25.0

require (
	github.com/cloudflare/circl v1.6.5
	github.com/jchv/go-webview2 v0.0.0
	github.com/tetratelabs/wazero v1.9.0
	golang.org/x/crypto v0.54.0
	golang.org/x/sys v0.47.0
	tinygo.org/x/bluetooth v0.0.0
)

require (
	github.com/go-ole/go-ole v1.2.6 // indirect
	github.com/jchv/go-winloader v0.0.0-20250406163304-c1995be93bd1 // indirect
	github.com/saltosystems/winrt-go v0.0.0 // indirect
)

// Vendored copies are committed under vendor/. These paths are only used to refresh them.
// golang.org/x/sys is still the v0.30.0 code: circl asks for a newer number, not for newer code.
replace (
	github.com/go-ole/go-ole => ../build/src/go-ole
	github.com/jchv/go-webview2 => ../build/src/go-webview2
	github.com/jchv/go-winloader => ../build/src/go-winloader
	github.com/saltosystems/winrt-go => ../build/src/winrt-go
	github.com/tetratelabs/wazero => ../build/src/wazero
	golang.org/x/sys => ../build/src/sys
	tinygo.org/x/bluetooth => ../build/src/bluetooth
)
