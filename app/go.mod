module coldvault/app

go 1.24

require (
	github.com/jchv/go-webview2 v0.0.0
	github.com/tetratelabs/wazero v1.9.0
	golang.org/x/sys v0.30.0
)

require github.com/jchv/go-winloader v0.0.0-20250406163304-c1995be93bd1 // indirect

// Vendored copies are committed under vendor/. These paths are only used to refresh them.
replace (
	github.com/jchv/go-webview2 => ../build/src/go-webview2
	github.com/jchv/go-winloader => ../build/src/go-winloader
	github.com/tetratelabs/wazero => ../build/src/wazero
	golang.org/x/sys => ../build/src/sys
)
