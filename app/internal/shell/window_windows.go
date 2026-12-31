//go:build windows

package shell

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	webview2 "github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"
)

// Window shows url in its own app window and returns when it closes.
func Window(title, url string, w, h int) {
	runtime.LockOSThread()
	base, _ := os.UserCacheDir()
	wv := webview2.NewWithOptions(webview2.WebViewOptions{AutoFocus: true, DataPath: filepath.Join(base, "Azael", title),
		WindowOptions: webview2.WindowOptions{Title: title, Width: uint(w), Height: uint(h), Center: true, IconId: 1}})
	if wv == nil {
		Alert(title, "This app needs the Microsoft Edge WebView2 Runtime, a free download from Microsoft. Windows 11 already includes it.")
		return
	}
	defer wv.Destroy()
	wv.Navigate(url)
	wv.Run()
}

func OpenLink(url string) error {
	c := exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return c.Start()
}

func Alert(title, msg string) {
	t, _ := windows.UTF16PtrFromString(title)
	m, _ := windows.UTF16PtrFromString(msg)
	windows.NewLazySystemDLL("user32.dll").NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), 0x30)
}
