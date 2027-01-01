// The Go half of the phone apps, built as a C library: see ios/ and android/. The
// other half, in Swift or Kotlin, shows the pages, runs Bluetooth and the camera,
// and holds no wallet logic. jni.c connects Kotlin to the functions below.
package main

/*
#include <stdint.h>
#include <stdlib.h>

// What the phone does for this library. All of them are called on threads of Go's.
// The results of open are in internal/phone/bridge.go.
typedef struct {
	int32_t (*open)(int32_t id, int32_t search_ms);
	int32_t (*send)(int32_t id, const uint8_t *packet);  // 1 once the device has it
	void    (*close)(int32_t id);
	void    (*link)(const char *url);
	// Locks (open is 0) or opens what is stored, with a key that never leaves the phone's
	// own safe. Writes at most room bytes and returns how many, or -1.
	int32_t (*guard)(int32_t open, const uint8_t *in, int32_t size, uint8_t *out, int32_t room);
} AzaelHost;

typedef struct {
	int32_t status;
	char   *mime;     // free all three with AzaelFree
	char   *policy;   // the Content-Security-Policy
	void   *body;
	int32_t size;
} AzaelAnswer;

static int32_t host_open(AzaelHost *h, int32_t id, int32_t ms) { return h->open(id, ms); }
static int32_t host_send(AzaelHost *h, int32_t id, const uint8_t *p) { return h->send(id, p); }
static void host_close(AzaelHost *h, int32_t id) { h->close(id); }
static void host_link(AzaelHost *h, const char *u) { h->link(u); }
static int32_t host_guard(AzaelHost *h, int32_t open, const uint8_t *in, int32_t n, uint8_t *out, int32_t room) { return h->guard(open, in, n, out, room); }
*/
import "C"

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"azael/core/internal/companion"
	"azael/core/internal/device"
	"azael/core/internal/phone"
	"azael/core/internal/shell"
	"azael/core/internal/wallet"
	"azael/core/internal/wire"
)

var (
	host    C.AzaelHost
	bridge  phone.Bridge
	service *wallet.Service
	pages   http.Handler
)

func main() {}

// AzaelStart must be called once, before anything else. With simulator, for
// development only, the app talks to an Azael Simulator on the same computer
// instead of using Bluetooth.
//
//export AzaelStart
func AzaelStart(dir *C.char, h C.AzaelHost, simulator C.int32_t) {
	if service != nil {
		return
	}
	host = h
	bridge.Host = phone.Host{
		Open: func(id int32, search time.Duration) int {
			return int(C.host_open(&host, C.int32_t(id), C.int32_t(search.Milliseconds())))
		},
		Send: func(id int32, p wire.Packet) bool {
			b := C.CBytes(p[:])
			defer C.free(b)
			return C.host_send(&host, C.int32_t(id), (*C.uint8_t)(b)) == 1
		},
		Close: func(id int32) { C.host_close(&host, C.int32_t(id)) },
	}
	if runtime.GOOS == "android" {
		// Without this, Go also trusts certificates that were added by hand, which the
		// rest of an Android app does not.
		os.Setenv("SSL_CERT_DIR", "/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts")
	}
	if simulator == 0 {
		device.Protect(&device.Guard{
			Lock: func(b []byte) ([]byte, error) { return guard(0, b) },
			Open: func(b []byte) ([]byte, error) { return guard(1, b) },
		})
	}
	d := C.GoString(dir)
	service = wallet.New(d)
	if simulator == 0 {
		// No local port is ever opened here: another app could be listening on it.
		service.Dial = func() (*device.Device, error) { return nil, errors.New("a phone has no cable") }
		service.DialAir = func(p *device.Pairing) (*device.Device, error) {
			return device.OpenPairedBy(p, bridge.Radio, 4*time.Second)
		}
		service.PairAir = func(dir string, ask func(string) <-chan bool) (*device.Device, *device.Pairing, error) {
			return device.PairBy(dir, bridge.Radio, 20*time.Second, ask)
		}
	}
	pages = shell.Local(companion.Routes(service, func(url string) error {
		u := C.CString(url)
		defer C.free(unsafe.Pointer(u))
		C.host_link(&host, u)
		return nil
	}))
	go service.Run(context.Background())
}

func guard(open C.int32_t, in []byte) ([]byte, error) {
	out := C.malloc(4096)
	defer C.free(out)
	b := C.CBytes(in)
	defer C.free(b)
	n := C.host_guard(&host, open, (*C.uint8_t)(b), C.int32_t(len(in)), (*C.uint8_t)(out), 4096)
	if n <= 0 || n > 4096 {
		return nil, errors.New("the phone refused")
	}
	return C.GoBytes(out, n), nil
}

// AzaelRequest answers one request of the pages. It can take minutes, while the
// person checks a payment on the device, so never call it on the main thread.
//
//export AzaelRequest
func AzaelRequest(method, path *C.char, body unsafe.Pointer, size C.int32_t) (a C.AzaelAnswer) {
	defer func() {
		if recover() != nil { // nothing may end the app
			a = C.AzaelAnswer{status: 500}
		}
	}()
	p := C.GoString(path)
	if service == nil || !strings.HasPrefix(p, "/") {
		return C.AzaelAnswer{status: 400}
	}
	r, err := http.NewRequest(C.GoString(method), "http://app"+p, bytes.NewReader(C.GoBytes(body, size)))
	if err != nil {
		return C.AzaelAnswer{status: 400}
	}
	w := httptest.NewRecorder()
	pages.ServeHTTP(w, r)
	b := w.Body.Bytes()
	return C.AzaelAnswer{status: C.int32_t(w.Code), mime: C.CString(w.Header().Get("Content-Type")),
		policy: C.CString(w.Header().Get("Content-Security-Policy")), body: C.CBytes(b), size: C.int32_t(len(b))}
}

//export AzaelFree
func AzaelFree(a C.AzaelAnswer) {
	C.free(unsafe.Pointer(a.mime))
	C.free(unsafe.Pointer(a.policy))
	C.free(a.body)
}

// AzaelBusy tells whether the person is using the device now, so that the screen
// should stay on.
//
//export AzaelBusy
func AzaelBusy() C.int32_t {
	if service == nil {
		return 0
	}
	s := service.State()
	if s.Waiting != "" || s.Pairing != nil && (s.Pairing.Stage == "search" || s.Pairing.Stage == "code") {
		return 1
	}
	return 0
}

// AzaelLeave is for when the person leaves the app: 1 also lets go of the device.
//
//export AzaelLeave
func AzaelLeave(release C.int32_t) {
	if service != nil {
		service.Leave(release != 0)
	}
}

// AzaelReturn is for when the app is on the screen again.
//
//export AzaelReturn
func AzaelReturn() {
	if service != nil {
		service.Return()
	}
}

// AzaelRadioReceived passes on one notification from the device.
//
//export AzaelRadioReceived
func AzaelRadioReceived(id C.int32_t, p unsafe.Pointer, size C.int32_t) {
	bridge.Received(int32(id), C.GoBytes(p, size))
}

// AzaelRadioLost says that a connection ended by itself.
//
//export AzaelRadioLost
func AzaelRadioLost(id C.int32_t) { bridge.Lost(int32(id)) }
