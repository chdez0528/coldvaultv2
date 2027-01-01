package device

import (
	"bytes"
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The Windows Data Protection API: only this person's account on this computer can
// open it. Programs that run as this person still can, as with every saved password.
func init() {
	const quiet = 1 // CRYPTPROTECT_UI_FORBIDDEN
	label := []byte("Azael pairing v1")
	type blob = windows.DataBlob
	run := func(in []byte, f func(in, label, out *blob) error) ([]byte, error) {
		if len(in) == 0 {
			return nil, errors.New("empty")
		}
		var out blob
		if err := f(&blob{Size: uint32(len(in)), Data: &in[0]}, &blob{Size: uint32(len(label)), Data: &label[0]}, &out); err != nil {
			return nil, err
		}
		defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
		return bytes.Clone(unsafe.Slice(out.Data, out.Size)), nil
	}
	guard = &Guard{
		Lock: func(b []byte) ([]byte, error) {
			return run(b, func(in, label, out *blob) error { return windows.CryptProtectData(in, nil, label, 0, nil, quiet, out) })
		},
		Open: func(b []byte) ([]byte, error) {
			return run(b, func(in, label, out *blob) error {
				return windows.CryptUnprotectData(in, nil, label, 0, nil, quiet, out)
			})
		},
	}
}
