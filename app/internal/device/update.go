package device

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"coldvault/app/internal/wire"
)

const imageHeader, chunk = 9216, 1024

// ImageVersion reads the version from a firmware file. It only catches a wrong
// or cut-off file early: the device itself checks the signature.
func ImageVersion(img []byte) (string, error) {
	if len(img) > 4 && string(img[:4]) == "CVF1" {
		return "", errors.New("this firmware file is from before ColdVault used two signatures, so this app cannot install it")
	}
	if len(img) <= imageHeader || len(img) > 0xE0000 || string(img[:4]) != "CVF2" ||
		int(binary.LittleEndian.Uint32(img[20:])) != len(img)-imageHeader {
		return "", errors.New("this is not a complete ColdVault firmware file (.cvf)")
	}
	return fmt.Sprintf("%d.%d.%d", img[14], img[13], img[12]), nil
}

// AskUpdate shows "Update firmware?" on the device. Holding OK there restarts it
// into the update screen, which ends this connection.
func (d *Device) AskUpdate() error {
	_, err := d.do(wire.Msg{Cmd: wire.Update}, 5*time.Second)
	return err
}

// Install sends an image to the update screen. The person confirms the version
// on the device first. note reports "confirm", "sending" and "installing".
func (d *Device) Install(img []byte, note func(stage string, percent int)) error {
	if _, err := ImageVersion(img); err != nil {
		return err
	}
	d.use.Lock()
	defer d.use.Unlock()
	note("confirm", 0)
	for off := 0; off < imageHeader; off += chunk {
		b := append(binary.BigEndian.AppendUint32(nil, uint32(off)), img[off:off+chunk]...)
		if _, err := d.exchange(wire.Msg{Cmd: wire.Header, Data: b}, 10*time.Second); err != nil {
			if r := (*Refused)(nil); off == 0 && errors.As(err, &r) && r.Msg == "The device is waiting for an update." {
				return errors.New("the update screen of this device is too old for this file. Load the factory file again, see docs/MANUFACTURING.md")
			}
			return err
		}
	}
	if _, err := d.exchange(wire.Msg{Cmd: wire.Begin}, 130*time.Second); err != nil {
		return err
	}
	code := img[imageHeader:]
	for off := 0; off < len(code); off += chunk {
		note("sending", off*100/len(code))
		b := binary.BigEndian.AppendUint32(nil, uint32(off))
		b = append(b, code[off:min(off+chunk, len(code))]...)
		if _, err := d.exchange(wire.Msg{Cmd: wire.Chunk, Data: b}, 10*time.Second); err != nil {
			return err
		}
	}
	note("installing", 100)
	_, err := d.exchange(wire.Msg{Cmd: wire.Commit}, 20*time.Second)
	return err
}
