// Command coldvault-sign makes the maker's signing key and signs firmware.
//
//	coldvault-sign keygen <private key file> <release_key.c>
//	coldvault-sign sign <private key file | dev> <code.bin> <major.minor.patch> <floor> <out.cvf>
//	coldvault-sign check <release_key.c | dev> <file.cvf>
//	coldvault-sign pack <boot.bin> <file.cvf> <factory.bin>
//	coldvault-sign genuine-key <private key file> <genuine_key.c> <maker.pub>
//	coldvault-sign certify <private key file | dev>     (device connected by USB)
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"coldvault/app/internal/device"
	"coldvault/app/internal/genuine"
)

const (
	header = 1024
	signed = 960
	magic  = 0x31465643
	hw     = 0x35385543
	slot   = 0xE0000
)

// The development key is public on purpose. A release bootloader refuses it.
func devKey() ed25519.PrivateKey {
	s := sha256.Sum256([]byte("ColdVault development key, public on purpose"))
	return ed25519.NewKeyFromSeed(s[:])
}

func keyC(pub []byte) string {
	return cArray(pub, "The bootloader runs only what this key signed.", "cv_release_key")
}
func genuineC(pub []byte) string {
	return cArray(pub, "Certifies device identities. Not the update key.", "cv_genuine_key")
}
func cArray(pub []byte, note, name string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "/* Made by coldvault-sign. %s */\n#include <stdint.h>\nextern const uint8_t %s[32];\nconst uint8_t %s[32] = {", note, name, name)
	for i, v := range pub {
		if i%8 == 0 {
			b.WriteString("\n   ")
		}
		fmt.Fprintf(&b, " 0x%02x,", v)
	}
	return b.String() + "\n};\n"
}

func version(s string) (uint32, error) {
	p := strings.Split(s, ".")
	if len(p) != 3 {
		return 0, errors.New("a version looks like 1.0.0")
	}
	var v uint32
	for _, x := range p {
		n, err := strconv.ParseUint(x, 10, 8)
		if err != nil {
			return 0, err
		}
		v = v<<8 | uint32(n)
	}
	return v, nil
}

func private(f string) (ed25519.PrivateKey, error) {
	if f == "dev" {
		return devKey(), nil
	}
	b, err := os.ReadFile(f)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("not a ColdVault signing key")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// certify signs the identity of the one device that is plugged in.
func certify(f string) error {
	k := genuine.DevKey()
	if f != "dev" {
		var err error
		if k, err = private(f); err != nil {
			return err
		}
	}
	d, err := device.OpenDefault()
	if err != nil {
		return errors.New("plug in one ColdVault by USB")
	}
	defer d.Close()
	time.Sleep(300 * time.Millisecond)
	n := make([]byte, 32)
	if _, err := rand.Read(n); err != nil {
		return err
	}
	r, err := d.Identity(n)
	if err != nil {
		return err
	}
	c, err := genuine.Certify(k, r, n)
	if err != nil {
		return err
	}
	if r[73] == 1 {
		return errors.New("this device already has a certificate")
	}
	if err := d.Certify(c); err != nil {
		return err
	}
	if r, err = d.Identity(n); err != nil {
		return err
	}
	if _, err := genuine.Check(k.Public().(ed25519.PublicKey), r, n); err != nil {
		return err
	}
	fmt.Printf("device %x certified\n", r[:8])
	return nil
}

func run(a []string) error {
	switch {
	case len(a) == 3 && a[0] == "keygen", len(a) == 4 && a[0] == "genuine-key":
		seed := make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return err
		}
		f, err := os.OpenFile(a[1], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // never overwrites a key
		if err != nil {
			return err
		}
		if _, err = f.WriteString(hex.EncodeToString(seed) + "\n"); err == nil {
			err = f.Close()
		}
		if err != nil {
			return err
		}
		pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		if a[0] == "genuine-key" {
			if err := os.WriteFile(a[3], []byte(hex.EncodeToString(pub)+"\n"), 0o644); err != nil {
				return err
			}
			return os.WriteFile(a[2], []byte(genuineC(pub)), 0o644)
		}
		return os.WriteFile(a[2], []byte(keyC(pub)), 0o644)
	case len(a) == 2 && a[0] == "certify":
		return certify(a[1])
	case len(a) == 2 && a[0] == "devgenuine":
		return os.WriteFile(a[1], []byte(genuineC(genuine.DevKey().Public().(ed25519.PublicKey))), 0o644)
	case len(a) == 2 && a[0] == "devkey":
		return os.WriteFile(a[1], []byte(keyC(devKey().Public().(ed25519.PublicKey))), 0o644)
	case len(a) == 6 && a[0] == "sign":
		k, err := private(a[1])
		if err != nil {
			return err
		}
		code, err := os.ReadFile(a[2])
		if err != nil {
			return err
		}
		v, err := version(a[3])
		if err != nil {
			return err
		}
		fl, err := version(a[4])
		if err != nil {
			return err
		}
		if fl > v {
			return errors.New("the floor is above the version")
		}
		for len(code)%16 != 0 {
			code = append(code, 0xFF)
		}
		if len(code) < 1024 || len(code) > slot-header {
			return errors.New("the image does not fit")
		}
		h := make([]byte, header)
		for i, x := range []uint32{magic, header, hw, v, fl, uint32(len(code))} {
			binary.LittleEndian.PutUint32(h[4*i:], x)
		}
		d := sha256.Sum256(code)
		copy(h[24:], d[:])
		copy(h[signed:], ed25519.Sign(k, h[:signed]))
		return os.WriteFile(a[5], append(h, code...), 0o644)
	case len(a) == 4 && a[0] == "pack": // first programming of a blank board
		boot, err := os.ReadFile(a[1])
		if err != nil {
			return err
		}
		img, err := os.ReadFile(a[2])
		if err != nil {
			return err
		}
		if len(boot) > 0x10000 {
			return errors.New("the bootloader is too big")
		}
		b := append(boot, bytes.Repeat([]byte{0xFF}, 0x10000-len(boot))...)
		return os.WriteFile(a[3], append(b, img...), 0o644)
	case len(a) == 3 && a[0] == "check":
		pub := []byte(devKey().Public().(ed25519.PublicKey))
		if a[1] != "dev" {
			c, err := os.ReadFile(a[1])
			if err != nil {
				return err
			}
			pub = nil
			for _, m := range regexp.MustCompile(`0x([0-9a-f]{2}),`).FindAllSubmatch(c, -1) {
				x, _ := hex.DecodeString(string(m[1]))
				pub = append(pub, x...)
			}
			if len(pub) != 32 {
				return errors.New("no key in " + a[1])
			}
		}
		b, err := os.ReadFile(a[2])
		if err != nil {
			return err
		}
		if len(b) <= header || int(binary.LittleEndian.Uint32(b[20:])) != len(b)-header {
			return errors.New("wrong size")
		}
		d := sha256.Sum256(b[header:])
		if !ed25519.Verify(pub, b[:signed], b[signed:header]) || !bytes.Equal(d[:], b[24:56]) {
			return errors.New("BAD signature")
		}
		fmt.Printf("good signature, version %d.%d.%d\n", b[14], b[13], b[12])
		return nil
	}
	return errors.New("usage: coldvault-sign keygen <private> <release_key.c> | sign <private|dev> <code.bin> <version> <floor> <out.cvf> | check <release_key.c|dev> <file.cvf> | pack <boot.bin> <file.cvf> <factory.bin> | genuine-key <private> <genuine_key.c> <maker.pub> | certify <private|dev>")
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "coldvault-sign:", err)
		os.Exit(1)
	}
}
