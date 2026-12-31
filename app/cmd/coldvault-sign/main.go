// Command coldvault-sign makes the maker's signing key and signs firmware.
//
//	coldvault-sign keygen <private key file> <release_key.c>
//	coldvault-sign keygen-slh <private key file> <release_slh_key.c>
//	coldvault-sign sign <private key file | dev> <slh private key file | dev> <code.bin> <major.minor.patch> <floor> <out.cvf>
//	coldvault-sign check <release_key.c | dev> <release_slh_key.c | dev> <file.cvf>
//	coldvault-sign compare <release_key.c | dev> <release_slh_key.c | dev> <released file> <boot.bin> <code.bin> <major.minor.patch>
//	coldvault-sign pack <boot.bin> <file.cvf> <factory.bin>
//	coldvault-sign genuine-key <private key file> <genuine_key.c> <maker.pub>
//	coldvault-sign genuine-key-slh <private key file> <genuine_slh_key.c> <maker-slh.pub>
//	coldvault-sign certify <private key file | dev> <slh private key file | dev>     (device connected by USB)
//
// Firmware carries two signatures, and a device wants both: Ed25519, and SLH-DSA
// (FIPS 205), which is meant to hold against quantum computers.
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
	"coldvault/app/internal/slh"
)

const (
	header = 9216
	signed = 960
	slhAt  = 1024 // Ed25519 fills the 64 bytes before it
	magic  = 0x32465643
	hw     = 0x35385543
	slot   = 0xE0000

	bootSize = 0x10000 // the bootloader's place in a factory file
)

// The development key is public on purpose. A release bootloader refuses it.
func devKey() ed25519.PrivateKey {
	s := sha256.Sum256([]byte("ColdVault development key, public on purpose"))
	return ed25519.NewKeyFromSeed(s[:])
}

func devSLH() *slh.Private {
	return slh.DevKey("ColdVault development SLH-DSA key, public on purpose")
}

func keyC(pub []byte) string {
	return cArray(pub, "The bootloader runs only what this key signed.", "cv_release_key")
}
func slhC(pub []byte) string {
	return cArray(pub, "SLH-DSA-SHA2-128s. The bootloader runs only what this key signed as well.", "cv_release_slh_key")
}
func genuineSLHC(pub []byte) string {
	return cArray(pub, "SLH-DSA-SHA2-128s. Certifies device identities as well.", "cv_genuine_slh_key")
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

func privateSLH(f string) (*slh.Private, error) {
	if f == "dev" {
		return devSLH(), nil
	}
	b, err := os.ReadFile(f)
	if err != nil {
		return nil, err
	}
	return slh.Parse(string(b))
}

// certify signs the identity of the one device that is plugged in.
func certify(f, f2 string) error {
	k, k2 := genuine.DevKey(), genuine.DevKeySLH()
	if (f == "dev") != (f2 == "dev") {
		return errors.New("use dev for both keys or for neither")
	}
	if f != "dev" {
		var err error
		if k, err = private(f); err != nil {
			return err
		}
		if k2, err = privateSLH(f2); err != nil {
			return err
		}
	}
	d, err := device.OpenUSB()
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
	c, c2, err := genuine.Certify(k, k2, r, n)
	if err != nil {
		return err
	}
	if r[73] == 1 {
		return errors.New("this device already has a certificate")
	}
	if err := d.Certify(c, c2); err != nil {
		return err
	}
	if r, err = d.Identity(n); err != nil {
		return err
	}
	if _, err := genuine.Check(k.Public().(ed25519.PublicKey), k2.Public(), r, n, d.Certificate); err != nil {
		return err
	}
	fmt.Printf("device %x certified\n", r[:8])
	return nil
}

// image is a signed firmware file, with the signatures still empty.
func image(code []byte, v, floor uint32) ([]byte, error) {
	for len(code)%16 != 0 {
		code = append(code, 0xFF)
	}
	if len(code) < 1024 || len(code) > slot-header {
		return nil, errors.New("the image does not fit")
	}
	h := make([]byte, header)
	for i, x := range []uint32{magic, header, hw, v, floor, uint32(len(code))} {
		binary.LittleEndian.PutUint32(h[4*i:], x)
	}
	d := sha256.Sum256(code)
	copy(h[24:], d[:])
	return append(h, code...), nil
}

func padBoot(boot []byte) ([]byte, error) {
	if len(boot) > bootSize {
		return nil, errors.New("the bootloader is too big")
	}
	return append(boot, bytes.Repeat([]byte{0xFF}, bootSize-len(boot))...), nil
}

func public(f string) (ed25519.PublicKey, error) {
	if f == "dev" {
		return devKey().Public().(ed25519.PublicKey), nil
	}
	return readKeyC(f, "cv_release_key")
}
func publicSLH(f string) ([]byte, error) {
	if f == "dev" {
		return devSLH().Public(), nil
	}
	return readKeyC(f, "cv_release_slh_key")
}
func readKeyC(f, name string) ([]byte, error) {
	c, err := os.ReadFile(f)
	if err != nil {
		return nil, err
	}
	if !bytes.Contains(c, []byte("const uint8_t "+name+"[32] = {")) {
		return nil, errors.New("no " + name + " in " + f)
	}
	var pub []byte
	for _, m := range regexp.MustCompile(`0x([0-9a-f]{2}),`).FindAllSubmatch(c, -1) {
		x, _ := hex.DecodeString(string(m[1]))
		pub = append(pub, x...)
	}
	if len(pub) != 32 {
		return nil, errors.New("no key in " + f)
	}
	return pub, nil
}

// released reads a firmware file and checks both signatures. A factory file holds
// the bootloader in front, which comes back on its own; it has no signature.
func released(key, slhKey, f string) (boot, img []byte, err error) {
	pub, err := public(key)
	if err != nil {
		return nil, nil, err
	}
	pub2, err := publicSLH(slhKey)
	if err != nil {
		return nil, nil, err
	}
	b, err := os.ReadFile(f)
	if err != nil {
		return nil, nil, err
	}
	is := func(b []byte) bool { return len(b) > header && binary.LittleEndian.Uint32(b) == magic }
	if !is(b) && len(b) > bootSize && is(b[bootSize:]) {
		boot, b = b[:bootSize], b[bootSize:]
	}
	if !is(b) {
		return nil, nil, errors.New("not a ColdVault firmware file")
	}
	if int(binary.LittleEndian.Uint32(b[20:])) != len(b)-header {
		return nil, nil, errors.New("wrong size")
	}
	d := sha256.Sum256(b[header:])
	end := slhAt + slh.Size
	if !ed25519.Verify(pub, b[:signed], b[signed:slhAt]) || !slh.Verify(pub2, slh.Firmware, b[:signed], b[slhAt:end]) ||
		!bytes.Equal(b[end:header], make([]byte, header-end)) || !bytes.Equal(d[:], b[24:56]) {
		return nil, nil, errors.New("BAD signature")
	}
	return boot, b, nil
}

// compare says whether a released file is what this source builds. Only the
// signatures and the oldest version it still allows can differ from the build.
func compare(key, slhKey, file, bootFile, codeFile, ver string) error {
	boot, img, err := released(key, slhKey, file)
	if err != nil {
		return err
	}
	v, err := version(ver)
	if err != nil {
		return err
	}
	if x := binary.LittleEndian.Uint32(img[12:]); x != v {
		return fmt.Errorf("the file is version %d.%d.%d, this source is %s: check out the source of that version", x>>16, x>>8&255, x&255, ver)
	}
	code, err := os.ReadFile(codeFile)
	if err != nil {
		return err
	}
	floor := binary.LittleEndian.Uint32(img[16:])
	want, err := image(code, v, floor)
	if err != nil {
		return err
	}
	if !bytes.Equal(want[:signed], img[:signed]) || !bytes.Equal(want[header:], img[header:]) {
		return errors.New("DIFFERENT: the app in this file is not what this source builds")
	}
	what := "app"
	if boot != nil {
		b, err := os.ReadFile(bootFile)
		if err != nil {
			return err
		}
		if b, err = padBoot(b); err != nil {
			return err
		}
		if !bytes.Equal(b, boot) {
			return errors.New("DIFFERENT: the bootloader in this file is not what this source builds")
		}
		what = "bootloader and app"
	}
	if key == "dev" {
		fmt.Println("This is a development build, signed with the public key. Never for real money.")
	}
	fmt.Printf("MATCH: the %s, version %s, are exactly what this source builds. Good signatures. Refuses versions before %d.%d.%d.\n", what, ver, floor>>16, floor>>8&255, floor&255)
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
	case len(a) == 3 && a[0] == "keygen-slh", len(a) == 4 && a[0] == "genuine-key-slh":
		if _, err := os.Stat(a[2]); err == nil {
			return errors.New(a[2] + " exists already: a key was made before")
		}
		k, err := slh.NewKey()
		if err != nil {
			return err
		}
		f, err := os.OpenFile(a[1], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if _, err = f.WriteString(k.Text()); err == nil {
			err = f.Close()
		}
		if err != nil {
			return err
		}
		if a[0] == "genuine-key-slh" {
			if err := os.WriteFile(a[3], []byte(hex.EncodeToString(k.Public())+"\n"), 0o644); err != nil {
				return err
			}
			return os.WriteFile(a[2], []byte(genuineSLHC(k.Public())), 0o644)
		}
		return os.WriteFile(a[2], []byte(slhC(k.Public())), 0o644)
	case len(a) == 3 && a[0] == "certify":
		return certify(a[1], a[2])
	case len(a) == 2 && a[0] == "devgenuine-slh":
		return os.WriteFile(a[1], []byte(genuineSLHC(genuine.DevKeySLH().Public())), 0o644)
	case len(a) == 3 && a[0] == "devcert-slh": // for tests/board: the public key signs a digest
		h, err := hex.DecodeString(a[1])
		if err != nil {
			return err
		}
		s, err := genuine.DevKeySLH().Sign(slh.Device, h)
		if err != nil {
			return err
		}
		return os.WriteFile(a[2], s, 0o644)
	case len(a) == 2 && a[0] == "devgenuine":
		return os.WriteFile(a[1], []byte(genuineC(genuine.DevKey().Public().(ed25519.PublicKey))), 0o644)
	case len(a) == 2 && a[0] == "devkey":
		return os.WriteFile(a[1], []byte(keyC(devKey().Public().(ed25519.PublicKey))), 0o644)
	case len(a) == 2 && a[0] == "devkey-slh":
		return os.WriteFile(a[1], []byte(slhC(devSLH().Public())), 0o644)
	case len(a) == 7 && a[0] == "sign":
		k, err := private(a[1])
		if err != nil {
			return err
		}
		k2, err := privateSLH(a[2])
		if err != nil {
			return err
		}
		code, err := os.ReadFile(a[3])
		if err != nil {
			return err
		}
		v, err := version(a[4])
		if err != nil {
			return err
		}
		fl, err := version(a[5])
		if err != nil {
			return err
		}
		if fl > v {
			return errors.New("the floor is above the version")
		}
		img, err := image(code, v, fl)
		if err != nil {
			return err
		}
		s, err := k2.Sign(slh.Firmware, img[:signed])
		if err != nil {
			return err
		}
		copy(img[signed:], ed25519.Sign(k, img[:signed]))
		copy(img[slhAt:], s)
		return os.WriteFile(a[6], img, 0o644)
	case len(a) == 7 && a[0] == "compare":
		return compare(a[1], a[2], a[3], a[4], a[5], a[6])
	case len(a) == 4 && a[0] == "pack": // first programming of a blank board
		boot, err := os.ReadFile(a[1])
		if err != nil {
			return err
		}
		img, err := os.ReadFile(a[2])
		if err != nil {
			return err
		}
		if boot, err = padBoot(boot); err != nil {
			return err
		}
		return os.WriteFile(a[3], append(boot, img...), 0o644)
	case len(a) == 4 && a[0] == "check":
		_, b, err := released(a[1], a[2], a[3])
		if err != nil {
			return err
		}
		fmt.Printf("good signatures, version %d.%d.%d\n", b[14], b[13], b[12])
		return nil
	}
	return errors.New("usage: coldvault-sign keygen <private> <release_key.c> | keygen-slh <private> <release_slh_key.c> | sign <private|dev> <slh private|dev> <code.bin> <version> <floor> <out.cvf> | check <release_key.c|dev> <release_slh_key.c|dev> <file.cvf> | compare <release_key.c|dev> <release_slh_key.c|dev> <released file> <boot.bin> <code.bin> <version> | pack <boot.bin> <file.cvf> <factory.bin> | genuine-key <private> <genuine_key.c> <maker.pub> | genuine-key-slh <private> <genuine_slh_key.c> <maker-slh.pub> | certify <private|dev> <slh private|dev>")
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "coldvault-sign:", err)
		os.Exit(1)
	}
}
