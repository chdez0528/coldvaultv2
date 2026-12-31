//go:build windows

package device

import (
	"errors"
	"syscall"
	"unsafe"

	"coldvault/app/internal/wire"

	"golang.org/x/sys/windows"
)

// USB HID through the Windows system DLLs. Not yet tested against a real board.
const vid, pid = 0x1209, 0xC01D

var (
	// From the Windows system folder only, never from the app's own folder.
	setupapi  = windows.NewLazySystemDLL("setupapi.dll")
	hid       = windows.NewLazySystemDLL("hid.dll")
	getGUID   = hid.NewProc("HidD_GetHidGuid")
	getAttrs  = hid.NewProc("HidD_GetAttributes")
	classDevs = setupapi.NewProc("SetupDiGetClassDevsW")
	enumIface = setupapi.NewProc("SetupDiEnumDeviceInterfaces")
	detail    = setupapi.NewProc("SetupDiGetDeviceInterfaceDetailW")
	destroy   = setupapi.NewProc("SetupDiDestroyDeviceInfoList")
)

type ifaceData struct {
	size     uint32
	guid     [16]byte
	flags    uint32
	reserved uintptr
}
type attrs struct {
	size          uint32
	vid, pid, ver uint16
}

// Two handles: a pending read on a synchronous handle would block every write.
type hidLink struct{ r, w syscall.Handle }

func openUSB() (link, error) {
	var g [16]byte
	getGUID.Call(uintptr(unsafe.Pointer(&g)))
	set, _, _ := classDevs.Call(uintptr(unsafe.Pointer(&g)), 0, 0, 0x12) // PRESENT | DEVICEINTERFACE
	if set == ^uintptr(0) {
		return nil, errors.New("cannot list USB devices")
	}
	defer destroy.Call(set)
	for i := uintptr(0); ; i++ {
		var d ifaceData
		d.size = uint32(unsafe.Sizeof(d))
		if r, _, _ := enumIface.Call(set, 0, uintptr(unsafe.Pointer(&g)), i, uintptr(unsafe.Pointer(&d))); r == 0 {
			return nil, errors.New("no ColdVault on USB")
		}
		var need uint32
		detail.Call(set, uintptr(unsafe.Pointer(&d)), 0, 0, uintptr(unsafe.Pointer(&need)), 0)
		if need < 8 || need > 4096 {
			continue
		}
		buf := make([]uint16, need/2+2)
		*(*uint32)(unsafe.Pointer(&buf[0])) = 8 // sizeof on 64-bit Windows
		if r, _, _ := detail.Call(set, uintptr(unsafe.Pointer(&d)), uintptr(unsafe.Pointer(&buf[0])), uintptr(need), 0, 0); r == 0 {
			continue
		}
		// Open without access first: keyboards and mice refuse anything more.
		h, err := syscall.CreateFile(&buf[2], 0, 3, nil, syscall.OPEN_EXISTING, 0, 0)
		if err != nil {
			continue
		}
		var a attrs
		a.size = uint32(unsafe.Sizeof(a))
		r, _, _ := getAttrs.Call(uintptr(h), uintptr(unsafe.Pointer(&a)))
		syscall.CloseHandle(h)
		if r == 0 || a.vid != vid || a.pid != pid {
			continue
		}
		rd, err := syscall.CreateFile(&buf[2], syscall.GENERIC_READ, 3, nil, syscall.OPEN_EXISTING, 0, 0)
		if err != nil {
			return nil, err
		}
		wr, err := syscall.CreateFile(&buf[2], syscall.GENERIC_WRITE, 3, nil, syscall.OPEN_EXISTING, 0, 0)
		if err != nil {
			syscall.CloseHandle(rd)
			return nil, err
		}
		return hidLink{rd, wr}, nil
	}
}

func (l hidLink) Send(p wire.Packet) error {
	var n uint32
	return syscall.WriteFile(l.w, append([]byte{0}, p[:]...), &n, nil)
}
func (l hidLink) Recv() (p wire.Packet, err error) {
	b := make([]byte, wire.Size+1)
	var n uint32
	if err = syscall.ReadFile(l.r, b, &n, nil); err == nil && n != wire.Size+1 {
		err = errors.New("short USB read")
	}
	copy(p[:], b[1:])
	return
}
func (l hidLink) Close() error {
	syscall.CancelIoEx(l.r, nil)
	syscall.CloseHandle(l.w)
	return syscall.CloseHandle(l.r)
}
