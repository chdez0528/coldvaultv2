//go:build !windows

package device

import (
	"errors"
	"time"
)

func openRadio(time.Duration) (link, error) {
	return nil, errors.New("Bluetooth is only supported on Windows for now")
}
