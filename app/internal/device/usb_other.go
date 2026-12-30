//go:build !windows

package device

import "errors"

func openUSB() (link, error) { return nil, errors.New("USB is only supported on Windows for now") }
