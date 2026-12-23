//go:build windows

package tpm

import (
	"errors"
	"io"
)

func openDevice(path string) (io.ReadWriteCloser, error) {
	return nil, errors.New("TPM backend is only supported on Linux")
}
