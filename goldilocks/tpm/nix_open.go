//go:build !windows

package tpm

import (
	"github.com/google/go-tpm/legacy/tpm2"
	"io"
)

func openDevice(path string) (io.ReadWriteCloser, error) {
	return tpm2.OpenTPM(path)
}
