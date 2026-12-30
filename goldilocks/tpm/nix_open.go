//go:build !windows

// Package tpm seals the mesh master key to this node's TPM, so the copy
// stored on disk cannot be opened on any other machine.
package tpm

import (
	"io"

	"github.com/google/go-tpm/legacy/tpm2"
)

func openDevice(path string) (io.ReadWriteCloser, error) {
	return tpm2.OpenTPM(path)
}
