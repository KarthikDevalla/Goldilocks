// Package tpm seals the mesh master key to this node's TPM, so the copy
// stored on disk cannot be opened on any other machine.
package tpm

import (
	"os"
	"path/filepath"
	"strconv"

	"goldilocks/durable"
)

const DefaultStateDir = "/var/lib/goldilocks/master-keys"

func currentVersionPath(statedir string) string {
	return filepath.Join(statedir, "current")
}

func VersionDir(statedir string, version uint32) string {
	return filepath.Join(statedir, "v"+strconv.FormatUint(uint64(version), 10))
}

func SealedKeyPath(statedir string, version uint32) string {
	return filepath.Join(VersionDir(statedir, version), "sealed")
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// The directory may be new: make its own entry durable too.
	if err := durable.SyncDir(filepath.Dir(dir)); err != nil {
		return err
	}
	return durable.WriteFile(path, data, 0o600)
}
