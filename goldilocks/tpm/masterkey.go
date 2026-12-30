// Package tpm seals the mesh master key to this node's TPM, so the copy
// stored on disk cannot be opened on any other machine.
package tpm

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"

	"github.com/google/go-tpm-tools/client"
	pb "github.com/google/go-tpm-tools/proto/tpm"
	"github.com/google/go-tpm/legacy/tpm2"
	"google.golang.org/protobuf/proto"
)

var ErrNoMasterKey = errors.New("No master key on this node")

func (s *Store) currentVersion() (uint32, error) {
	data, err := os.ReadFile(currentVersionPath(s.statedir))
	if errors.Is(err, fs.ErrNotExist) {
		return 0, ErrNoMasterKey
	}
	if err != nil {
		return 0, fmt.Errorf("Cannot read current master key version: %w", err)
	}
	version, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 32)
	if err != nil || version == 0 {
		return 0, fmt.Errorf("Invalid current master key version: %q", data)
	}
	return uint32(version), nil
}

func (s *Store) sealandSave(key []byte, version uint32) error {
	if s == nil || s.rw == nil {
		return errors.New("TPM store is not open")
	}
	if len(key) != 32 {
		return fmt.Errorf("Got a key length of %d bytes, but expected 32 bytes", len(key))
	}
	if version == 0 {
		return errors.New("Master key version cannot be 0")
	}

	srk, err := client.StorageRootKeyECC(s.rw)
	if err != nil {
		return fmt.Errorf("Cannot load the TPM storage root key: %w", err)
	}
	defer srk.Close()

	sealed, err := srk.Seal(key, client.SealOpts{Current: tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: s.pcrs}})
	if err != nil {
		return fmt.Errorf("Cannot seal the master key: %w", err)
	}
	blob, err := proto.Marshal(sealed)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(SealedKeyPath(s.statedir, version), blob); err != nil {
		return fmt.Errorf("Cannot write sealed master key v%d: %w", version, err)
	}

	current, err := s.currentVersion()
	if errors.Is(err, ErrNoMasterKey) || (err == nil && current < version) {
		return s.writeCurrentVersion(version)
	}
	return err
}

func (s *Store) GetCurrentMasterKey() ([]byte, uint32, error) {
	version, err := s.currentVersion()
	if err != nil {
		return nil, 0, err
	}
	masterkey, err := s.GetMasterKey(version)
	if err != nil {
		return nil, 0, err
	}
	return masterkey, version, nil
}

func (s *Store) GetMasterKey(version uint32) ([]byte, error) {
	if s == nil || s.rw == nil {
		return nil, errors.New("TPM store is not open")
	}
	if version == 0 {
		return nil, errors.New("Master key version cannot be 0")
	}

	blob, err := os.ReadFile(SealedKeyPath(s.statedir, version))
	if err != nil {
		return nil, fmt.Errorf("Cannot read sealed blob for master key version %d: %w", version, err)
	}

	var sealed pb.SealedBytes
	if err := proto.Unmarshal(blob, &sealed); err != nil {
		return nil, fmt.Errorf("Cannot unpack the sealed master key: %w", err)
	}

	srk, err := client.StorageRootKeyECC(s.rw)
	if err != nil {
		return nil, fmt.Errorf("Cannot load the TPM storage root key: %w", err)
	}
	defer srk.Close()

	masterKey, err := srk.Unseal(&sealed, client.UnsealOpts{})
	if err != nil {
		return nil, fmt.Errorf("Unsealing master key v%d failed: the PCRs may have changed (e.g. a Secure Boot update), "+
			"or this is not the TPM it was sealed on. Re-import the key from the backup: %w", version, err)
	}
	if len(masterKey) != 32 {
		clear(masterKey)
		return nil, fmt.Errorf("Invalid master key load: got %d bytes, expected 32", len(masterKey))
	}
	return masterKey, nil
}

func (s *Store) writeCurrentVersion(version uint32) error {
	data := []byte(strconv.FormatUint(uint64(version), 10))
	if err := writeFileAtomic(currentVersionPath(s.statedir), data); err != nil {
		return fmt.Errorf("Cannot write the current master key version: %w", err)
	}
	return nil
}

// ImportMasterKey seals a key from the backup. Importing the same key again
// does nothing; a different key for an existing version is refused, so a
// mistaken cluster-init cannot wipe a live mesh. A blob that can no longer
// be unsealed (TPM state changed) is replaced: that is the recovery path.
func (s *Store) ImportMasterKey(key []byte, version uint32) error {
	existing, err := s.GetMasterKey(version)
	if err == nil {
		defer clear(existing)
		if subtle.ConstantTimeCompare(existing, key) == 1 {
			return nil
		}
		return fmt.Errorf("This node already holds a different master key v%d; refusing to overwrite it", version)
	}
	return s.sealandSave(key, version)
}
