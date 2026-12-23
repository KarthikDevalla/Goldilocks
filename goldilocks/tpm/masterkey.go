package tpm

import (
	"crypto/rand"
	"errors"
	"fmt"
	"github.com/google/go-tpm-tools/client"
	pb "github.com/google/go-tpm-tools/proto/tpm"
	"github.com/google/go-tpm/legacy/tpm2"
	"google.golang.org/protobuf/proto"
	"io/fs"
	"os"
	"strconv"
	"strings"
)

var NoMasterKey = errors.New("No master key on this node")

func (s *Store) currentVersion() (uint32, error) {
	data, err := os.ReadFile(currentVersionPath(s.statedir))
	if errors.Is(err, fs.ErrNotExist) {
		return 0, NoMasterKey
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

func generateKey() ([]byte, error) {
	key := make([]byte, 32) //256 bits

	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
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
		return fmt.Errorf("Cannot load tpm storage rook key:%w", err)
	}
	defer srk.Close()

	sealed, err := srk.Seal(key, client.SealOpts{Current: tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: s.pcrs}})
	if err != nil {
		return fmt.Errorf("Cannot seal the master key, failed with error:%w", err)
	}
	blob, err := proto.Marshal(sealed)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(SealedKeyPath(s.statedir, version), blob); err != nil {
		return fmt.Errorf("Cannot write the sealed master key version: %d, failed with: %w", version, err)
	}

	current, err := s.currentVersion()
	if errors.Is(err, NoMasterKey) || (err == nil && current < version) {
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
		return nil, fmt.Errorf("Cannot unpack selaed objects: %w", err)
	}

	srk, err := client.StorageRootKeyECC(s.rw)
	if err != nil {
		return nil, fmt.Errorf("Cannot load tpm storage rook key:%w", err)
	}
	defer srk.Close()

	masterKey, err := srk.Unseal(&sealed, client.UnsealOpts{})
	if err != nil {
		return nil, fmt.Errorf("Unsealing master key version: %d failed, perhaps the PCRs chnages or this is not an original TPM?: %w", version, err)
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
		return fmt.Errorf("Cannot write the current master version to the state: %w", err)
	}
	return nil
}

func (s *Store) CreateMasterKey() ([]byte, uint32, error) {
	if _, err := s.currentVersion(); err == nil {
		return nil, 0, errors.New("Master key already exists")
	} else if !errors.Is(err, NoMasterKey) {
		return nil, 0, err
	}

	masterKey, err := generateKey()
	if err != nil {
		return nil, 0, fmt.Errorf("Master Key generation failure: %w", err)
	}

	if err := s.sealandSave(masterKey, 1); err != nil {
		clear(masterKey)
		return nil, 0, err
	}
	return masterKey, 1, nil

}

func (s *Store) ImportMasterKey(key []byte, version uint32) error {
	return s.sealandSave(key, version)
}

func (s *Store) RotateMasterKey() ([]byte, uint32, error) {
	current, err := s.currentVersion()
	if err != nil {
		return nil, 0, err
	}

	key, err := generateKey()
	if err != nil {
		return nil, 0, fmt.Errorf("Cannot generate a new master key at the moment: %w", err)
	}

	if err := s.sealandSave(key, current+1); err != nil {
		clear(key)
		return nil, 0, err
	}
	return key, current + 1, nil
}
