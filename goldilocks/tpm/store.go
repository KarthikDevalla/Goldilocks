// Package tpm seals the mesh master key to this node's TPM, so the copy
// stored on disk cannot be opened on any other machine.
package tpm

import (
	"errors"
	"fmt"
	"io"

	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/tpmutil/mssim"
)

const (
	DefaultTPMDevice     = "/dev/tpmrm0"
	DefaultSimulatorHost = "127.0.0.1"
	DefaultSimulatorPort = 2321
)

var DefaultPCRs = []int{7}

type Backend uint8

const (
	BackendLinux Backend = iota
	BackendSimulator
)

type Config struct {
	Backend   Backend
	TPMDevice string

	SimulatorHost string
	SimulatorPort uint16
	StateDir      string
	PCRs          []int
}

type Store struct {
	rw       io.ReadWriteCloser
	statedir string
	pcrs     []int
}

func Open(cfg Config) (*Store, error) {
	var (
		rw  io.ReadWriteCloser
		err error
	)
	switch cfg.Backend {
	case BackendLinux:
		device := cfg.TPMDevice
		if device == "" {
			device = DefaultTPMDevice
		}
		if rw, err = openDevice(device); err != nil {
			return nil, fmt.Errorf("Cannot open the TPM to perfrom the required operation, failed with %w", err)
		}
	case BackendSimulator:
		port, host := cfg.SimulatorPort, cfg.SimulatorHost
		if host == "" {
			host = DefaultSimulatorHost
		}

		if port == 0 {
			port = DefaultSimulatorPort
		}

		rw, err = mssim.Open(mssim.Config{
			CommandAddress:  fmt.Sprintf("%s:%d", host, port),
			PlatformAddress: fmt.Sprintf("%s:%d", host, port+1),
		})
		if err != nil {
			return nil, fmt.Errorf("Cannot simulate the TPM device opening, failed with: %w", err)
		}

		if err := tpm2.Startup(rw, tpm2.StartupClear); err != nil {
			var tpmErr tpm2.Error
			if !errors.As(err, &tpmErr) || tpmErr.Code != tpm2.RCInitialize {
				rw.Close()
				return nil, fmt.Errorf("TPM2_Startup: %w", err)
			}
		}
	default:
		return nil, fmt.Errorf("Unsupported TPM Backend:%d", cfg.Backend)
	}
	return newStore(rw, cfg.StateDir, cfg.PCRs), nil
}

func newStore(rw io.ReadWriteCloser, statedir string, pcrs []int) *Store {
	if statedir == "" {
		statedir = DefaultStateDir
	}
	if len(pcrs) == 0 {
		pcrs = DefaultPCRs
	}
	return &Store{rw: rw, statedir: statedir, pcrs: pcrs}
}

func (s *Store) Close() error {
	if s == nil || s.rw == nil {
		return nil
	}

	err := s.rw.Close()

	s.rw = nil
	if err != nil {
		return fmt.Errorf("Close TPM transport: %w", err)
	}
	return nil
}
