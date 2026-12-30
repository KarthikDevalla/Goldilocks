package main

// NATS logins: three kinds of badge.
//
//	goldilocks-worker   the node's own worker: full access, including JetStream.
//	goldilocks-visitor  every other connection, automatically (no_auth_user):
//	                    may only send requests to the workers and receive
//	                    replies. No JetStream, no listening to requests, no
//	                    posting into other clients' inboxes.
//	goldilocks-system   the system account. Used only by 'goldilocks
//	                    peer-remove' on a node, to make JetStream forget a
//	                    removed server. Nothing else logs in with it.
//
// The worker and system passwords are created on each node in root-only
// files and never leave it; auth.conf holds only their bcrypt hashes.
//
// The worker and visitor stay in the authorization block, so they stay in
// the global account, where the vaults are. The accounts block declares
// only the system account.
//
// Visitors may still read every inbox (NATS cannot limit one shared badge to
// each client's own inbox), which is why worker replies are sealed.
//
// system_account cannot be changed by a config reload: a mesh deployed
// before the system login existed needs one NATS restart per node.

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"goldilocks/durable"

	"golang.org/x/crypto/bcrypt"
)

const (
	natsConfDir        = "/etc/nats"
	natsAuthFileName   = "auth.conf"
	workerPassFileName = "worker.pass"
	systemPassFileName = "system.pass"
	natsAuthFile       = natsConfDir + "/" + natsAuthFileName
	workerPassFile     = natsConfDir + "/" + workerPassFileName
	systemPassFile     = natsConfDir + "/" + systemPassFileName

	natsWorkerUser    = "goldilocks-worker"
	natsVisitorUser   = "goldilocks-visitor"
	natsSystemUser    = "goldilocks-system"
	natsSystemAccount = "SYS"
)

const natsAuthTemplate = `# Written by 'goldilocks nats-setup' on every deploy. Do not edit.
authorization {
	users = [
		{
			user: "%[1]s"
			password: "%[2]s"
			permissions: {
				publish: ">"
				subscribe: ">"
			}
		}
		{
			user: "%[3]s"
			permissions: {
				publish: { allow: ["%[4]s"] }
				subscribe: { allow: ["_INBOX.>"] }
			}
		}
	]
}
no_auth_user: "%[3]s"

accounts {
	%[5]s: {
		users: [
			{ user: "%[6]s", password: "%[7]s" }
		]
	}
}
system_account: "%[5]s"
`

// ensureNATSAuth writes auth.conf, keeping the worker and system passwords
// (creating them the first time). Called by setupNATS.
func ensureNATSAuth(dir, mesh string, natsGID int) error {
	if !meshNamePattern.MatchString(mesh) {
		return fmt.Errorf("Invalid mesh name '%s'", mesh)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	workerHash, err := passwordHash(filepath.Join(dir, workerPassFileName))
	if err != nil {
		return err
	}
	systemHash, err := passwordHash(filepath.Join(dir, systemPassFileName))
	if err != nil {
		return err
	}
	conf := fmt.Sprintf(natsAuthTemplate,
		natsWorkerUser, workerHash, natsVisitorUser, workerSubject(mesh, "*"),
		natsSystemAccount, natsSystemUser, systemHash)
	path := filepath.Join(dir, natsAuthFileName)
	if err := durable.WriteFile(path, []byte(conf), 0o640); err != nil {
		return err
	}
	// NATS reads auth.conf as the nats user. The hashes in it are all NATS
	// ever sees of the passwords: worker.pass and system.pass stay root-only.
	return os.Chown(path, 0, natsGID)
}

// passwordHash returns the bcrypt hash of the password stored at path,
// creating a random password there first if the file does not exist yet.
func passwordHash(path string) ([]byte, error) {
	pass, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		if pass, err = randomPassword(); err != nil {
			return nil, err
		}
		if err := durable.WriteFile(path, pass, 0o600); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, fmt.Errorf("Cannot read %s: %w", path, err)
	}
	defer clear(pass)
	pass = bytes.TrimSpace(pass)
	if len(pass) == 0 {
		return nil, fmt.Errorf("%s is empty", path)
	}
	return bcrypt.GenerateFromPassword(pass, bcrypt.DefaultCost)
}

// readPassword reads a password file written by ensureNATSAuth.
func readPassword(path string) (string, error) {
	pass, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("Cannot read the NATS password in %s: %w", path, err)
	}
	return string(bytes.TrimSpace(pass)), nil
}

// readWorkerPassword is used by the worker to log in to its own node.
func readWorkerPassword(dir string) (string, error) {
	return readPassword(filepath.Join(dir, workerPassFileName))
}

func randomPassword() ([]byte, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	out := make([]byte, hex.EncodedLen(len(raw)))
	hex.Encode(out, raw)
	clear(raw)
	return out, nil
}
