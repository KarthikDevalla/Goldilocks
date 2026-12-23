package main

// NATS users and permissions: two kinds of badge.
//
//	goldilocks-worker   the node's own worker: full access, including JetStream.
//	                    Its password is created on the node and never leaves it.
//	goldilocks-visitor  every other connection, automatically (no_auth_user):
//	                    may only send requests to the workers and receive
//	                    replies. No JetStream, no listening to requests, no
//	                    posting into other clients' inboxes.
//
// Visitors may still read every inbox (NATS cannot limit one shared badge to
// each client's own inbox), which is why worker replies are sealed.
//
// The rules live in /etc/nats/auth.conf, which nats.conf includes. Each node
// writes its own with 'goldilocks nats-auth', so the worker's password never
// travels over SSH.

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/crypto/bcrypt"
)

const (
	natsConfDir        = "/etc/nats"
	natsAuthFileName   = "auth.conf"
	workerPassFileName = "worker.pass"
	natsAuthFile       = natsConfDir + "/" + natsAuthFileName
	workerPassFile     = natsConfDir + "/" + workerPassFileName

	natsWorkerUser  = "goldilocks-worker"
	natsVisitorUser = "goldilocks-visitor"
)

const natsAuthTemplate = `# Written by 'goldilocks nats-auth' on every deploy. Do not edit.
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
`

// ensureNATSAuth runs ON THE NODE ('goldilocks nats-auth'). It keeps the
// worker's password (creating it the first time) and rewrites auth.conf.
func ensureNATSAuth(dir, mesh string) error {
	if !meshNamePattern.MatchString(mesh) {
		return fmt.Errorf("Invalid mesh name '%s'", mesh)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	passPath := filepath.Join(dir, workerPassFileName)
	pass, err := os.ReadFile(passPath)
	if errors.Is(err, fs.ErrNotExist) {
		if pass, err = randomPassword(); err != nil {
			return err
		}
		if err := writeFileAtomic(passPath, pass, 0o600); err != nil {
			return err
		}
	} else if err != nil {
		return fmt.Errorf("Cannot read the worker password: %w", err)
	}
	pass = bytes.TrimSpace(pass)
	defer clear(pass)
	if len(pass) == 0 {
		return fmt.Errorf("%s is empty", passPath)
	}
	// NATS stores only a bcrypt hash of the worker's password. The visitor
	// has no password: it is the badge every connection gets automatically
	// (no_auth_user), so there is nothing to protect with one.
	workerHash, err := bcrypt.GenerateFromPassword(pass, bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	conf := fmt.Sprintf(natsAuthTemplate, natsWorkerUser, workerHash, natsVisitorUser, workerSubject(mesh, "*"))
	return writeFileAtomic(filepath.Join(dir, natsAuthFileName), []byte(conf), 0o600)
}

// readWorkerPassword is used by the worker to log in to its own node.
func readWorkerPassword(dir string) (string, error) {
	pass, err := os.ReadFile(filepath.Join(dir, workerPassFileName))
	if err != nil {
		return "", fmt.Errorf("Cannot read the worker's NATS password: %w", err)
	}
	return string(bytes.TrimSpace(pass)), nil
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


func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	os.Remove(tmp) // a leftover from a crash could carry other permissions
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

