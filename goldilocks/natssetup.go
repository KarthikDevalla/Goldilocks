package main

// Setting up NATS on a node ('goldilocks nats-setup', run as root over SSH
// by every deploy).
//
// NATS is the only part of goldilocks that faces the network, so it runs as
// its own unprivileged 'nats' user instead of root. It may read its config,
// its TLS certificate and key, and the password hashes in auth.conf, and it
// may write only its data folder. It cannot read the worker and system
// passwords, the locked CA key, the sealed master key or the TPM, so even a
// NATS taken over through a bug cannot reach the keys to the secrets.

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strconv"

	"goldilocks/durable"
)

const (
	natsUser        = "nats"
	natsStateDir    = "/var/lib/nats" // created and handed to the nats user by systemd
	natsServicePath = "/etc/systemd/system/nats.service"
)

const natsServiceUnit = `[Unit]
Description=NATS Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=nats
Group=nats
ExecStart=/usr/local/bin/nats-server -c /etc/nats/nats.conf
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=5
LimitNOFILE=65536

# NATS's data folder. On every start systemd creates it if needed and makes
# the nats user own everything in it, including files written by an older
# NATS that still ran as root.
StateDirectory=nats
StateDirectoryMode=0700

# Sandboxing: NATS needs its config, its data folder and the network.
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictNamespaces=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
`

// setupNATS runs ON THE NODE. It makes sure the nats user exists, writes
// auth.conf, gives NATS read access to exactly the files it needs, and
// installs and enables the service.
func setupNATS(mesh string) error {
	gid, err := natsGroupID()
	if err != nil {
		return err
	}
	if err := ensureNATSAuth(natsConfDir, mesh, gid); err != nil {
		return err
	}

	// Owned by root. NATS reads some of them through the nats group; the
	// locked CA key stays root-only.
	files := []struct {
		path string
		gid  int
		mode os.FileMode
	}{
		{natsConfFile, gid, 0o640},
		{natsTLSDir, gid, 0o750},
		{natsCAFile, gid, 0o644},
		{natsCertFile, gid, 0o644},
		{natsKeyFile, gid, 0o640},
		{natsCAKeyFile, 0, 0o600},
	}
	for _, f := range files {
		if err := os.Chown(f.path, 0, f.gid); err != nil {
			return fmt.Errorf("Cannot set the owner of %s: %w", f.path, err)
		}
		if err := os.Chmod(f.path, f.mode); err != nil {
			return fmt.Errorf("Cannot set the permissions of %s: %w", f.path, err)
		}
	}

	changed, err := writeIfChanged(natsServicePath, []byte(natsServiceUnit), 0o644)
	if err != nil {
		return fmt.Errorf("Cannot write %s: %w", natsServicePath, err)
	}
	if changed {
		if out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl daemon-reload failed: %s", bytes.TrimSpace(out))
		}
		fmt.Println("nats.service was updated: it takes effect at the next 'systemctl restart nats'.")
	}
	if out, err := exec.Command("systemctl", "enable", "nats").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl enable nats failed: %s", bytes.TrimSpace(out))
	}
	return nil
}

// natsGroupID returns the group ID of the nats user, creating the user the
// first time: a system account with no home folder and no login shell.
func natsGroupID() (int, error) {
	u, err := user.Lookup(natsUser)
	var unknown user.UnknownUserError
	if errors.As(err, &unknown) {
		out, cerr := exec.Command("useradd", "--system", "--user-group",
			"--no-create-home", "--home-dir", "/nonexistent",
			"--shell", "/usr/sbin/nologin", natsUser).CombinedOutput()
		if cerr != nil {
			return 0, fmt.Errorf("Cannot create the '%s' user: %s", natsUser, bytes.TrimSpace(out))
		}
		u, err = user.Lookup(natsUser)
	}
	if err != nil {
		return 0, fmt.Errorf("Cannot look up the '%s' user: %w", natsUser, err)
	}
	return strconv.Atoi(u.Gid)
}

// writeIfChanged writes data to path unless the file already holds exactly
// that, and reports whether it wrote.
func writeIfChanged(path string, data []byte, perm os.FileMode) (bool, error) {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return false, nil
	}
	if err := durable.WriteFile(path, data, perm); err != nil {
		return false, err
	}
	return true, nil
}
