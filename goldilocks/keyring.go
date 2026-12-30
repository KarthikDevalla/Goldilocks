package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"goldilocks/tpm"
)

const (
	goldilocksInstallPath = "/usr/local/bin/goldilocks"
	workerServiceName     = "goldilocks-worker"
	workerServicePath     = "/etc/systemd/system/goldilocks-worker.service"
)

var goldilocksVersion = "v1.0.0"
var meshNamePattern = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

func formatKeyBackup(key []byte, version uint32) string {
	// Follows this structure
	// 	v1:3f9a1c...e07b:a1b2c3d4
	// │  │              └─ checksum (8 hex characters)
	// │  └─ the 32-byte key as 64 hex characters
	// └─ master key version
	return fmt.Sprintf("v%d:%s:%s", version, hex.EncodeToString(key), keyChecksum(key, version))
}

func parseKeyBackup(s string) ([]byte, uint32, error) {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) != 3 || !strings.HasPrefix(parts[0], "v") {
		return nil, 0, errors.New("Master key backup must look like v1:<key>:<checksum>")
	}
	v, err := strconv.ParseUint(parts[0][1:], 10, 32)
	if err != nil || v == 0 {
		return nil, 0, fmt.Errorf("Invalid master key version %q", parts[0])
	}
	key, err := hex.DecodeString(parts[1])
	if err != nil || len(key) != 32 {
		return nil, 0, errors.New("Master key must be 64 hex characters")
	}
	if keyChecksum(key, uint32(v)) != parts[2] {
		clear(key)
		return nil, 0, errors.New("Master key backup checksum mismatch (typo in the backup?)")
	}
	return key, uint32(v), nil
}

func keyChecksum(key []byte, version uint32) string {
	sum := sha256.Sum256(append([]byte(fmt.Sprintf("goldilocks-key-check:v%d:", version)), key...))
	return hex.EncodeToString(sum[:4])
}

func readKeyBackup() ([]byte, uint32, error) {
	line, err := readHiddenLine("Paste the master key backup: ")
	if err != nil {
		return nil, 0, err
	}
	return parseKeyBackup(line)
}

func readHiddenLine(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		hide := exec.Command("stty", "-echo")
		hide.Stdin = os.Stdin
		if hide.Run() == nil {
			defer func() {
				show := exec.Command("stty", "echo")
				show.Stdin = os.Stdin
				show.Run()
				fmt.Fprintln(os.Stderr)
			}()
		}
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func runImportKey() (string, error) {
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	key, version, err := parseKeyBackup(line)
	if err != nil {
		return "", err
	}
	defer clear(key)

	store, err := openTPM()
	if err != nil {
		return "", fmt.Errorf("Cannot open TPM: %w", err)
	}
	defer store.Close()
	if err := store.ImportMasterKey(key, version); err != nil {
		return "", err
	}
	return fmt.Sprintf("Master key v%d sealed into this node's TPM", version), nil
}

// sshCommand is the only place goldilocks starts ssh.
func sshCommand(node Node, command string) *exec.Cmd {
	// ConnectTimeout: a dead node fails in 10 s, not the system's TCP timeout.
	// "--": the target can never be read as an ssh option.
	return exec.Command("ssh", "-o", "ConnectTimeout=10", "--", resolveSSHTarget(node), command)
}

func runSSH(node Node, command string, stdin io.Reader) (string, error) {
	cmd := sshCommand(node, command)
	cmd.Stdin = stdin
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// remote runs a command and turns a failure into an error naming the step.
func remote(node Node, step, command string) error {
	if out, err := runSSH(node, command, nil); err != nil {
		return fmt.Errorf("%s on '%s' failed: %s", step, node.Host, out)
	}
	return nil
}

// checkNodeUnused refuses a node that already holds a sealed master key:
// running cluster-init there would replace the key and strand its secrets.
func checkNodeUnused(node Node) error {
	out, err := runSSH(node, "sudo test -e "+tpm.DefaultStateDir+"/current", nil)
	if err == nil {
		return fmt.Errorf("Node '%s' already holds a master key, so it belongs to a mesh. "+
			"If an earlier cluster-init stopped halfway, run 'goldilocks cluster-decimate' and try again", node.Host)
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		return nil // no key: the node is free
	}
	return fmt.Errorf("Cannot check node '%s': %s", node.Host, out)
}

func checkGoldilocksInstalled(node Node) error {
	out, err := runSSH(node, goldilocksInstallPath+" version", nil)
	if err != nil {
		return fmt.Errorf("goldilocks is not installed at %s on node '%s'. Install it first: %s", goldilocksInstallPath, node.Host, out)
	}
	if out != versionString() {
		return fmt.Errorf("Version mismatch on node '%s': node has '%s', this CLI is '%s'", node.Host, out, versionString())
	}
	return nil
}

func versionString() string {
	return fmt.Sprintf("goldilocks %s (protocol %s, nats-server %s)", goldilocksVersion, protocolVersion, embeddedNATSVersion)
}

func importMasterKeyOnNode(node Node, key []byte, version uint32) error {
	out, err := runSSH(node, "sudo "+goldilocksInstallPath+" import-key",
		strings.NewReader(formatKeyBackup(key, version)+"\n"))
	if err != nil {
		return fmt.Errorf("Master key import failed on '%s': %s", node.Host, out)
	}
	return nil
}

func removeWorkerAndKeys(node Node) error {
	cmds := fmt.Sprintf(`
set -e
sudo systemctl disable --now %s 2>/dev/null || true
sudo rm -f %s
sudo systemctl daemon-reload
sudo rm -rf %s
sudo rm -rf %s
sudo rm -f %s %s %s
`, workerServiceName, workerServicePath, tpm.DefaultStateDir, natsTLSDir, natsAuthFile, workerPassFile, systemPassFile)
	if out, err := runSSH(node, cmds, nil); err != nil {
		return fmt.Errorf("Cannot remove the agent and master keys from '%s': %s", node.Host, out)
	}
	return nil
}

func deployAgentService(node Node, meshName string) error {
	if !meshNamePattern.MatchString(meshName) {
		return fmt.Errorf("Invalid mesh name '%s'", meshName)
	}
	unit := fmt.Sprintf(`[Unit]
Description=Goldilocks Worker
After=nats.service
Wants=nats.service

[Service]
Type=simple
ExecStart=%s thread-genesis %s
Restart=always
RestartSec=5

# Memory protection for the master keys (the agent also locks itself down)
LimitCORE=0
LimitMEMLOCK=infinity

# Sandboxing: the agent only needs the TPM, its sealed keys and the network
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_IPC_LOCK
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
DevicePolicy=closed
DeviceAllow=/dev/tpmrm0 rw
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
`, goldilocksInstallPath, meshName)

	if out, err := runSSH(node, "sudo tee "+workerServicePath+" >/dev/null", strings.NewReader(unit)); err != nil {
		return fmt.Errorf("Cannot write the agent service on '%s': %s", node.Host, out)
	}
	cmds := "set -e\nsudo systemctl daemon-reload\nsudo systemctl enable " + workerServiceName +
		"\nsudo systemctl restart " + workerServiceName
	if out, err := runSSH(node, cmds, nil); err != nil {
		return fmt.Errorf("Cannot start the worker on '%s': %s", node.Host, out)
	}
	return nil
}
