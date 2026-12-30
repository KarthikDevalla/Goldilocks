package main

// The mesh CA: a private certificate authority for one mesh.
//
// Every node gets a certificate signed by this CA. Nodes use it to prove who
// they are to each other (route TLS) and to clients (client TLS). Clients pin
// the CA certificate, so they only ever talk to servers of their own mesh.
//
// Files on every node, in /etc/nats/tls:
//
//	ca.pem         the CA certificate. Public: checks node certificates.
//	ca-key.enc     the CA private key, locked with the master key. Only
//	               opened (on the admin machine) to sign a new node's cert.
//	node-cert.pem  this node's certificate. Public: shown on every connection.
//	node-key.pem   this node's private key. Created on the node, never leaves it.
//
// The CA key is random, not derived from the master key, so rotating the
// master key only re-locks ca-key.enc: ca.pem, node certificates and every
// user's pin stay the same.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"goldilocks/durable"
	"io/fs"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	natsTLSDir    = "/etc/nats/tls"
	natsCAFile    = natsTLSDir + "/ca.pem"
	natsCAKeyFile = natsTLSDir + "/ca-key.enc"
	natsCertFile  = natsTLSDir + "/node-cert.pem"
	natsKeyFile   = natsTLSDir + "/node-key.pem"

	// A new node key waits here until its certificate is installed, so NATS
	// never sees a key and a certificate that do not belong together.
	pendingSuffix = ".new"

	caValidity = 50 * 365 * 24 * time.Hour
	// Node certificates have no automatic renewal yet, so they are long-lived.
	nodeCertValidity = 10 * 365 * 24 * time.Hour
)

// Host names and IPs only: hosts end up inside SSH commands and certificates.
var nodeHostPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.:-]*$`)

func validateNodeHost(host string) error {
	if !nodeHostPattern.MatchString(host) {
		return fmt.Errorf("Invalid node host '%s': use a host name or an IP address", host)
	}
	return nil
}

type meshCA struct {
	cert    *x509.Certificate
	certPEM []byte // public: safe to share, this is what clients pin
	key     ed25519.PrivateKey
}

func (ca *meshCA) wipe() {
	if ca != nil {
		clear(ca.key)
	}
}

// newMeshCA creates a brand-new random CA for a mesh (cluster-init only).
func newMeshCA(mesh string) (*meshCA, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		clear(key)
		return nil, err
	}
	id := sha256.Sum256(pub)
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "goldilocks mesh CA: " + mesh, Organization: []string{"goldilocks"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(caValidity),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          id[:20],
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		clear(key)
		return nil, fmt.Errorf("Cannot create the mesh CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		clear(key)
		return nil, err
	}
	return &meshCA{
		cert:    cert,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		key:     key,
	}, nil
}

// ---- The locked box: the CA key encrypted with the master key ----

// lockedCAKey is ca-key.enc. Same idea as VaultPayload for vault DEKs: the
// key, encrypted with the master key, plus which master key version locked it.
type lockedCAKey struct {
	MasterKeyVersion uint32 `json:"master_key_version"`
	LockedSeed       []byte `json:"locked_seed"`
}

func caKeyAAD(mesh string) []byte {
	return []byte("goldilocks:mesh-ca-key:" + mesh)
}

// lock encrypts the CA key with the master key, for storing on the nodes.
func (ca *meshCA) lock(masterKey []byte, version uint32, mesh string) ([]byte, error) {
	sealed, err := Encrypt(ca.key.Seed(), masterKey, caKeyAAD(mesh))
	if err != nil {
		return nil, fmt.Errorf("Cannot lock the CA key: %w", err)
	}
	return json.Marshal(lockedCAKey{MasterKeyVersion: version, LockedSeed: sealed})
}

// unlockMeshCA opens ca-key.enc with the master key and checks that the key
// inside really belongs to the CA certificate.
func unlockMeshCA(caPEM, locked, masterKey []byte, version uint32, mesh string) (*meshCA, error) {
	cert, err := parseCAPEM(caPEM)
	if err != nil {
		return nil, err
	}
	var box lockedCAKey
	if err := json.Unmarshal(locked, &box); err != nil {
		return nil, fmt.Errorf("Invalid CA key file: %w", err)
	}
	if box.MasterKeyVersion != version {
		return nil, fmt.Errorf("The CA key is locked with master key v%d, but the backup is v%d. Use the backup of v%d", box.MasterKeyVersion, version, box.MasterKeyVersion)
	}
	seed, err := Decrypt(box.LockedSeed, masterKey, caKeyAAD(mesh))
	if err != nil {
		return nil, errors.New("Cannot unlock the CA key: this is not the master key of this mesh")
	}
	defer clear(seed)
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("Invalid CA key")
	}
	key := ed25519.NewKeyFromSeed(seed)
	certPub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || !certPub.Equal(key.Public()) {
		clear(key)
		return nil, errors.New("The CA key does not belong to the CA certificate")
	}
	return &meshCA{cert: cert, certPEM: caPEM, key: key}, nil
}

// ---- Node certificates ----

// createNodeKeyRequest runs ON THE NODE ('goldilocks tls-request'). It makes
// the node's new private key, which never leaves the node, and returns a
// certificate request: the public key plus the host name, nothing secret.
// The key is stored as pending until its certificate is installed.
func createNodeKeyRequest(dir, host string) ([]byte, error) {
	if err := validateNodeHost(host); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	defer clear(keyDER)
	keyPath := filepath.Join(dir, filepath.Base(natsKeyFile)+pendingSuffix)
	f, err := os.OpenFile(keyPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: host},
	}, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}), nil
}

// signNodeRequest checks a node's certificate request and signs it. The names
// on the certificate come from host, never from the request itself.
func (ca *meshCA) signNodeRequest(csrPEM []byte, host string) ([]byte, error) {
	if err := validateNodeHost(host); err != nil {
		return nil, err
	}
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, fmt.Errorf("Node '%s' did not return a certificate request", host)
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("Invalid certificate request from '%s': %w", host, err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("Certificate request from '%s' is not signed by its own key: %w", host, err)
	}
	pub, ok := csr.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("Certificate request from '%s' has an unexpected key type", host)
	}
	if csr.Subject.CommonName != host {
		return nil, fmt.Errorf("Certificate request is for '%s', expected '%s'", csr.Subject.CommonName, host)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host, Organization: []string{"goldilocks"}},
		NotBefore:    now.Add(-time.Hour), // tolerate small clock differences
		NotAfter:     now.Add(nodeCertValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		// Server: clients and other nodes connect to it.
		// Client: it connects to other nodes when it opens routes.
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		// 127.0.0.1/localhost: the node's own worker connects to it.
		DNSNames:    []string{"localhost"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
	}
	// The host also goes in DNSNames when it is an IP: nats-server's
	// verify_cert_and_check_known_urls only compares DNS names against the
	// route list, so without this every IP-based node would be refused.
	tmpl.DNSNames = append(tmpl.DNSNames, host)

	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		return nil, fmt.Errorf("Cannot sign the certificate for '%s': %w", host, err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// ---- Over SSH (admin machine) ----

// sshOutput runs a command on a node and returns only its standard output,
// so SSH warnings ("Permanently added ...") never mix into PEM or JSON data.
func sshOutput(node Node, command string) ([]byte, error) {
	out, err := sshCommand(node, command).Output()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok && len(exitErr.Stderr) > 0 {
			return nil, errors.New(strings.TrimSpace(string(exitErr.Stderr)))
		}
		return nil, err
	}
	return out, nil
}

// writeRemoteFile writes data to path on the node as root. umask 077: the
// file is never readable by others, not even briefly. Written to .tmp and
// renamed, so a failed copy never leaves half a file.
func writeRemoteFile(node Node, path, mode string, data []byte) error {
	cmd := fmt.Sprintf("sudo sh -c 'umask 077 && cat > %[1]s.tmp && chmod %[2]s %[1]s.tmp && mv %[1]s.tmp %[1]s'", path, mode)
	if out, err := runSSH(node, cmd, bytes.NewReader(data)); err != nil {
		return fmt.Errorf("Cannot write %s on '%s': %s", path, node.Host, out)
	}
	return nil
}

// certifyNode gives a node its TLS files: the node makes its own key and a
// request, this machine signs the request, and the node gets its certificate
// plus the CA certificate and the locked CA key.
func certifyNode(node Node, ca *meshCA, lockedKey []byte) error {
	if err := validateNodeHost(node.Host); err != nil {
		return err
	}
	csrPEM, err := sshOutput(node, fmt.Sprintf("sudo %s tls-request %s", goldilocksInstallPath, node.Host))
	if err != nil {
		return fmt.Errorf("Cannot get a certificate request from '%s': %w", node.Host, err)
	}
	certPEM, err := ca.signNodeRequest(csrPEM, node.Host)
	if err != nil {
		return err
	}
	if err := writeRemoteFile(node, natsCAFile, "0644", ca.certPEM); err != nil {
		return err
	}
	if err := writeRemoteFile(node, natsCAKeyFile, "0600", lockedKey); err != nil {
		return err
	}
	if err := writeRemoteFile(node, natsCertFile+pendingSuffix, "0644", certPEM); err != nil {
		return err
	}
	// Key and certificate go live together.
	activate := fmt.Sprintf("sudo sh -c 'mv %[1]s%[3]s %[1]s && mv %[2]s%[3]s %[2]s'", natsKeyFile, natsCertFile, pendingSuffix)
	if out, err := runSSH(node, activate, nil); err != nil {
		return fmt.Errorf("Cannot activate the certificate on '%s': %s", node.Host, out)
	}
	return nil
}

// fetchMeshCA reads the CA certificate and the locked CA key from the first
// existing node that answers.
func fetchMeshCA(nodes []Node) (caPEM, lockedKey []byte, err error) {
	var lastErr error
	for _, node := range nodes {
		caPEM, err := sshOutput(node, "sudo cat "+natsCAFile)
		if err != nil {
			lastErr = fmt.Errorf("'%s': %w", node.Host, err)
			continue
		}
		lockedKey, err := sshOutput(node, "sudo cat "+natsCAKeyFile)
		if err != nil {
			lastErr = fmt.Errorf("'%s': %w", node.Host, err)
			continue
		}
		return caPEM, lockedKey, nil
	}
	return nil, nil, fmt.Errorf("Cannot read the mesh CA from any existing node: %w", lastErr)
}

// checkNodeJoinable refuses a node that already belongs to another mesh.
// A node with this mesh's own CA passes, so a retried add-nodes works.
func checkNodeJoinable(node Node, meshCA []byte) error {
	out, err := sshOutput(node, fmt.Sprintf("if sudo test -e %[1]s; then sudo cat %[1]s; fi", natsCAFile))
	if err != nil {
		return fmt.Errorf("Cannot check node '%s': %w", node.Host, err)
	}
	have := bytes.TrimSpace(out)
	if len(have) > 0 && !bytes.Equal(have, bytes.TrimSpace(meshCA)) {
		return fmt.Errorf("Node '%s' belongs to another mesh (it has a different CA). Remove it from that mesh first", node.Host)
	}
	return nil
}

// ---- The pinned CA on this machine ----

func caPinPath(mesh string) (string, error) {
	if !meshNamePattern.MatchString(mesh) {
		return "", fmt.Errorf("Invalid mesh name '%s'", mesh)
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("Cannot locate the user config directory: %w", err)
	}
	return filepath.Join(dir, "goldilocks", "ca", mesh+".pem"), nil
}

// pinMeshCA saves the mesh CA certificate on this machine. It refuses to
// replace a different CA already pinned for the same mesh name: that means
// another cluster is using that name. created reports whether the pin is new.
// only atomic writes are entertained. (all or no writes)
func pinMeshCA(mesh string, caPEM []byte) (path string, created bool, err error) {
	if _, err := parseCAPEM(caPEM); err != nil {
		return "", false, err
	}
	path, err = caPinPath(mesh)
	if err != nil {
		return "", false, err
	}
	existing, err := os.ReadFile(path)
	if err == nil {
		if bytes.Equal(bytes.TrimSpace(existing), bytes.TrimSpace(caPEM)) {
			return path, false, nil
		}
		return "", false, fmt.Errorf("A different CA is already pinned for mesh '%s' (%s). Delete that file only if you are sure the mesh was rebuilt", mesh, path)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", false, fmt.Errorf("Cannot read the pinned CA: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", false, err
	}
	if err := durable.WriteFile(path, caPEM, 0o644); err != nil {
		return "", false, err
	}
	return path, true, nil
}

func unpinMeshCA(mesh string) error {
	path, err := caPinPath(mesh)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func loadPinnedCA(mesh string) ([]byte, error) {
	path, err := caPinPath(mesh)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("No CA pinned for mesh '%s'. Get the mesh CA file from your mesh admin and run 'goldilocks trust-ca %s < ca.pem'", mesh, mesh)
	}
	if err != nil {
		return nil, fmt.Errorf("Cannot read the pinned CA: %w", err)
	}
	return data, nil
}

func parseCAPEM(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("Not a PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("Invalid certificate: %w", err)
	}
	if !cert.IsCA {
		return nil, errors.New("This certificate is not a CA certificate")
	}
	return cert, nil
}

// caFingerprint is the SHA-256 of the CA certificate, for checking a pinned
// CA with the mesh admin over a separate channel.
func caFingerprint(caPEM []byte) (string, error) {
	cert, err := parseCAPEM(caPEM)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(cert.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":"), nil
}

// tlsConfigForCA trusts exactly one CA and nothing else (not the system CAs).
func tlsConfigForCA(caPEM []byte) (*tls.Config, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("Cannot load the mesh CA certificate")
	}
	return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}, nil
}
