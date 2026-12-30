package main

import (
	"bufio"
	"fmt"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

func printUsage() {
	fmt.Print(banner)
	fmt.Println("------------------------ A lightweight, secret management tool ------------------------")
	fmt.Println(versionString())
	fmt.Print(`
Cluster (nodes are read from .gold; <ssh-user> is the account used to SSH
into every node, and it needs passwordless sudo there):
  goldilocks cluster-init <mesh> <ssh-user>
      At least 3 nodes in .gold. Installs NATS and the agent, creates the
      master key and prints its backup ONCE. Store that backup offline.
  goldilocks add-nodes <mesh> <ssh-user> <node1,node2,...>
      Asks for the master key backup (or pipe it: < backup.txt). Updates .gold.
  goldilocks kill-nodes <mesh> <ssh-user> <node1,node2,...>
      Never below 3 nodes: to replace a node, add the new one first. Updates .gold.
      Nodes that do not answer are skipped and reported.
  goldilocks cluster-status <mesh> <ssh-user>
  goldilocks cluster-decimate <mesh> <ssh-user> [--force]

Vaults:
  goldilocks create-vault <mesh> <vault> [--replicas 1|3|5] [--maxsize MB]
                          [--maxvaluesize KB, max 1024] [--history 1-64] [--compression=false]
  goldilocks list-vaults <mesh>
  goldilocks destroy-vault <mesh> <vault>

Secrets:
  goldilocks set <mesh> <vault> <key> [value]      omit value to type it hidden
  goldilocks update <mesh> <vault> <key> [value]
  goldilocks get <mesh> <vault> <key>
  goldilocks purge <mesh> <vault> <key> [--force]
  goldilocks run <command> [args...]                inject the .gold INJECT secrets as env vars
      INJECT maps each variable to a secret, e.g.  DB_PASSWORD: prod.DB_PASSWORD

Access:
  goldilocks trust-ca <mesh> < ca.pem              pin the mesh CA certificate
  goldilocks set-seed <mesh>                       save your access token (asks for it)
  goldilocks whoami <mesh>

Users and permissions (vault-scope: one vault, a prefix like team-*, or omit for every vault):
  goldilocks add-user <mesh> <user> <role> [vault-scope]
  goldilocks revoke-user <mesh> <user>
  goldilocks add-role <mesh> <user> <role> [vault-scope]
  goldilocks remove-role <mesh> <user> <role> [vault-scope]
  goldilocks add-permissions <mesh> <user-or-role> <vault:action,...>
  goldilocks revoke-permissions <mesh> <user-or-role> <vault:action,...>
  goldilocks list-roles prod-mesh          			Each permission is vault:action; '*' means every vault or every action.

Other:
  goldilocks version

Run on the server nodes by goldilocks itself (not for direct use):
  thread-genesis, import-key, nats-auth, tls-request, node-health, peer-remove
`)
}

var supportedArchitectures = map[string]string{
	"x86_64":  "amd64",
	"aarch64": "arm64",
	"armv7l":  "arm",
	"ppc64le": "ppc64le",
	"s390x":   "s390x",
	"riscv64": "riscv64",
}

var sshUserPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)

// validateSSHUser rejects an empty or odd-looking SSH user name.
func validateSSHUser(user string) error {
	if !sshUserPattern.MatchString(user) {
		return fmt.Errorf("Invalid SSH user '%s'", user)
	}
	return nil
}

// meshNodes turns host names into nodes that all log in as user.
func meshNodes(hosts []string, user string) []Node {
	nodes := make([]Node, 0, len(hosts))
	for _, host := range hosts {
		nodes = append(nodes, Node{Host: host, User: user})
	}
	return nodes
}

// nodeHosts is the reverse of meshNodes, for .gold and messages.
func nodeHosts(nodes []Node) []string {
	hosts := make([]string, 0, len(nodes))
	for _, node := range nodes {
		hosts = append(hosts, node.Host)
	}
	return hosts
}

func confirmTermination(meshName string) bool {
	reader := bufio.NewReader(os.Stdin)
	fmt.Printf("WARNING: You are about to terminate the mesh '%s'. This cannot be undone.\n", meshName)
	fmt.Println("This will stop NATS on all nodes and remove the cluster configuration, data and keys.")
	fmt.Print("Continue? (y/n): ")

	input, err := reader.ReadString('\n')
	if err != nil {
		return false
	}
	input = strings.TrimSpace(strings.ToLower(input))
	return input == "y" || input == "yes"
}

func getNodeArchitecture(node Node) (string, error) {
	out, err := sshOutput(node, "uname -m")
	if err != nil {
		return "", fmt.Errorf("Cannot get the architecture of node '%s': %w", node.Host, err)
	}
	arch := strings.TrimSpace(string(out))
	mappedArch, ok := supportedArchitectures[arch]
	if !ok {
		return "", fmt.Errorf("Unsupported architecture '%s' on node '%s'", arch, node.Host)
	}
	return mappedArch, nil
}

func findNATSBinary(arch string) ([]byte, error) {
	p := path.Join("embedded", "nats-server", embeddedNATSVersion, "linux-"+arch, "nats-server")

	data, err := natsBinaries.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("Goldilocks doesn't support version: '%s' on '%s': %w", embeddedNATSVersion, arch, err)
	}
	return data, nil
}

// resolveSSHTarget is user@host. Every node carries the user given on the
// command line; ~/.ssh/config still supplies keys, ports and jump hosts.
func resolveSSHTarget(node Node) string {
	return node.User + "@" + node.Host
}

func healthStatus(healthy bool) string {
	if healthy {
		return "HEALTHY"
	}
	return "UNHEALTHY"
}

func vaultBucketName(mesh, vault string) string {
	return fmt.Sprintf("%s_%s", mesh, vault)
}

func nodeHealthError(health NodeHealth) string {
	if health.Error == "" {
		return ""
	}
	return fmt.Sprintf("  Error: %s\n", health.Error)
}

func formatNodeHealth(health NodeHealth, expectedPeers int) string {
	return fmt.Sprintf(
		"Node: %s\n"+
			"  Status:       %s\n"+
			"  Server ID:    %s\n"+
			"  NATS:         %s\n"+
			"  JetStream:    %s\n"+
			"  Routes:       %s\n"+
			"  Peers:        %d/%d\n",
		health.Host,
		healthStatus(health.Healthy),
		health.ServerID,
		healthStatus(health.NATSHealthy),
		healthStatus(health.JetstreamHealthy),
		healthStatus(health.RoutesHealthy),
		len(health.ConnectedServerIDS),
		expectedPeers,
	) + nodeHealthError(health)
}

var envNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// InjectMap is INJECT in .gold: environment variable name -> <vault>.<key>.
//
//	INJECT:
//	  PROD_DB_PASSWORD: prod.DB_PASSWORD
type InjectMap map[string]string

// UnmarshalYAML turns the old list form into a clear error instead of a raw
// YAML type error. A repeated variable name is refused by the YAML decoder.
func (m *InjectMap) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: INJECT must map each environment variable to <vault>.<key>, e.g.\n"+
			"  INJECT:\n    DB_PASSWORD: prod.DB_PASSWORD", value.Line)
	}
	var raw map[string]string
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*m = raw
	return nil
}

// injectEntry is one checked INJECT entry.
type injectEntry struct {
	env, vault, key string
}

// parseInjectList checks every INJECT entry, in name order, so an error
// is the same on every run.
func parseInjectList(inject InjectMap) ([]injectEntry, error) {
	names := make([]string, 0, len(inject))
	for name := range inject {
		names = append(names, name)
	}
	sort.Strings(names)

	entries := make([]injectEntry, 0, len(names))
	for _, name := range names {
		ref := inject[name]
		if !envNamePattern.MatchString(name) {
			return nil, fmt.Errorf("INJECT: '%s' is not a valid environment variable name (letters, digits and _, not starting with a digit)", name)
		}
		vault, key, ok := strings.Cut(ref, ".")
		if !ok || vault == "" || key == "" || strings.ContainsAny(ref, " \t\r\n") {
			return nil, fmt.Errorf("INJECT %s: '%s' must look like <vault>.<key>", name, ref)
		}
		if err := validateVault(vault); err != nil {
			return nil, fmt.Errorf("INJECT %s: %w", name, err)
		}
		if err := validateSecretName(key); err != nil {
			return nil, fmt.Errorf("INJECT %s: %w", name, err)
		}
		entries = append(entries, injectEntry{env: name, vault: vault, key: key})
	}
	return entries, nil
}
