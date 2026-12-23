package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"strings"
)

type NodeSwitch struct {
	Old string
	New string
}

const banner = `

                         ,dPYb,         gI        ,dPYb,                      ,dPYb,              
                         IP''Yb         gI        IP''Yb                      IP''Yb              
                         Ig  gI         gI   gg   Ig  gI                      Ig  gI              
                         Ig  g'         gI   ""   Ig  g'                      Ig  gbgg,           
   ,gggg,gg    ,ggggg,   Ig dP    ,gggg,gI   gg   Ig dP    ,ggggg,    ,gggg,  Ig dP" "g    ,g,    
  gL"  "YgI   dP"  "YggggIgdP    dP"  "YgI   gg   IgdP    dP"  "YggggdP"  "Yb IgdgbggP"   ,g'g,   
 ig'    ,gI  ig'    ,gI  IgP    ig'    ,gI   gg   IgP    ig'    ,gI ig'       IgP' "Yb,  ,g'  Yb  
,dg,   ,dgI ,dg,   ,dg' ,dgb,_ ,dg,   ,dgb,_,gg,_,dgb,_ ,dg,   ,dg',dg,_    _,dg    'Yb,,g'_   g) 
P"YggggP"gggP"YggggP"   gP'"YggP"YggggP"'YggP""YggP'"YggP"YggggP"  P""YggggPPggP      YgP' "YYgPgP
       ,dgI'                                                                                      
     ,dP'gI                                                                                       
    ,g"  gI                                                                                       
    Ig   gI                                                                                       
    'g, ,gI                                                                                       
     'YgP"      
`

func printUsage() {
	fmt.Print(banner)
	fmt.Println("------------------------ A lightweight, secret management tool ------------------------")
	fmt.Println(versionString())
	fmt.Print(`
Cluster:
  goldilocks cluster-init <mesh> <node1,node2,node3,...> [--ssh-user USER]
      At least 3 nodes. Install NATS and the agent on the nodes, create the
      master key, and print its backup ONCE. Store that backup offline.
  goldilocks add-nodes <mesh> <node1,node2,...>
      Asks for the master key backup (or pipe it: < backup.txt).
  goldilocks kill-nodes <mesh> <node1,node2,...>
      Never below 3 nodes: to replace a node, add the new one first.
  goldilocks cluster-alter <mesh> <old-node->new-node>
  goldilocks cluster-status <mesh>
  goldilocks cluster-decimate <mesh> [--force]
 
Vaults:
  goldilocks create-vault <mesh> <vault> [--replicas 1|3|5] [--maxsize MB]
  goldilocks list-vaults <mesh>
  goldilocks destroy-vault <mesh> <vault>
 
Secrets:
  goldilocks set <mesh> <vault> <key> <value>
  goldilocks get <mesh> <vault> <key>
  goldilocks update <mesh> <vault> <key> <value>
  goldilocks purge <mesh> <vault> <key> [--force]
  goldilocks run <command> [args...]      inject the .gold INJECT secrets as env vars

Access:
  goldilocks trust-ca <mesh>              pin the mesh CA certificate (reads it from stdin)
Other:
  goldilocks version

Permissions:
  goldilocks add-user <mesh-name> <user-name> <role>
  goldilocks revoke-user <mesh-name> <user-name>
  goldilocks add-permissions <mesh-name> <user-name> <permission1, permission2...>
 
Run on the server nodes by goldilocks itself (not for direct use):
  goldilocks thread-genesis <mesh>        the agent, started by systemd
  goldilocks import-key                   seals the master key, reads it from stdin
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

func NodeReplacement(input string) (NodeSwitch, error) {
	parts := strings.Split(input, "->")
	if len(parts) != 2 {
		return NodeSwitch{}, fmt.Errorf("Invalid updation format: '%s'\n. Please use the standard nomenclature.", input)
	}
	old := strings.TrimSpace(parts[0])
	new := strings.TrimSpace(parts[1])

	if old == "" || new == "" {
		return NodeSwitch{}, errors.New("old and new node cannot be empty")
	}

	return NodeSwitch{Old: old, New: new}, nil
}

func confirmTermination(meshName string) bool {
	reader := bufio.NewReader(os.Stdin)
	fmt.Printf(
		"WARNING: You are about to terminate the cluster. This is an irreversible operation. '%s'.\n",
		meshName,
	)
	fmt.Println(
		"This will stop NATS on all nodes and remove cluster configuration.",
	)

	fmt.Print(
		"Continue? (y/n): ",
	)

	input, err := reader.ReadString('\n')
	if err != nil {
		return false
	}

	input = strings.TrimSpace(strings.ToLower(input))
	return input == "y" || input == "yes" || input == "Y"

}

func getNodeArchitecture(node Node) (string, error) {
	target := resolveSSHTarget(node)
	cmd := exec.Command("ssh", target, "uname -m")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("Failed getting architecture of node '%s': %s", node.Host, strings.TrimSpace(string(output)))
	}

	arch := strings.TrimSpace(string(output))
	mappedArch, ok := supportedArchitectures[arch]
	if !ok {
		return "", fmt.Errorf("Unsupported architecture '%s' on Node: '%s'", arch, node.Host)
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

func resolveSSHTarget(node Node) string {
	user := node.User
	if user == "" {
		user = os.Getenv("GOLDILOCKS_SSH_USER")
	}
	if user == "" {
		return node.Host
	}
	return fmt.Sprintf("%s@%s", user, node.Host)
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
	status := "UNHEALTHY"
	if health.Healthy {
		status = "HEALTHY"
	}

	return fmt.Sprintf(
		"Node: %s\n"+
			"  Status:       %s\n"+
			"  Server ID:    %s\n"+
			"  NATS:         %s\n"+
			"  JetStream:    %s\n"+
			"  Routes:       %s\n"+
			"  Peers:        %d/%d\n",
		health.Host,
		status,
		health.ServerID,
		healthStatus(health.NATSHealthy),
		healthStatus(health.JetstreamHealthy),
		healthStatus(health.RoutesHealthy),
		len(health.ConnectedServerIDS),
		expectedPeers,
	) + nodeHealthError(health)
}

func validateInjectionList(injectionList []string) (bool, error) {
	if len(injectionList) == 0 {
		return true, nil
	}

	seen := make(map[string]struct{}, len(injectionList))

	for _, injection := range injectionList {
		if injection == "" {
			return false, errors.New("Injection variables must be NULL or populated, cannot pass irregular entities.")
		}

		if strings.Contains(injection, "\t\n\r") {
			return false, fmt.Errorf("Secret injection contract violation: Whitespace is not allowed in %s", injection)
		}
		parts := strings.SplitN(injection, ".", 2)
		if len(parts) != 2 {
			return false, fmt.Errorf("Secret Injection contract violation: Improper format specified for injection variable %s", injection)
		}

		vault := parts[0]
		key := parts[1]

		if vault == "" {
			return false, fmt.Errorf("Secret Injection contract violation: Missing vault name in the injection variable %s", injection)
		}

		if key == "" {
			return false, fmt.Errorf("Secret Injection contract violation: Missing Key in the injection variable %s", injection)
		}

		if _, exists := seen[injection]; exists {
			return false, fmt.Errorf("Duplicate injection variables found")
		}

		seen[injection] = struct{}{}
	}
	return true, nil

}
