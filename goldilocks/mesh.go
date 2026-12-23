package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/nats-io/nats.go"
	"goldilocks/iam"
	"gopkg.in/yaml.v3"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

type Node struct {
	Host string
	User string
}

type GoldilocksConfig struct {
	Cluster string   `yaml:"CLUSTER"`
	Nodes   []string `yaml:"NODES"`
	INJECT  []string `yaml:"INJECT"`
}

type NodeHealth struct {
	Host               string
	ServerID           string
	Healthy            bool
	NATSHealthy        bool
	JetstreamHealthy   bool
	RoutesHealthy      bool
	NumRoutes          int
	ConnectedServerIDS []string
	Error              string
}

const natsInstallPath = "/usr/local/bin/nats-server"
const natsStoreDir = "/var/lib/nats/jetstream"

func validateClusterInput(meshName string, nodes []Node) error {
	if meshName == "" {
		return errors.New("Mesh name cannot be empty.")
	}

	if !meshNamePattern.MatchString(meshName) {
		return errors.New("Mesh name may only contain letters, digits, '-' and '.")
	}

	if err := checkClusterSize(len(nodes)); err != nil {
		return err
	}

	seen := make(map[string]bool)

	for _, node := range nodes {
		if node.Host == "" {
			return errors.New("Node hosts cannot be Null")
		}

		if seen[node.Host] {
			return fmt.Errorf("Encountered duplicate nodes: %s", node.Host)
		}
		seen[node.Host] = true

	}
	return nil
}

func nodeReady(node Node) (bool, error) {
	commands := fmt.Sprintf(`
	if ! command -v systemctl >/dev/null 2>&1; then
		exit 10
	fi

	if ! test -x %s; then
		exit 11
	fi

	if ! test -f /etc/systemd/system/nats.service; then
		exit 12
	fi

	installed_version=$(%s --version 2>/dev/null)

	if ! echo "$installed_version" | grep -q "%s"; then
		exit 13
	fi
	`, natsInstallPath, natsInstallPath, embeddedNATSVersion)

	target := resolveSSHTarget(node)

	cmd := exec.Command("ssh", target, commands)
	output, err := cmd.CombinedOutput()
	if err != nil {
		if exiterr, ok := err.(*exec.ExitError); ok {
			switch exiterr.ExitCode() {
			case 10, 11, 12:
				return false, nil
			}
		}
		return false, fmt.Errorf("Failed checking the node '%s':'%s'", node.Host, strings.TrimSpace(string(output)))
	}
	return true, nil
}

func createNatsDirectories(node Node) error {
	commands := fmt.Sprintf(`
	set -e

	sudo mkdir -p /etc/nats
	sudo mkdir -p %s
	sudo mkdir -p /var/log/nats
	`, natsStoreDir)
	target := resolveSSHTarget(node)
	cmd := exec.Command("ssh", target, commands)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("Couldn't start the server: %s", string(output))
	}
	return nil
}

func deployNatsService(node Node) error {
	service := `[Unit]
Description=NATS Server
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/nats-server -c /etc/nats/nats.conf
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`
	target := resolveSSHTarget(node)
	cmd := exec.Command("ssh", target, "sudo tee /etc/systemd/system/nats.service >/dev/null")
	cmd.Stdin = strings.NewReader(service)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("Couldn't start the server: %s", string(output))
	}
	return nil
}

func configureNatsService(node Node) error {
	commands := `
set -e

sudo systemctl daemon-reload
sudo systemctl enable nats
	`
	target := resolveSSHTarget(node)
	cmd := exec.Command("ssh", target, commands)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("Couldn't start the server: %s", string(output))
	}
	return nil
}

func checkSSH(node Node) error {
	target := resolveSSHTarget(node)
	cmd := exec.Command("ssh", target, "true")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("SSH connection failed: %s", string(output))
	}
	return nil
}

func installNats(node Node) error {
	arch, err := getNodeArchitecture(node)
	if err != nil {
		return err
	}

	binary, err := findNATSBinary(arch)
	if err != nil {
		return err
	}

	target := resolveSSHTarget(node)

	cmd := exec.Command("ssh", target, "cat > /tmp/nats-server")

	cmd.Stdin = bytes.NewReader(binary)

	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("Failed copying NATS binary to '%s': %s", node.Host, strings.TrimSpace(string(output)))
	}

	commands := fmt.Sprintf(`
set -e

sudo install -m 0755 /tmp/nats-server %s
rm -f /tmp/nats-server

%s --version
	`, natsInstallPath, natsInstallPath)

	cmd = exec.Command("ssh", target, commands)
	output, err = cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("Failed to install NATS binary: %s", string(output))
	}
	return nil
}

func provisionNode(node Node) error {
	if err := checkSSH(node); err != nil {
		return fmt.Errorf("Cannot connect to node '%s': %w", node.Host, err)
	}
	if err := checkGoldilocksInstalled(node); err != nil {
		return err
	}

	if err := installNats(node); err != nil {
		return fmt.Errorf("Failed installing NATS on '%s': %w", node.Host, err)
	}

	if err := createNatsDirectories(node); err != nil {
		return fmt.Errorf("Failed creating NATS directories on '%s': %w", node.Host, err)
	}

	if err := deployNatsService(node); err != nil {
		return fmt.Errorf("Failed deploying NATS service on '%s': %w", node.Host, err)
	}

	if err := configureNatsService(node); err != nil {
		return fmt.Errorf("Failed configuring NATS service on '%s': %w", node.Host, err)
	}

	return nil
}

func deployConfig(node Node, conf string) error {
	target := resolveSSHTarget(node)
	cmd := exec.Command("ssh", target, "sudo tee /etc/nats/nats.conf")
	cmd.Stdin = strings.NewReader(conf)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("Deployment failed: %s", string(output))
	}
	return nil
}

func startNatsServer(node Node) error {
	target := resolveSSHTarget(node)
	commands := `
	sudo systemctl start nats
	`
	cmd := exec.Command("ssh", target, commands)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("Couldn't start the server: %s", string(output))
	}
	return nil
}

func restartNatsServer(node Node) error {
	target := resolveSSHTarget(node)
	cmd := exec.Command("ssh", target, "sudo systemctl restart nats")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("Couldn't restart the server: %s", string(output))
	}
	return nil
}

func stopNatsServer(node Node) error {
	target := resolveSSHTarget(node)
	cmd := exec.Command("ssh", target, "sudo systemctl stop nats")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("Couldn't stop the server: %s", string(output))
	}
	return nil
}

func wipeNatsData(node Node) error {
	if out, err := runSSH(node, "sudo rm -rf "+natsStoreDir, nil); err != nil {
		return fmt.Errorf("Couldn't remove the JetStream data on '%s': %s", node.Host, out)
	}
	return nil
}

func removeNatsConfig(node Node) error {
	target := resolveSSHTarget(node)
	cmd := exec.Command("ssh", target, "sudo rm -f /etc/nats/nats.conf")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("Couldn't remove NATS configuration: %s", string(output))
	}
	return nil
}

func generateNatsConf(meshName string, currentNode Node, allNodes []Node) string {
	routes := make([]string, 0)
	for _, node := range allNodes {
		if node.Host == currentNode.Host {
			continue
		}
		routes = append(routes, fmt.Sprintf("nats://%s:6222", node.Host))

	}
	return fmt.Sprintf(`
server_name: "%[1]s"
port: 4222
http: "127.0.0.1:8222"
include "auth.conf"

tls {
	cert_file: "%[5]s"
	key_file: "%[6]s"
	ca_file: "%[7]s"
	timeout: 5
}

jetstream {
	store_dir: "%[4]s"
	sync_interval: always
}

cluster {
	name: "%[2]s"
	listen: "0.0.0.0:6222"
	no_advertise: true

	tls {
		cert_file: "%[5]s"
		key_file: "%[6]s"
		ca_file: "%[7]s"
		verify: true
		verify_cert_and_check_known_urls: true
		timeout: 5
	}

	routes: [
		%[3]s
	]
}
`, currentNode.Host, meshName, strings.Join(routes, ","), natsStoreDir, natsCertFile, natsKeyFile, natsCAFile)
}

func loadGoldConfig(path string) (*GoldilocksConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("Cannot read .gold file: %w", err)
	}
	var config GoldilocksConfig

	err = yaml.Unmarshal(data, &config)
	if err != nil {
		return nil, fmt.Errorf("Error parsing .gold file: %w", err)
	}

	if config.Cluster == "" {
		return nil, errors.New(
			"Cluster name missing in .gold file",
		)
	}

	if len(config.Nodes) == 0 {
		return nil, errors.New(
			"No nodes listed in .gold. To create a mesh, use 'goldilocks cluster-init'",
		)
	}

	return &config, nil
}

func deployMesh(meshName string, nodesList []Node, restart bool) error {
	for _, node := range nodesList {
		conf := generateNatsConf(meshName, node, nodesList)
		err := deployConfig(node, conf)
		if err != nil {
			return fmt.Errorf("Goldilocks config deployment failed on %s: %w", node.Host, err)
		}
		if out, err := runSSH(node, fmt.Sprintf("sudo %s nats-auth %s", goldilocksInstallPath, meshName), nil); err != nil {
			return fmt.Errorf("Cannot set NATS permissions on '%s': %s", node.Host, out)
		}
	}

	for _, node := range nodesList {
		if restart {
			err := restartNatsServer(node)
			if err != nil {
				return fmt.Errorf("Goldilocks server cannot restart on '%s': %w", node.Host, err)
			}
		} else {
			err := startNatsServer(node)
			if err != nil {
				return fmt.Errorf("Goldilocks server can't be started on '%s': %w", node.Host, err)
			}
		}
	}
	return nil
}

func dialMesh(config *GoldilocksConfig) (*nats.Conn, error) {
	caPEM, err := loadPinnedCA(config.Cluster)
	if err != nil {
		return nil, err
	}
	tlsConfig, err := tlsConfigForCA(caPEM)
	if err != nil {
		return nil, err
	}
	servers := make([]string, 0, len(config.Nodes))
	for _, node := range config.Nodes {
		servers = append(servers, fmt.Sprintf("tls://%s", node))
	}
	nc, err := nats.Connect(strings.Join(servers, ","), nats.Secure(tlsConfig))

	if err != nil {
		return nil, fmt.Errorf("Failed connecting to Cluster '%s': %w", config.Cluster, err)
	}

	return nc, nil
}

func connectMesh(mesh string) (*nats.Conn, *GoldilocksConfig, error) {
	config, err := loadGoldConfig(".gold")
	if err != nil {
		return nil, nil, err
	}

	if mesh != config.Cluster {
		return nil, nil, fmt.Errorf("Cluster mismatch, killing operation: .gold is configured for '%s', but requested for '%s'", config.Cluster, mesh)
	}
	nc, err := dialMesh(config)
	if err != nil {
		return nil, nil, err
	}
	return nc, config, err
}

func InvokeClusterInit(meshName string, nodesList []Node) (string, error) {
	err := validateClusterInput(meshName, nodesList)
	if err != nil {
		return "", fmt.Errorf("Error encountered while validating the mesh topology: %w", err)
	}

	for _, node := range nodesList {
		if err := provisionNode(node); err != nil {
			return "", fmt.Errorf("Failed provisioning for node '%s': '%s'", node.Host, err)
		}
	}

	masterKey, err := generateKey()
	if err != nil {
		return "", fmt.Errorf("Cannot create the master key for this cluster: %w", err)
	}
	defer clear(masterKey)
	const version = uint32(1)

	ca, err := newMeshCA(meshName)
	if err != nil {
		return "", err
	}
	defer ca.wipe()
	lockedCAKey, err := ca.lock(masterKey, version, meshName)
	if err != nil {
		return "", err
	}
	err = deployMesh(meshName, nodesList, false)
	if err != nil {
		return "", fmt.Errorf("Cannot deploy the current mesh topology: %w", err)
	}

	caPath, pinCreated, err := pinMeshCA(meshName, ca.certPEM)
	if err != nil {
		return "", err
	}
	keySealed := false
	defer func() {
		// Nothing was sealed, so this CA (and its master key) is gone: drop
		// the pin so that running cluster-init again is not blocked by it.
		if !keySealed && pinCreated {
			unpinMeshCA(meshName)
		}
	}()

	for _, node := range nodesList {
		if err := certifyNode(node, ca, lockedCAKey); err != nil {
			return "", fmt.Errorf("Cannot install TLS certificates: %w", err)
		}
	}

	err = deployMesh(meshName, nodesList, false)
	if err != nil {
		return "", fmt.Errorf("Cannot deploy the current mesh topology: %w", err)
	}

	keySealed = true
	if err := activateNodes(meshName, nodesList, masterKey, version); err != nil {
		return "", fmt.Errorf("Cannot activate the nodes: %w", err)
	}

	nc, _, err := connectMesh(meshName)
	if err != nil {
		return "", initIncomplete(masterKey, version, err)
	}
	defer nc.Drain()

	rootToken, err := iam.NewToken()
	if err != nil {
		return "", initIncomplete(masterKey, version, err)
	}
	if err := workerBootstrap(nc, meshName, len(nodesList), masterKey, rootToken); err != nil {
		return "", initIncomplete(masterKey, version, fmt.Errorf("Cannot initialize access control: %w", err))
	}

	fingerprint, err := caFingerprint(ca.certPEM)
	if err != nil {
		return "", initIncomplete(masterKey, version, err)
	}

	tokenNote := "It has been saved on this machine, so you can use the mesh right away."
	if _, err := iam.SaveToken(meshName, rootToken); err != nil {
		tokenNote = fmt.Sprintf("It could NOT be saved on this machine (%v); run 'goldilocks set-seed %s' and paste it.", err, meshName)
	}

	return fmt.Sprintf(`Cluster '%s' conjured successfully. Master key v%d sealed on %d node(s).

MASTER KEY BACKUP (shown only once, store it offline):

    %s

You need it to add nodes later and to recover a node whose TPM state changed.
Without it, losing all nodes means losing all secrets.

ROOT ACCESS TOKEN for user '%s' (role admin on every vault, shown only once):

    %s

%s
Create named users with 'goldilocks add-user' and keep this token for emergencies.

MESH CA CERTIFICATE (public, give it to every user of this mesh):

    %s
    Fingerprint: %s

Users trust it with: goldilocks trust-ca %s < ca.pem`,
		meshName, version, len(nodesList), formatKeyBackup(masterKey, version),
		iam.RootUser, rootToken, tokenNote, caPath, fingerprint, meshName), nil
}

func initIncomplete(masterKey []byte, version uint32, cause error) error {
	return fmt.Errorf(`%w

The nodes are running and the master key is sealed on them, but setup did not finish.
MASTER KEY BACKUP (store it offline, it will not be shown again):

    %s`, cause, formatKeyBackup(masterKey, version))
}

func updateGoldConfig(path string, config *GoldilocksConfig) error {
	data, err := yaml.Marshal(config)
	if err != nil {
		return fmt.Errorf("Failed to marshal gold config: %w", err)
	}

	err = os.WriteFile(path, data, 0644)
	if err != nil {
		return fmt.Errorf("Failed writing to gold file: %w", err)
	}
	return nil
}

func handleNodeAddition(meshName string, newNodes []Node, masterKey []byte, version uint32) (string, error) {
	config, err := loadGoldConfig(".gold")
	if err != nil {
		return "", fmt.Errorf("Issue with the .gold file: %w", err)
	}

	if config.Cluster != meshName {
		return "", fmt.Errorf("Cluster mismatch: .gold has '%s', requested '%s'", config.Cluster, meshName)
	}

	nodes, err := nodesAfterAdding(config.Nodes, newNodes)
	if err != nil {
		return "", err
	}
	existingNodes := make([]Node, 0, len(config.Nodes))

	for _, host := range config.Nodes {
		existingNodes = append(existingNodes, Node{Host: host})
	}
	caPEM, lockedCAKey, err := fetchMeshCA(existingNodes)
	if err != nil {
		return "", err
	}

	if _, _, err := pinMeshCA(meshName, caPEM); err != nil {
		return "", err
	}
	ca, err := unlockMeshCA(caPEM, lockedCAKey, masterKey, version, meshName)
	if err != nil {
		return "", err
	}
	defer ca.wipe()

	for _, newNode := range newNodes {
		if err := checkGoldilocksInstalled(newNode); err != nil {
			return "", err
		}
		ready, err := nodeReady(newNode)
		if err != nil {
			return "", fmt.Errorf("Failed checking node '%s': %w", newNode.Host, err)
		}

		if !ready {
			if err := provisionNode(newNode); err != nil {
				return "", fmt.Errorf("Failed provisioning node '%s': %w", newNode.Host, err)
			}
		}

		if err := certifyNode(newNode, ca, lockedCAKey); err != nil {
			return "", fmt.Errorf("Cannot install TLS certificates: %w", err)
		}
	}

	err = deployMesh(meshName, nodes, true)
	if err != nil {
		return "", fmt.Errorf("Error deploying the mesh with new topology: %w", err)
	}
	if err := activateNodes(meshName, newNodes, masterKey, version); err != nil { // NEW
		return "", fmt.Errorf("Cannot activate the new nodes: %w", err)
	}
	updatedNodes := make([]string, 0, len(nodes))
	for _, node := range nodes {
		updatedNodes = append(updatedNodes, node.Host)
	}

	config.Nodes = updatedNodes
	err = updateGoldConfig(".gold", config)
	if err != nil {
		return "", fmt.Errorf("Cannot update the .gold file with new topology: %w", err)
	}
	return fmt.Sprintf("Nodes attached to cluster: '%s'\n .gold file updated with new topology", meshName), nil
}

func handleNodeKilling(meshName string, oldNodes []Node) (string, error) {
	config, err := loadGoldConfig(".gold")
	if err != nil {
		return "", fmt.Errorf("Issue with the .gold file: %w", err)
	}

	if config.Cluster != meshName {
		return "", fmt.Errorf("Cluster mismatch: .gold has '%s', requested '%s'", config.Cluster, meshName)
	}

	nodes, err := nodesAfterRemoving(meshName, config.Nodes, oldNodes)
	if err != nil {
		return "", err
	}

	err = deployMesh(meshName, nodes, true)
	if err != nil {
		return "", fmt.Errorf("Error deploying the mesh with new topology: %w", err)
	}

	for _, node := range oldNodes {
		err := stopNatsServer(node)
		if err != nil {
			return "", fmt.Errorf("Failed to stop the removed node:%s: %w", node.Host, err)
		}
		if err := removeWorkerAndKeys(node); err != nil {
			return "", err
		}
		if err := wipeNatsData(node); err != nil {
			return "", err
		}
	}

	updatedNodes := make([]string, 0, len(nodes))
	for _, node := range nodes {
		updatedNodes = append(updatedNodes, node.Host)
	}

	config.Nodes = updatedNodes
	err = updateGoldConfig(".gold", config)
	if err != nil {
		return "", fmt.Errorf("Cannot update the .gold file with new topology: %w", err)
	}
	return fmt.Sprintf("Nodes:'%s' severed from the cluster: '%s'\n .gold file updated with new topology", oldNodes, meshName), nil
}

func handleClusterMorph(meshName string, UpNodes NodeSwitch) (string, error) {
	config, err := loadGoldConfig(".gold")
	if err != nil {
		return "", fmt.Errorf("Issue with the .gold file: %w", err)
	}

	if config.Cluster != meshName {
		return "", fmt.Errorf("Cluster mismatch: .gold has '%s', requested '%s'", config.Cluster, meshName)
	}

	desiredNodes, err := nodesAfterReplacing(meshName, config.Nodes, UpNodes)
	if err != nil {
		return "", err
	}
	err = deployMesh(meshName, desiredNodes, true)
	if err != nil {
		return "", fmt.Errorf("Error deploying the mesh with new topology: %w", err)
	}

	err = stopNatsServer(Node{Host: UpNodes.Old})
	if err != nil {
		return "", fmt.Errorf("Failed to stop the removed node:%s: %w", UpNodes.Old, err)
	}

	if err := removeWorkerAndKeys(Node{Host: UpNodes.Old}); err != nil {
		return "", err
	}
	if err := wipeNatsData(Node{Host: UpNodes.Old}); err != nil {
		return "", err
	}

	updatedNodes := make([]string, 0, len(desiredNodes))
	for _, node := range desiredNodes {
		updatedNodes = append(updatedNodes, node.Host)
	}

	config.Nodes = updatedNodes
	err = updateGoldConfig(".gold", config)
	if err != nil {
		return "", fmt.Errorf("Cannot update the .gold file with new topology: %w", err)
	}
	return fmt.Sprintf("Old Nodes severed from the cluster: '%s'\n .gold file updated with new topology", meshName), nil
}

func handleClusterDecimate(meshName string, force bool) (string, error) {
	config, err := loadGoldConfig(".gold")
	if err != nil {
		return "", fmt.Errorf("Issue with the .gold file: %w", err)
	}

	if config.Cluster != meshName {
		return "", fmt.Errorf("Cluster mismatch: .gold has '%s', requested '%s'", config.Cluster, meshName)
	}
	if len(config.Nodes) == 0 {
		return "", errors.New("Nodes absent in the .gold file")
	}

	if !force {
		if !confirmTermination(meshName) {
			return "", errors.New("Cluster termination cancelled by the user.")
		}
	}

	nodes := make([]Node, 0)
	for _, node := range config.Nodes {
		nodes = append(nodes, Node{Host: node})
	}

	for _, node := range nodes {
		if err := removeWorkerAndKeys(node); err != nil { // NEW
			return "", err
		}
		err := stopNatsServer(node)
		if err != nil {
			return "", fmt.Errorf("Failed to stop the removed node:%s: %w", node.Host, err)
		}

		if err := wipeNatsData(node); err != nil {
			return "", err
		}

		err = removeNatsConfig(node)
		if err != nil {
			return "", fmt.Errorf("Failed to remove the conf file for node '%s': %w", node.Host, err)
		}
	}

	if err := unpinMeshCA(meshName); err != nil {
		return "", fmt.Errorf("Cluster '%s' decimated, but its CA could not be unpinned on this machine: %w", meshName, err)
	}

	return fmt.Sprintf("Cluster: '%s' decimation successful.", meshName), nil
}

func getMonitoringEndpoint(client http.Client, url string, target interface{}) error {
	resp, err := client.Get(url)
	if err != nil {
		return err
	}

	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Error when reaching the URL: '%s': %v", url, resp.StatusCode)
	}

	if err := json.NewDecoder(resp.Body).Decode(target); err != nil {
		return err
	}
	return nil
}

func getNodeHealth(host string) NodeHealth {
	result := NodeHealth{Host: host}

	baseURL := fmt.Sprintf("http://%s:8222", host)

	client := http.Client{Timeout: 5 * time.Second}

	var varz struct {
		ServerId string `json:"server_id"`
	}

	if err := getMonitoringEndpoint(client, baseURL+"/varz", &varz); err != nil {
		result.Error = fmt.Sprintf("NATS health check failed: %v", err)
		return result
	}
	result.ServerID = varz.ServerId
	result.NATSHealthy = true

	var routez struct {
		NumRoutes int `json:"num_routes"`
		Routes    []struct {
			RemoteID string `json:"remote_id"`
		} `json:"routes"`
	}

	if err := getMonitoringEndpoint(client, baseURL+"/routez", &routez); err != nil {
		result.Error = fmt.Sprintf("Routes health check failed: %v", err)
		return result
	}
	result.NumRoutes = routez.NumRoutes

	connectedServers := make(map[string]struct{})
	for _, route := range routez.Routes {
		connectedServers[route.RemoteID] = struct{}{}
	}

	for serverId := range connectedServers {
		result.ConnectedServerIDS = append(result.ConnectedServerIDS, serverId)
	}

	result.RoutesHealthy = true

	var jetz map[string]interface{}

	if err := getMonitoringEndpoint(client, baseURL+"/jsz", &jetz); err != nil {
		result.Error = fmt.Sprintf("Jetstream health check failed: %v", err)
		return result
	}

	result.JetstreamHealthy = true

	result.Healthy = result.NATSHealthy && result.JetstreamHealthy && result.RoutesHealthy

	return result

}

func localNodeHealthJSON() string {
	data, _ := json.Marshal(getNodeHealth("127.0.0.1"))
	return string(data)
}

func fetchNodeHealth(node Node) NodeHealth {
	out, err := sshOutput(node, goldilocksInstallPath+" node-health")
	if err != nil {
		return NodeHealth{Host: node.Host, Error: "Cannot get health over SSH: " + err.Error()}
	}
	var health NodeHealth
	if err := json.Unmarshal(out, &health); err != nil {
		return NodeHealth{Host: node.Host, Error: "Invalid health report: " + err.Error()}
	}
	health.Host = node.Host
	return health
}

// activateNodes seals the master key into each node's TPM and starts its agent.
func activateNodes(meshName string, nodes []Node, masterKey []byte, version uint32) error {
	for _, node := range nodes {
		if err := importMasterKeyOnNode(node, masterKey, version); err != nil {
			return err
		}
		if err := deployAgentService(node, meshName); err != nil {
			return err
		}
	}
	return nil
}

func invokeClusterHealth(meshName string) (string, error) {
	var output strings.Builder
	config, err := loadGoldConfig(".gold")
	if err != nil {
		return "", fmt.Errorf("Couldn't load the .gold file exited with error: %w", err)
	}
	if config.Cluster != meshName {
		return "", fmt.Errorf("Cluster mismatch: .gold has '%s', invoked for '%s'", config.Cluster, meshName)
	}

	if len(config.Nodes) == 0 {
		return "", errors.New("Length of the nodes cannot be zero. Nodes are expected in the .gold")
	}

	results := make([]NodeHealth, 0, len(config.Nodes))
	clusterHealthy := true
	for _, host := range config.Nodes {
		node := Node{Host: host}
		health := fetchNodeHealth(node)

		results = append(results, health)
		if !health.Healthy {
			clusterHealthy = false
		}

	}

	expectedPeers := len(config.Nodes) - 1
	for i := range results {
		if len(results[i].ConnectedServerIDS) != expectedPeers {
			clusterHealthy = false
			results[i].RoutesHealthy = false
			results[i].Healthy = false
		}
	}

	status := "HEALTHY"
	if !clusterHealthy {
		status = "UNHEALTHY"
	}
	fmt.Fprintf(&output, "Cluster: %s\nStatus: %s\nNodes: %d\n\n", meshName, status, len(results))
	for _, health := range results {
		output.WriteString(formatNodeHealth(health, expectedPeers))
		output.WriteString("\n")
	}

	return output.String(), nil
}
