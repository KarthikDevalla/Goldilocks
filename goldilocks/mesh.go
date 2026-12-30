package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"goldilocks/durable"
	"goldilocks/iam"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
	"gopkg.in/yaml.v3"
)

type Node struct {
	Host string
	User string
}

type GoldilocksConfig struct {
	Cluster string    `yaml:"CLUSTER"`
	Nodes   []string  `yaml:"NODES"`
	INJECT  InjectMap `yaml:"INJECT"`
}

type NodeHealth struct {
	Host               string
	ServerID           string
	Healthy            bool
	NATSHealthy        bool
	JetstreamHealthy   bool
	RoutesHealthy      bool
	ConnectedServerIDS []string
	ConfigLoadTime     time.Time // when NATS last (re)loaded its config
	Error              string
}

const (
	natsInstallPath = "/usr/local/bin/nats-server"
	natsStoreDir    = "/var/lib/nats/jetstream"
	natsConfFile    = "/etc/nats/nats.conf"
	natsServicePath = "/etc/systemd/system/nats.service"
)

const natsServiceUnit = `[Unit]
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

func validateClusterInput(meshName string, nodes []Node) error {
	if meshName == "" {
		return errors.New("Mesh name cannot be empty")
	}
	if !meshNamePattern.MatchString(meshName) {
		return errors.New("Mesh name may only contain letters, digits and '-'")
	}
	if err := checkClusterSize(len(nodes)); err != nil {
		return err
	}
	seen := make(map[string]bool)
	for _, node := range nodes {
		if err := validateNodeHost(node.Host); err != nil {
			return err
		}
		if seen[node.Host] {
			return fmt.Errorf("Duplicate node in .gold: %s", node.Host)
		}
		seen[node.Host] = true
	}
	return nil
}

// ---- Node setup over SSH ----

func checkSSH(node Node) error { return remote(node, "SSH connection", "true") }

func createNatsDirectories(node Node) error {
	return remote(node, "Creating the NATS directories", "sudo mkdir -p /etc/nats /var/log/nats "+natsStoreDir)
}

func deployNatsService(node Node) error {
	return writeRemoteFile(node, natsServicePath, "0644", []byte(natsServiceUnit))
}

func configureNatsService(node Node) error {
	return remote(node, "Enabling NATS", "sudo systemctl daemon-reload && sudo systemctl enable nats")
}

func deployConfig(node Node, conf string) error {
	return writeRemoteFile(node, natsConfFile, "0644", []byte(conf))
}

func restartNatsServer(node Node) error {
	return remote(node, "Restarting NATS", "sudo systemctl restart nats")
}

func stopNatsServer(node Node) error {
	return remote(node, "Stopping NATS", "sudo systemctl stop nats")
}

func wipeNatsData(node Node) error {
	return remote(node, "Removing the JetStream data", "sudo rm -rf "+natsStoreDir)
}

// removeNatsService disables NATS and removes its unit and config, so the
// node does not crash-loop on its next boot.
func removeNatsService(node Node) error {
	return remote(node, "Removing the NATS service", fmt.Sprintf(
		"sudo systemctl disable --now nats 2>/dev/null || true; sudo rm -f %s %s && sudo systemctl daemon-reload",
		natsServicePath, natsConfFile))
}

// reloadNatsServer makes NATS re-read its config without a restart, then
// checks that it did: NATS ignores a reload with a bad config and only says
// so in its log, so "signal sent" is not enough.
func reloadNatsServer(node Node, before time.Time) error {
	if err := remote(node, "Reloading NATS", "sudo systemctl kill --signal=HUP nats"); err != nil {
		return err
	}
	for attempt := 0; attempt < 10; attempt++ {
		time.Sleep(time.Second)
		if health := fetchNodeHealth(node); health.ConfigLoadTime.After(before) {
			return nil
		}
	}
	return fmt.Errorf("NATS on '%s' did not take the new config; check 'journalctl -u nats' on that node", node.Host)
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
	// Written into place as root, never through /tmp.
	if err := writeRemoteFile(node, natsInstallPath, "0755", binary); err != nil {
		return err
	}
	return remote(node, "Checking the NATS binary", natsInstallPath+" --version")
}

// provisionNode installs NATS and its service. Safe to run again on a node
// that is already provisioned.
func provisionNode(node Node) error {
	if err := checkSSH(node); err != nil {
		return err
	}
	if err := checkGoldilocksInstalled(node); err != nil {
		return err
	}
	if err := installNats(node); err != nil {
		return fmt.Errorf("Failed installing NATS on '%s': %w", node.Host, err)
	}
	if err := createNatsDirectories(node); err != nil {
		return err
	}
	if err := deployNatsService(node); err != nil {
		return err
	}
	return configureNatsService(node)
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

// ---- .gold ----

func loadGoldConfig(path string) (*GoldilocksConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("Cannot read .gold file: %w", err)
	}
	var config GoldilocksConfig
	if err := yaml.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("Error parsing .gold file: %w", err)
	}
	if config.Cluster == "" {
		return nil, errors.New("Cluster name missing in .gold file")
	}
	if len(config.Nodes) == 0 {
		return nil, errors.New("No nodes listed in .gold: add the mesh's hosts under NODES")
	}
	// Hosts end up in SSH commands: check them before anything uses them.
	for _, host := range config.Nodes {
		if err := validateNodeHost(host); err != nil {
			return nil, fmt.Errorf(".gold: %w", err)
		}
	}
	return &config, nil
}

// updateGoldNodes rewrites only the NODES list of .gold. Comments, key
// order, INJECT and the comment on any node that stays are kept; YAML
// re-encoding may drop blank lines.
func updateGoldNodes(path string, hosts []string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("Cannot read .gold: %w", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("Cannot read .gold: %w", err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("Cannot parse .gold: %w", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return errors.New(".gold is not a YAML map")
	}
	root := doc.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "NODES" {
			continue
		}
		old := root.Content[i+1]
		kept := make(map[string]*yaml.Node, len(old.Content))
		for _, item := range old.Content {
			kept[item.Value] = item
		}
		seq := &yaml.Node{
			Kind: yaml.SequenceNode, Tag: "!!seq", Style: old.Style,
			HeadComment: old.HeadComment, LineComment: old.LineComment, FootComment: old.FootComment,
		}
		for _, host := range hosts {
			item, ok := kept[host]
			if !ok {
				item = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: host}
			}
			seq.Content = append(seq.Content, item)
		}
		root.Content[i+1] = seq

		var out bytes.Buffer
		enc := yaml.NewEncoder(&out)
		enc.SetIndent(2)
		if err := enc.Encode(&doc); err != nil {
			return err
		}
		if err := enc.Close(); err != nil {
			return err
		}
		return durable.WriteFile(path, out.Bytes(), info.Mode().Perm())
	}
	return errors.New(".gold has no NODES key")
}

// ---- Deploying and connecting ----

// deployMesh writes every node's config, then puts it into effect: nodes in
// start are (re)started, and every other node reloads its config in place.
func deployMesh(meshName string, nodes, start []Node) error {
	starting := make(map[string]bool, len(start))
	for _, node := range start {
		starting[node.Host] = true
	}

	// Every node must run this goldilocks version: deploys rely on its
	// nats-auth and node-health.
	for _, node := range nodes {
		if err := checkGoldilocksInstalled(node); err != nil {
			return err
		}
	}

	// A node that is reloaded must already be running. Note when it last
	// loaded its config, to check below that the reload took effect.
	loadedAt := make(map[string]time.Time)
	for _, node := range nodes {
		if starting[node.Host] {
			continue
		}
		health := fetchNodeHealth(node)
		if !health.NATSHealthy {
			return fmt.Errorf("NATS is not running on '%s' (%s). Start it, or remove the node with kill-nodes first", node.Host, health.Error)
		}
		loadedAt[node.Host] = health.ConfigLoadTime
	}

	for _, node := range nodes {
		if err := deployConfig(node, generateNatsConf(meshName, node, nodes)); err != nil {
			return fmt.Errorf("Goldilocks config deployment failed on %s: %w", node.Host, err)
		}
		if out, err := runSSH(node, fmt.Sprintf("sudo %s nats-auth %s", goldilocksInstallPath, meshName), nil); err != nil {
			return fmt.Errorf("Cannot set NATS permissions on '%s': %s", node.Host, out)
		}
	}

	for _, node := range nodes {
		if starting[node.Host] {
			if err := restartNatsServer(node); err != nil {
				return fmt.Errorf("Goldilocks server cannot start on '%s': %w", node.Host, err)
			}
			continue
		}
		if err := reloadNatsServer(node, loadedAt[node.Host]); err != nil {
			return err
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
	return nc, config, nil
}

// ---- cluster-init ----

func InvokeClusterInit(meshName, sshUser string) (string, error) {
	config, err := loadGoldConfig(".gold")
	if err != nil {
		return "", err
	}
	if config.Cluster != meshName {
		return "", fmt.Errorf("Cluster mismatch: .gold has '%s', requested '%s'", config.Cluster, meshName)
	}
	nodesList := meshNodes(config.Nodes, sshUser)
	if err := validateClusterInput(meshName, nodesList); err != nil {
		return "", fmt.Errorf("Invalid mesh in .gold: %w", err)
	}
	// Check every node before changing any of them.
	for _, node := range nodesList {
		if err := checkNodeUnused(node); err != nil {
			return "", err
		}
	}
	for _, node := range nodesList {
		if err := provisionNode(node); err != nil {
			return "", fmt.Errorf("Failed provisioning node '%s': %w", node.Host, err)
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
	// Every node is (re)started: on a retry NATS may still be running with
	// the certificates of the failed attempt.
	if err := deployMesh(meshName, nodesList, nodesList); err != nil {
		return "", fmt.Errorf("Cannot deploy the current mesh topology: %w", err)
	}

	// From here on the key may be sealed on some nodes: every failure must
	// print the backup, or the key is lost.
	keySealed = true
	if err := activateNodes(meshName, nodesList, masterKey, version); err != nil {
		return "", initIncomplete(masterKey, version, fmt.Errorf("Cannot activate the nodes: %w", err))
	}

	nc, err := dialMesh(config)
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

// ---- add-nodes, kill-nodes, cluster-decimate ----

func handleNodeAddition(meshName string, newNodes []Node, masterKey []byte, version uint32, sshUser string) (string, error) {
	config, err := loadGoldConfig(".gold")
	if err != nil {
		return "", fmt.Errorf("Issue with the .gold file: %w", err)
	}
	if config.Cluster != meshName {
		return "", fmt.Errorf("Cluster mismatch: .gold has '%s', requested '%s'", config.Cluster, meshName)
	}

	existing := meshNodes(config.Nodes, sshUser)
	nodes, err := nodesAfterAdding(existing, newNodes)
	if err != nil {
		return "", err
	}
	caPEM, lockedCAKey, err := fetchMeshCA(existing)
	if err != nil {
		return "", err
	}
	// Check every new node before changing any of them.
	for _, newNode := range newNodes {
		if err := checkNodeJoinable(newNode, caPEM); err != nil {
			return "", err
		}
	}
	// Unlock first: it proves this CA belongs to this master key before we pin it.
	ca, err := unlockMeshCA(caPEM, lockedCAKey, masterKey, version, meshName)
	if err != nil {
		return "", err
	}
	defer ca.wipe()
	if _, _, err := pinMeshCA(meshName, caPEM); err != nil {
		return "", err
	}

	for _, newNode := range newNodes {
		if err := provisionNode(newNode); err != nil {
			return "", fmt.Errorf("Failed provisioning node '%s': %w", newNode.Host, err)
		}
		if err := certifyNode(newNode, ca, lockedCAKey); err != nil {
			return "", fmt.Errorf("Cannot install TLS certificates: %w", err)
		}
	}

	// New nodes start; the existing ones reload and route to them.
	if err := deployMesh(meshName, nodes, newNodes); err != nil {
		return "", fmt.Errorf("Error deploying the mesh with new topology: %w", err)
	}
	if err := activateNodes(meshName, newNodes, masterKey, version); err != nil {
		return "", fmt.Errorf("Cannot activate the new nodes: %w", err)
	}

	if err := updateGoldNodes(".gold", nodeHosts(nodes)); err != nil {
		return "", fmt.Errorf("The nodes were added, but .gold could not be updated: %w. Add %v under NODES yourself", err, nodeHosts(newNodes))
	}
	return fmt.Sprintf("Nodes %v attached to mesh '%s'; .gold updated.", nodeHosts(newNodes), meshName), nil
}

func handleNodeKilling(meshName string, oldNodes []Node, sshUser string) (string, error) {
	config, err := loadGoldConfig(".gold")
	if err != nil {
		return "", fmt.Errorf("Issue with the .gold file: %w", err)
	}
	if config.Cluster != meshName {
		return "", fmt.Errorf("Cluster mismatch: .gold has '%s', requested '%s'", config.Cluster, meshName)
	}

	remaining, err := nodesAfterRemoving(meshName, meshNodes(config.Nodes, sshUser), oldNodes)
	if err != nil {
		return "", err
	}

	// 1. The remaining nodes stop routing to the old ones.
	if err := deployMesh(meshName, remaining, nil); err != nil {
		return "", fmt.Errorf("Error deploying the mesh with new topology: %w", err)
	}

	// 2. Stop NATS on the old nodes. A node that does not answer is skipped
	//    and reported: it is down, which is often why it is being removed.
	var problems []nodeProblem
	var reachable []Node
	for _, node := range oldNodes {
		if err := withRetry(func() error { return stopNatsServer(node) }); err != nil {
			problems = append(problems, nodeProblem{host: node.Host, step: "stopping NATS", err: err})
			continue
		}
		reachable = append(reachable, node)
	}

	// 3. JetStream forgets the old nodes, so they stop counting as voters.
	//    This goes through a remaining node, so it works for dead nodes too.
	for _, node := range oldNodes {
		if err := removeJetStreamPeer(remaining, node.Host); err != nil {
			return "", fmt.Errorf("%w\n\nThe other nodes no longer route to '%s', but JetStream still counts it as a member. "+
				"Fix the cause and run kill-nodes again; .gold was not changed.%s", err, node.Host, formatProblems(problems))
		}
	}

	// 4. Wipe the old nodes that answered.
	for _, node := range reachable {
		if p := teardownNode(node); p != nil {
			problems = append(problems, *p)
		}
	}

	if err := updateGoldNodes(".gold", nodeHosts(remaining)); err != nil {
		return "", fmt.Errorf("The nodes were removed, but .gold could not be updated: %w. Remove %v from NODES yourself%s",
			err, nodeHosts(oldNodes), formatProblems(problems))
	}

	msg := fmt.Sprintf("Nodes %v removed from mesh '%s'; .gold updated.\n"+
		"Vaults created with --replicas 1 whose only copy was on these nodes are gone. "+
		"JetStream places the missing copies of other vaults on the remaining nodes where it can.",
		nodeHosts(oldNodes), meshName)
	if len(problems) > 0 {
		return msg + formatProblems(problems), errNodesSkipped
	}
	return msg, nil
}

func handleClusterDecimate(meshName string, force bool, sshUser string) (string, error) {
	config, err := loadGoldConfig(".gold")
	if err != nil {
		return "", fmt.Errorf("Issue with the .gold file: %w", err)
	}
	if config.Cluster != meshName {
		return "", fmt.Errorf("Cluster mismatch: .gold has '%s', requested '%s'", config.Cluster, meshName)
	}
	if !force && !confirmTermination(meshName) {
		return "", errors.New("Cluster termination cancelled by the user.")
	}

	var problems []nodeProblem
	for _, node := range meshNodes(config.Nodes, sshUser) {
		if p := teardownNode(node); p != nil {
			problems = append(problems, *p)
		}
	}

	msg := fmt.Sprintf("Cluster '%s' decimated. .gold was left as it is; reuse it for a new cluster-init or delete it.", meshName)
	if err := unpinMeshCA(meshName); err != nil {
		msg += fmt.Sprintf("\nThe mesh CA could not be unpinned on this machine: %v", err)
	}
	if err := iam.DeleteToken(meshName); err != nil {
		msg += fmt.Sprintf("\nThe saved access token could not be deleted: %v", err)
	}
	if len(problems) > 0 {
		return msg + formatProblems(problems), errNodesSkipped
	}
	return msg, nil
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

// ---- Health ----

func getMonitoringEndpoint(client http.Client, url string, target interface{}) error {
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Error when reaching the URL: '%s': %v", url, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(target)
}

func getNodeHealth(host string) NodeHealth {
	result := NodeHealth{Host: host}
	baseURL := fmt.Sprintf("http://%s:8222", host)
	client := http.Client{Timeout: 5 * time.Second}

	var varz struct {
		ServerID       string    `json:"server_id"`
		ConfigLoadTime time.Time `json:"config_load_time"`
	}
	if err := getMonitoringEndpoint(client, baseURL+"/varz", &varz); err != nil {
		result.Error = fmt.Sprintf("NATS health check failed: %v", err)
		return result
	}
	result.ServerID = varz.ServerID
	result.ConfigLoadTime = varz.ConfigLoadTime
	result.NATSHealthy = true

	var routez struct {
		Routes []struct {
			RemoteID string `json:"remote_id"`
		} `json:"routes"`
	}
	if err := getMonitoringEndpoint(client, baseURL+"/routez", &routez); err != nil {
		result.Error = fmt.Sprintf("Routes health check failed: %v", err)
		return result
	}
	// Route pooling opens several routes per peer: count each peer once.
	connectedServers := make(map[string]struct{})
	for _, route := range routez.Routes {
		connectedServers[route.RemoteID] = struct{}{}
	}
	for serverID := range connectedServers {
		result.ConnectedServerIDS = append(result.ConnectedServerIDS, serverID)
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

func invokeClusterHealth(meshName, sshUser string) (string, error) {
	config, err := loadGoldConfig(".gold")
	if err != nil {
		return "", fmt.Errorf("Couldn't load the .gold file: %w", err)
	}
	if config.Cluster != meshName {
		return "", fmt.Errorf("Cluster mismatch: .gold has '%s', invoked for '%s'", config.Cluster, meshName)
	}

	results := make([]NodeHealth, 0, len(config.Nodes))
	clusterHealthy := true
	for _, node := range meshNodes(config.Nodes, sshUser) {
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

	var output strings.Builder
	fmt.Fprintf(&output, "Cluster: %s\nStatus: %s\nNodes: %d\n\n", meshName, healthStatus(clusterHealthy), len(results))
	for _, health := range results {
		output.WriteString(formatNodeHealth(health, expectedPeers))
		output.WriteString("\n")
	}
	return output.String(), nil
}
