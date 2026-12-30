package main

// cluster-status: a tree of the mesh and its nodes.
//
// Each node reports on itself ('goldilocks node-health', run over SSH): its
// NATS (from the monitoring port, localhost only), its JetStream, its worker
// (from systemd) and its disk. This machine asks every node at once, works
// out the mesh-wide picture (leader, quorum, links between nodes, members
// that .gold no longer lists) and draws it. --watch redraws it in place.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ---- What a node reports about itself ----

// NodeHealth is what 'goldilocks node-health' reports about its own node. It
// travels as JSON over SSH, so both sides must run the same goldilocks.
type NodeHealth struct {
	Host  string `json:"host"`
	Error string `json:"error,omitempty"` // the node could not be asked at all

	NATSHealthy    bool      `json:"nats_healthy"`
	NATSError      string    `json:"nats_error,omitempty"`
	ServerID       string    `json:"server_id"`
	ServerName     string    `json:"server_name"`
	NATSVersion    string    `json:"nats_version"`
	Started        time.Time `json:"started"`
	Now            time.Time `json:"now"`
	MemoryBytes    int64     `json:"memory_bytes"`
	CPUPercent     float64   `json:"cpu_percent"`
	ConfigLoadTime time.Time `json:"config_load_time"`
	RouteIDs       []string  `json:"route_ids"` // server IDs this node has a route to

	JetStreamHealthy bool       `json:"jetstream_healthy"`
	JetStreamError   string     `json:"jetstream_error,omitempty"`
	Leader           string     `json:"leader"`
	ClusterSize      int        `json:"cluster_size"`
	Peers            []metaPeer `json:"peers,omitempty"` // the other voters; only the leader reports them
	DataBytes        uint64     `json:"data_bytes"`

	Worker          string  `json:"worker"`            // systemd state: active, inactive, failed...
	DiskUsedPercent float64 `json:"disk_used_percent"` // -1 when unknown
}

type metaPeer struct {
	Name    string `json:"name"`
	Current bool   `json:"current"`
	Offline bool   `json:"offline"`
}

// natsDownReason says why NATS could not be asked, for error messages.
func (h NodeHealth) natsDownReason() string {
	if h.Error != "" {
		return h.Error
	}
	return h.NATSError
}

// collectNodeHealth runs ON THE NODE ('goldilocks node-health'). It only
// reads the local monitoring port and systemd, so it never needs root.
func collectNodeHealth() NodeHealth {
	h := NodeHealth{
		Worker:          systemdState(workerServiceName),
		DiskUsedPercent: diskUsedPercent(filepath.Dir(natsStateDir)),
	}
	client := &http.Client{Timeout: 5 * time.Second}
	const base = "http://127.0.0.1:8222"

	var varz struct {
		ServerID       string    `json:"server_id"`
		ServerName     string    `json:"server_name"`
		Version        string    `json:"version"`
		Start          time.Time `json:"start"`
		Now            time.Time `json:"now"`
		Mem            int64     `json:"mem"`
		CPU            float64   `json:"cpu"`
		ConfigLoadTime time.Time `json:"config_load_time"`
	}
	if err := getJSON(client, base+"/varz", &varz); err != nil {
		h.NATSError = err.Error()
		return h
	}
	h.NATSHealthy = true
	h.ServerID, h.ServerName, h.NATSVersion = varz.ServerID, varz.ServerName, varz.Version
	h.Started, h.Now = varz.Start, varz.Now
	h.MemoryBytes, h.CPUPercent, h.ConfigLoadTime = varz.Mem, varz.CPU, varz.ConfigLoadTime

	var routez struct {
		Routes []struct {
			RemoteID string `json:"remote_id"`
		} `json:"routes"`
	}
	if getJSON(client, base+"/routez", &routez) == nil {
		seen := make(map[string]bool)
		for _, r := range routez.Routes {
			// Route pooling opens several routes per peer: count each peer once.
			if !seen[r.RemoteID] {
				seen[r.RemoteID] = true
				h.RouteIDs = append(h.RouteIDs, r.RemoteID)
			}
		}
	}

	h.JetStreamHealthy, h.JetStreamError = jetStreamHealth(client, base+"/healthz")

	var jsz struct {
		Bytes uint64 `json:"bytes"`
		Meta  *struct {
			Leader   string     `json:"leader"`
			Size     int        `json:"cluster_size"`
			Replicas []metaPeer `json:"replicas"`
		} `json:"meta_cluster"`
	}
	if getJSON(client, base+"/jsz", &jsz) == nil {
		h.DataBytes = jsz.Bytes
		if jsz.Meta != nil {
			h.Leader, h.ClusterSize, h.Peers = jsz.Meta.Leader, jsz.Meta.Size, jsz.Meta.Replicas
		}
	}
	return h
}

func localNodeHealthJSON() string {
	data, _ := json.Marshal(collectNodeHealth())
	return string(data)
}

func getJSON(client *http.Client, url string, target any) error {
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s", url, resp.Status)
	}
	return json.NewDecoder(resp.Body).Decode(target)
}

// jetStreamHealth asks /healthz, which fails while JetStream is not ready or
// not caught up with the rest of the mesh.
func jetStreamHealth(client *http.Client, url string) (bool, string) {
	resp, err := client.Get(url)
	if err != nil {
		return false, err.Error()
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return true, ""
	}
	var body struct {
		Error string `json:"error"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if body.Error == "" {
		body.Error = resp.Status
	}
	return false, body.Error
}

// systemdState is what 'systemctl is-active' says about a unit.
func systemdState(unit string) string {
	out, _ := exec.Command("systemctl", "is-active", unit).Output()
	if state := strings.TrimSpace(string(out)); state != "" {
		return state
	}
	return "unknown"
}

// ---- Asking the nodes (admin machine) ----

func fetchNodeHealth(node Node) NodeHealth {
	out, err := sshOutput(node, goldilocksInstallPath+" node-health")
	if err != nil {
		return NodeHealth{Host: node.Host, Error: "SSH failed: " + err.Error()}
	}
	var health NodeHealth
	if err := json.Unmarshal(out, &health); err != nil {
		return NodeHealth{Host: node.Host, Error: "invalid health report (same goldilocks version on this node?): " + err.Error()}
	}
	health.Host = node.Host
	return health
}

// fetchAllHealth asks every node at once, so a dead node costs one SSH
// timeout in total, not one per node.
func fetchAllHealth(nodes []Node) []NodeHealth {
	results := make([]NodeHealth, len(nodes))
	var wg sync.WaitGroup
	for i, node := range nodes {
		wg.Go(func() { results[i] = fetchNodeHealth(node) })
	}
	wg.Wait()
	return results
}

// countVaults asks a worker how many vaults the mesh has, with this
// machine's token. Without a token or the right to list vaults it returns
// -1, and the status leaves the count out.
func countVaults(config *GoldilocksConfig) int {
	nc, err := dialMesh(config)
	if err != nil {
		return -1
	}
	defer nc.Close()
	vaults, err := workerListVaults(nc, context.Background(), config.Cluster)
	if err != nil {
		return -1
	}
	return len(vaults)
}

// ---- The mesh-wide picture ----

type quorumInfo struct {
	known               bool
	online, size, needs int
}

type meshReport struct {
	mesh     string
	hosts    []string
	nodes    []NodeHealth
	idToHost map[string]string
	problems map[string][]string // per node
	warnings []string            // mesh-wide
	leader   string
	quorum   quorumInfo
	vaults   int // -1 when unknown
	healthy  bool
	checked  time.Time
	took     time.Duration
}

func analyzeMesh(mesh string, hosts []string, nodes []NodeHealth) *meshReport {
	r := &meshReport{
		mesh: mesh, hosts: hosts, nodes: nodes, vaults: -1, healthy: true,
		idToHost: make(map[string]string), problems: make(map[string][]string),
	}
	for _, n := range nodes {
		if n.ServerID != "" {
			r.idToHost[n.ServerID] = n.Host
		}
		if r.leader == "" && n.Leader != "" {
			r.leader = n.Leader
		}
	}
	for _, n := range nodes {
		p := nodeProblems(n, hosts, r.idToHost)
		r.problems[n.Host] = p
		if len(p) > 0 {
			r.healthy = false
		}
	}

	// Quorum and membership, as the leader sees them: only the leader
	// reports the other voters.
	inGold := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		inGold[h] = true
	}
	for _, n := range nodes {
		if r.leader == "" || n.ServerName != r.leader || n.ClusterSize == 0 {
			continue
		}
		members := map[string]bool{n.ServerName: true}
		online := 1
		for _, peer := range n.Peers {
			members[peer.Name] = true
			if !peer.Offline {
				online++
			}
			if !inGold[peer.Name] {
				r.warnings = append(r.warnings, fmt.Sprintf(
					"%s is still a JetStream member but not in .gold: run 'sudo goldilocks peer-remove %s' on any node",
					peer.Name, peer.Name))
			}
		}
		for _, h := range hosts {
			if !members[h] {
				r.warnings = append(r.warnings, fmt.Sprintf("%s is in .gold but not a JetStream member: did add-nodes finish?", h))
			}
		}
		r.quorum = quorumInfo{known: true, online: online, size: n.ClusterSize, needs: n.ClusterSize/2 + 1}
		break
	}

	switch {
	case r.leader == "":
		r.warnings = append(r.warnings, "JetStream has no leader: secrets may be unavailable until enough nodes are back")
	case !r.quorum.known:
		r.warnings = append(r.warnings, fmt.Sprintf("quorum unknown: the leader, %s, could not be checked", r.leader))
	case r.quorum.online <= r.quorum.needs:
		r.warnings = append(r.warnings, "one more node down and the mesh stops accepting changes")
	}
	if len(r.warnings) > 0 {
		r.healthy = false
	}
	return r
}

func nodeProblems(n NodeHealth, hosts []string, idToHost map[string]string) []string {
	if n.Error != "" {
		return []string{n.Error}
	}
	if !n.NATSHealthy {
		return []string{"NATS is not answering: sudo systemctl status nats"}
	}
	var p []string
	if n.Worker != "active" {
		p = append(p, fmt.Sprintf("worker %s: sudo systemctl status %s", n.Worker, workerServiceName))
	}
	if !n.JetStreamHealthy {
		p = append(p, "JetStream not ready: "+n.JetStreamError)
	}
	if missing := missingLinks(n, hosts, idToHost); len(missing) > 0 {
		p = append(p, "no link to "+strings.Join(missing, ", "))
	}
	if n.DiskUsedPercent >= 90 {
		p = append(p, fmt.Sprintf("disk %.0f%% full", n.DiskUsedPercent))
	}
	if n.NATSVersion != "" && "v"+n.NATSVersion != embeddedNATSVersion {
		p = append(p, fmt.Sprintf("runs nats-server v%s, this goldilocks ships %s", n.NATSVersion, embeddedNATSVersion))
	}
	return p
}

// missingLinks lists the other nodes this node has no route to.
func missingLinks(n NodeHealth, hosts []string, idToHost map[string]string) []string {
	linked := make(map[string]bool, len(n.RouteIDs))
	for _, id := range n.RouteIDs {
		linked[idToHost[id]] = true
	}
	var missing []string
	for _, h := range hosts {
		if h != n.Host && !linked[h] {
			missing = append(missing, h)
		}
	}
	return missing
}

// ---- Drawing ----

type palette struct{ on bool }

func (p palette) wrap(code, s string) string {
	if !p.on {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}
func (p palette) green(s string) string { return p.wrap("32", s) }
func (p palette) red(s string) string   { return p.wrap("31", s) }
func (p palette) dim(s string) string   { return p.wrap("2", s) }
func (p palette) bold(s string) string  { return p.wrap("1", s) }

func isTerminal() bool {
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// colorEnabled: only on a terminal, and never when NO_COLOR is set.
func colorEnabled() bool {
	return isTerminal() && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
}

func renderReport(r *meshReport, p palette, note string) string {
	var b strings.Builder

	verdict := p.green("HEALTHY")
	switch {
	case r.leader == "":
		verdict = p.red("DOWN")
	case !r.healthy:
		verdict = p.red("DEGRADED")
	}
	header := []string{verdict}
	if r.quorum.known {
		header = append(header, fmt.Sprintf("quorum %d/%d (needs %d)", r.quorum.online, r.quorum.size, r.quorum.needs))
	} else {
		header = append(header, "quorum unknown")
	}
	if r.vaults >= 0 {
		header = append(header, fmt.Sprintf("%d vaults", r.vaults))
	}
	fmt.Fprintf(&b, "● %s  %s\n", p.bold(r.mesh), strings.Join(header, " · "))
	b.WriteString(p.dim("│") + "\n")

	for i, n := range r.nodes {
		last := i == len(r.nodes)-1
		branch, cont := "├── ", "│     "
		if last {
			branch, cont = "└── ", "      "
		}
		color := p.green
		if len(r.problems[n.Host]) > 0 {
			color = p.red
		}
		marker := "●"
		if n.ServerName != "" && n.ServerName == r.leader {
			marker = "★"
		}
		fmt.Fprintf(&b, "%s%s %s\n", p.dim(branch), marker, color(nodeSummary(n, r.leader)))
		if n.Error == "" && n.NATSHealthy {
			fmt.Fprintf(&b, "%s%s\n", p.dim(cont), nodeDetails(n, r.hosts, r.idToHost))
		}
		for _, problem := range r.problems[n.Host] {
			fmt.Fprintf(&b, "%s%s\n", p.dim(cont), p.red(problem))
		}
		if !last {
			b.WriteString(p.dim("│") + "\n")
		}
	}

	if len(r.warnings) > 0 {
		b.WriteString("\n")
	}
	for _, w := range r.warnings {
		b.WriteString(p.red(w) + "\n")
	}

	footer := []string{
		"goldilocks " + goldilocksVersion,
		natsVersions(r.nodes),
		"checked " + r.checked.Format("15:04:05"),
		fmt.Sprintf("%.1f s", r.took.Seconds()),
	}
	if note != "" {
		footer = append(footer, note)
	}
	b.WriteString("\n" + p.dim(strings.Join(footer, " · ")) + "\n")
	return b.String()
}

func nodeSummary(n NodeHealth, leader string) string {
	switch {
	case n.Error != "":
		return n.Host + "  unreachable"
	case !n.NATSHealthy:
		return n.Host + "  NATS down · worker " + workerWord(n.Worker)
	}
	role := "follower"
	if n.ServerName == leader {
		role = "leader"
	}
	return fmt.Sprintf("%s  %s · worker %s · up %s", n.Host, role, workerWord(n.Worker), humanDuration(n.Now.Sub(n.Started)))
}

func nodeDetails(n NodeHealth, hosts []string, idToHost map[string]string) string {
	others := len(hosts) - 1
	parts := []string{fmt.Sprintf("links %d/%d", others-len(missingLinks(n, hosts, idToHost)), others)}
	if n.DiskUsedPercent >= 0 {
		parts = append(parts, fmt.Sprintf("disk %.0f%%", n.DiskUsedPercent))
	}
	parts = append(parts,
		"mem "+humanBytes(uint64(n.MemoryBytes)),
		fmt.Sprintf("cpu %.0f%%", n.CPUPercent),
		"data "+humanBytes(n.DataBytes))
	return strings.Join(parts, " · ")
}

func workerWord(state string) string {
	if state == "active" {
		return "running"
	}
	return state
}

func natsVersions(nodes []NodeHealth) string {
	seen := make(map[string]bool)
	var versions []string
	for _, n := range nodes {
		if n.NATSVersion != "" && !seen[n.NATSVersion] {
			seen[n.NATSVersion] = true
			versions = append(versions, "v"+n.NATSVersion)
		}
	}
	if len(versions) == 0 {
		return "nats-server unknown"
	}
	sort.Strings(versions)
	return "nats-server " + strings.Join(versions, ", ")
}

func humanDuration(d time.Duration) string {
	switch {
	case d >= 24*time.Hour:
		return fmt.Sprintf("%dd %dh", int(d.Hours())/24, int(d.Hours())%24)
	case d >= time.Hour:
		return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
	case d >= time.Minute:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	default:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
}

func humanBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.0f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

// ---- Running it ----

// statusSession keeps what is worth reusing between --watch refreshes.
type statusSession struct {
	mesh, sshUser string
	p             palette
	vaults        int
	vaultsAt      time.Time
}

func (s *statusSession) check(note string) (string, bool, error) {
	config, err := loadGoldConfig(".gold")
	if err != nil {
		return "", false, fmt.Errorf("Couldn't load the .gold file: %w", err)
	}
	if config.Cluster != s.mesh {
		return "", false, fmt.Errorf("Cluster mismatch: .gold has '%s', invoked for '%s'", config.Cluster, s.mesh)
	}
	start := time.Now()
	var wg sync.WaitGroup
	// The vault count comes from a worker and is logged there, so it is
	// refreshed once a minute, not on every redraw.
	if start.Sub(s.vaultsAt) > time.Minute {
		s.vaultsAt = start
		wg.Go(func() { s.vaults = countVaults(config) })
	}
	nodes := fetchAllHealth(meshNodes(config.Nodes, s.sshUser))
	wg.Wait()

	r := analyzeMesh(s.mesh, config.Nodes, nodes)
	r.vaults = s.vaults
	r.checked, r.took = time.Now(), time.Since(start)
	return renderReport(r, s.p, note), r.healthy, nil
}

// runClusterStatus prints the status once, or keeps redrawing it with
// --watch. It returns the exit code: 0 when healthy, 1 otherwise.
func runClusterStatus(mesh, sshUser string, watch bool, interval time.Duration) int {
	s := &statusSession{mesh: mesh, sshUser: sshUser, p: palette{on: colorEnabled()}, vaults: -1}
	if !watch {
		out, healthy, err := s.check("")
		if err != nil {
			fmt.Println(err)
			return 1
		}
		fmt.Print(out)
		if healthy {
			return 0
		}
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	note := fmt.Sprintf("refreshing every %s, Ctrl-C to stop", interval)
	for {
		done := make(chan string, 1)
		go func() {
			out, _, err := s.check(note)
			if err != nil {
				out = err.Error() + "\n"
			}
			done <- out
		}()
		select {
		case <-ctx.Done():
			return 0
		case out := <-done:
			if isTerminal() {
				fmt.Print("\033[H\033[2J") // clear the screen, cursor to the top
			}
			fmt.Print(out)
		}
		select {
		case <-ctx.Done():
			return 0
		case <-time.After(interval):
		}
	}
}
