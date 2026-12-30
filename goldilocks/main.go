package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"goldilocks/iam"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] == "-h" || os.Args[1] == "--help" || os.Args[1] == "help" {
		printUsage()
		os.Exit(0)
	}
	command := os.Args[1]
	ctx := context.Background()

	switch command {

	// ---- Cluster: these SSH into the nodes as <ssh-user> ----

	case "cluster-init":
		args := nodeCommandArgs(os.Args[2:], 2, "goldilocks cluster-init <mesh-name> <ssh-user>   (nodes are read from .gold)")
		resp, err := InvokeClusterInit(args[0], args[1])
		if err != nil {
			fmt.Printf("Error initializing the cluster: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(resp)

	case "add-nodes":
		args := nodeCommandArgs(os.Args[2:], 3, "goldilocks add-nodes <mesh-name> <ssh-user> <node1,node2,...>")
		meshName, sshUser := args[0], args[1]
		nodes, err := parseNodeList(args[2], sshUser)
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		masterKey, version, err := readKeyBackup()
		if err != nil {
			fmt.Printf("Invalid master key backup: %v\n", err)
			os.Exit(1)
		}
		resp, err := handleNodeAddition(meshName, nodes, masterKey, version, sshUser)
		clear(masterKey)
		if err != nil {
			fmt.Printf("Cannot add the nodes to mesh '%s': %v\n", meshName, err)
			os.Exit(1)
		}
		fmt.Println(resp)

	case "kill-nodes":
		args := nodeCommandArgs(os.Args[2:], 3, "goldilocks kill-nodes <mesh-name> <ssh-user> <node1,node2,...>")
		meshName, sshUser := args[0], args[1]
		nodes, err := parseNodeList(args[2], sshUser)
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		resp, err := handleNodeKilling(meshName, nodes, sshUser)
		if resp != "" {
			fmt.Println(resp)
		}
		if err != nil {
			if !errors.Is(err, errNodesSkipped) {
				fmt.Printf("Cannot remove the nodes from mesh '%s': %v\n", meshName, err)
			}
			os.Exit(1)
		}

	case "cluster-status":
		fs := flag.NewFlagSet("cluster-status", flag.ExitOnError)
		watch := fs.Bool("watch", false, "Keep the status live, redrawing it until Ctrl-C")
		interval := fs.Duration("interval", 5*time.Second, "How often --watch redraws, e.g. 2s or 1m")
		posArgs, err := parseInterspersed(fs, os.Args[2:])
		if err != nil {
			fmt.Printf("Error parsing flags: %v\n", err)
			os.Exit(1)
		}
		args := nodeCommandArgs(posArgs, 2, "goldilocks cluster-status <mesh-name> <ssh-user> [--watch] [--interval 5s]")
		if *interval < time.Second {
			*interval = time.Second
		}
		os.Exit(runClusterStatus(args[0], args[1], *watch, *interval))

	case "cluster-decimate":
		fs := flag.NewFlagSet("cluster-decimate", flag.ExitOnError)
		force := fs.Bool("force", false, "Tear down the mesh without asking for confirmation")
		posArgs, err := parseInterspersed(fs, os.Args[2:])
		if err != nil {
			fmt.Printf("Error parsing flags: %v\n", err)
			os.Exit(1)
		}
		args := nodeCommandArgs(posArgs, 2, "goldilocks cluster-decimate <mesh-name> <ssh-user> [--force]")
		resp, err := handleClusterDecimate(args[0], *force, args[1])
		if resp != "" {
			fmt.Println(resp)
		}
		if err != nil {
			if !errors.Is(err, errNodesSkipped) {
				fmt.Printf("Cannot decimate the cluster: %v\n", err)
			}
			os.Exit(1)
		}

	// ---- Vaults ----

	case "create-vault":
		cvFlgset := flag.NewFlagSet("create-vault", flag.ExitOnError)
		replicas := cvFlgset.Int("replicas", defaultVaultReplicas, "Copies of the vault: 1, 3 or 5")
		maxSizeMB := cvFlgset.Int64("maxsize", 2, "Vault capacity in MB (1 to 1048576)")
		maxValueKB := cvFlgset.Int64("maxvaluesize", maxSecretSizeKB, "Largest single secret in KB (1 to 1024)")
		history := cvFlgset.Int("history", 5, "Revisions kept per secret (1 to 64)")
		compression := cvFlgset.Bool("compression", true, "Enable S2 stream compression")

		posArgs, err := parseInterspersed(cvFlgset, os.Args[2:])
		if err != nil {
			fmt.Printf("Error parsing flags: %v\n", err)
			os.Exit(1)
		}
		if len(posArgs) < 2 {
			fmt.Println("Usage: goldilocks create-vault <mesh-name> <vault-name> [flags]")
			os.Exit(1)
		}
		targetMesh := posArgs[0]
		targetVault := posArgs[1]
		spec, err := newVaultSpec(*replicas, *history, *maxSizeMB, *maxValueKB, *compression)
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		nc, goldcfg := mustConnectMesh(targetMesh)
		defer nc.Drain()

		if spec.Replicas > len(goldcfg.Nodes) {
			fmt.Printf("Replicas cannot be greater than the number of nodes. Provided '%d', maximum expected '%d'\n", spec.Replicas, len(goldcfg.Nodes))
			os.Exit(1)
		}
		resp, err := workerCreateVault(nc, ctx, targetMesh, targetVault, spec)
		if err != nil {
			fmt.Printf("Error creating the vault: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(resp)

	case "list-vaults":
		if len(os.Args) < 3 {
			fmt.Println("Usage: goldilocks list-vaults <mesh-name>")
			os.Exit(1)
		}
		targetMesh := os.Args[2]
		nc, _ := mustConnectMesh(targetMesh)
		defer nc.Drain()

		resp, err := workerListVaults(nc, ctx, targetMesh)
		if err != nil {
			fmt.Printf("Error encountered while fetching the vaults from mesh '%s': %s\n", targetMesh, err)
			os.Exit(1)
		}
		for _, vault := range resp {
			fmt.Println(vault)
		}

	case "destroy-vault":
		if len(os.Args) < 4 {
			fmt.Println("Usage: goldilocks destroy-vault <mesh-name> <vault-name>")
			os.Exit(1)
		}
		targetMesh := os.Args[2]
		targetVault := os.Args[3]
		nc, _ := mustConnectMesh(targetMesh)
		defer nc.Drain()

		resp, err := workerDestroyVault(nc, ctx, targetMesh, targetVault)
		if err != nil {
			fmt.Printf("Encountered an issue destroying the vault: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(resp)

	// ---- Secrets ----

	case "set", "update":
		if len(os.Args) < 5 || len(os.Args) > 6 {
			fmt.Printf("Usage: goldilocks %s <mesh-name> <vault> <key> [value]   (omit value to type it hidden, or pipe it in)\n", command)
			os.Exit(1)
		}
		targetMesh, targetVault, key := os.Args[2], os.Args[3], os.Args[4]
		var value string
		if len(os.Args) == 6 {
			value = os.Args[5]
		} else {
			v, err := readHiddenLine("Secret value: ")
			if err != nil {
				fmt.Printf("Cannot read the value: %v\n", err)
				os.Exit(1)
			}
			value = v
		}
		nc, _ := mustConnectMesh(targetMesh)
		defer nc.Drain()

		var resp string
		var err error
		if command == "set" {
			resp, err = workerSet(nc, ctx, targetMesh, targetVault, key, []byte(value))
		} else {
			resp, err = workerUpdate(nc, ctx, targetMesh, targetVault, key, []byte(value))
		}
		if err != nil {
			fmt.Printf("Cannot %s secret '%s' in vault '%s': %v\n", command, key, targetVault, err)
			os.Exit(1)
		}
		fmt.Println(resp)

	case "get":
		if len(os.Args) < 5 {
			fmt.Println("Usage: goldilocks get <mesh-name> <vault> <key>")
			os.Exit(1)
		}
		targetMesh := os.Args[2]
		targetVault := os.Args[3]
		Key := os.Args[4]
		nc, _ := mustConnectMesh(targetMesh)
		defer nc.Drain()
		val, err := workerGet(nc, ctx, targetMesh, targetVault, Key)
		if err != nil {
			fmt.Printf("Couldn't pull secret '%s' from the specified vault '%s'. Failed with error: %v\n", Key, fmt.Sprintf("%s@%s", targetMesh, targetVault), err)
			os.Exit(1)
		}
		fmt.Println(val)

	case "purge":
		purFlgset := flag.NewFlagSet("purge", flag.ExitOnError)
		force := purFlgset.Bool("force", false, "Force deletion of the secret without any history.")

		posArgs, err := parseInterspersed(purFlgset, os.Args[2:])
		if err != nil {
			fmt.Printf("Error parsing flags: %v\n", err)
			os.Exit(1)
		}
		if len(posArgs) < 3 {
			fmt.Println("Usage: goldilocks purge <mesh-name> <vault> <key> [--force]")
			os.Exit(1)
		}

		targetMesh := posArgs[0]
		targetVault := posArgs[1]
		Key := posArgs[2]
		nc, _ := mustConnectMesh(targetMesh)
		defer nc.Drain()

		resp, err := workerPurge(nc, ctx, targetMesh, targetVault, Key, *force)
		if err != nil {
			fmt.Printf("Cannot purge the key '%s' from the vault '%s', failed with error: %v\n", Key, targetVault, err)
			os.Exit(1)
		}
		fmt.Println(resp)

	case "run":
		if len(os.Args) < 3 {
			fmt.Println("Usage: goldilocks run <command> [args...]")
			os.Exit(1)
		}
		goldcfg, err := loadGoldConfig(".gold")
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		nc, err := dialMesh(goldcfg)
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		injected, err := handleSecretInjection(nc, ctx, goldcfg)
		nc.Drain()
		if err != nil {
			fmt.Printf("Injection failure: %v\n", err)
			os.Exit(1)
		}

		cmd := exec.Command(os.Args[2], os.Args[3:]...)
		cmd.Env = append(childEnv(), injected...)
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr

		if err := cmd.Run(); err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				os.Exit(exitErr.ExitCode()) // pass the child's exit code through
			}
			fmt.Println(err)
			os.Exit(1)
		}

	// ---- Access ----

	case "set-seed":
		if len(os.Args) < 3 {
			fmt.Println("Usage: goldilocks set-seed <mesh-name>    (asks for the token, or pipe it in)")
			os.Exit(1)
		}
		targetMesh := os.Args[2]
		token, err := readHiddenLine("Paste your access token: ")
		if err != nil {
			fmt.Printf("Cannot read the token: %v\n", err)
			os.Exit(1)
		}
		path, err := iam.SaveToken(targetMesh, token)
		if err != nil {
			fmt.Printf("Cannot set the seed at the moment, failed with: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Token for mesh '%s' saved to %s. Check it with 'goldilocks whoami %s'.\n", targetMesh, path, targetMesh)

	case "whoami":
		if len(os.Args) < 3 {
			fmt.Println("Usage: goldilocks whoami <mesh-name>")
			os.Exit(1)
		}
		targetMesh := os.Args[2]
		nc, _ := mustConnectMesh(targetMesh)
		defer nc.Drain()
		resp, err := workerWhoAmI(nc, ctx, targetMesh)
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		fmt.Print(resp)

	case "trust-ca":
		if len(os.Args) < 3 {
			fmt.Println("Usage: goldilocks trust-ca <mesh-name> < ca.pem")
			os.Exit(1)
		}
		targetMesh := os.Args[2]
		caPEM, err := io.ReadAll(io.LimitReader(os.Stdin, 64*1024))
		if err != nil {
			fmt.Printf("Cannot read the CA certificate: %v\n", err)
			os.Exit(1)
		}
		path, created, err := pinMeshCA(targetMesh, caPEM)
		if err != nil {
			fmt.Printf("Cannot trust this CA: %v\n", err)
			os.Exit(1)
		}
		fingerprint, _ := caFingerprint(caPEM)
		if created {
			fmt.Printf("CA for mesh '%s' pinned at %s\n", targetMesh, path)
		} else {
			fmt.Printf("This CA was already pinned for mesh '%s' (%s)\n", targetMesh, path)
		}
		fmt.Printf("Fingerprint: %s\nCheck it with your mesh admin before using the mesh.\n", fingerprint)

	// ---- Users and permissions ----

	case "add-user":
		if len(os.Args) < 5 || len(os.Args) > 6 {
			fmt.Println("Usage: goldilocks add-user <mesh-name> <user-name> <role> [vault-name]")
			fmt.Println("  vault-name: one vault, a prefix like 'team-*', or omit for every vault")
			os.Exit(1)
		}
		targetMesh, userName, role := os.Args[2], os.Args[3], os.Args[4]
		scope := iam.AnyVault
		if len(os.Args) == 6 {
			scope = os.Args[5]
		}
		nc, _ := mustConnectMesh(targetMesh)
		defer nc.Drain()
		resp, token, err := workerAddUser(nc, ctx, targetMesh, userName, role, scope)
		if err != nil {
			fmt.Printf("Cannot add the user '%s' to the mesh '%s': %v\n", userName, targetMesh, err)
			os.Exit(1)
		}
		fmt.Println(resp)
		fmt.Printf("\nACCESS TOKEN for '%s' (shown only once, hand it over securely):\n\n    %s\n\n", userName, token)
		fmt.Printf("They activate it with: goldilocks set-seed %s\n", targetMesh)

	case "revoke-user":
		if len(os.Args) < 4 {
			fmt.Println("Usage: goldilocks revoke-user <mesh-name> <user-name>")
			os.Exit(1)
		}
		targetMesh := os.Args[2]
		userName := os.Args[3]
		nc, _ := mustConnectMesh(targetMesh)
		defer nc.Drain()
		resp, err := workerRevokeUser(nc, ctx, targetMesh, userName)
		if err != nil {
			fmt.Printf("Cannot remove the user '%s' from the mesh '%s': %v\n", userName, targetMesh, err)
			os.Exit(1)
		}
		fmt.Println(resp)

	case "add-role", "remove-role":
		if len(os.Args) < 5 || len(os.Args) > 6 {
			fmt.Printf("Usage: goldilocks %s <mesh-name> <user-name> <role> [vault-name]\n", command)
			if command == "add-role" {
				fmt.Println("  vault-name: one vault, a prefix like 'team-*', or omit for every vault")
			} else {
				fmt.Println("  vault-name must match how the role was granted; omit it for every-vault roles")
			}
			os.Exit(1)
		}
		targetMesh, userName, role := os.Args[2], os.Args[3], os.Args[4]
		scope := iam.AnyVault
		if len(os.Args) == 6 {
			scope = os.Args[5]
		}
		nc, _ := mustConnectMesh(targetMesh)
		defer nc.Drain()
		var resp string
		var err error
		if command == "add-role" {
			resp, err = workerAddRole(nc, ctx, targetMesh, userName, role, scope)
		} else {
			resp, err = workerRemoveRole(nc, ctx, targetMesh, userName, role, scope)
		}
		if err != nil {
			fmt.Printf("Cannot %s: %v\n", command, err)
			os.Exit(1)
		}
		fmt.Println(resp)

	case "add-permissions", "revoke-permissions":
		if len(os.Args) < 5 {
			fmt.Printf("Usage: goldilocks %s <mesh-name> <user-or-role> <vault:action,vault:action...>\n", command)
			fmt.Println("  e.g. payments:get,payments:set   team-*:update   *:list-vaults")
			os.Exit(1)
		}
		targetMesh := os.Args[2]
		subject := os.Args[3]
		perms := strings.Split(strings.Join(os.Args[4:], ","), ",")
		nc, _ := mustConnectMesh(targetMesh)
		defer nc.Drain()
		var resp string
		var err error
		if command == "add-permissions" {
			resp, err = workerAddPermissions(nc, ctx, targetMesh, subject, perms)
		} else {
			resp, err = workerRevokePermissions(nc, ctx, targetMesh, subject, perms)
		}
		if err != nil {
			fmt.Printf("Cannot update permissions of '%s': %v\n", subject, err)
			os.Exit(1)
		}
		fmt.Println(resp)

	// ---- Run on the nodes by goldilocks itself ----

	case "import-key":
		resp, err := runImportKey()
		if err != nil {
			fmt.Printf("Master key import failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(resp)

	case "thread-genesis":
		if len(os.Args) < 3 {
			fmt.Println("Usage: goldilocks thread-genesis <mesh-name>")
			os.Exit(1)
		}
		if err := runAgent(os.Args[2]); err != nil {
			fmt.Printf("Worker failed: %v\n", err)
			os.Exit(1)
		}

	case "node-health":
		fmt.Println(localNodeHealthJSON())

	case "nats-setup": // run on a node (as root) by every deploy, over SSH
		if len(os.Args) < 3 {
			fmt.Println("Usage: goldilocks nats-setup <mesh-name>")
			os.Exit(1)
		}
		if err := setupNATS(os.Args[2]); err != nil {
			fmt.Fprintf(os.Stderr, "Cannot set up NATS on this node: %v\n", err)
			os.Exit(1)
		}

	case "tls-request": // run on a node (as root) by cluster-init and add-nodes, over SSH
		if len(os.Args) < 3 {
			fmt.Println("Usage: goldilocks tls-request <node-host>")
			os.Exit(1)
		}
		csr, err := createNodeKeyRequest(natsTLSDir, os.Args[2])
		if err != nil {
			fmt.Fprintf(os.Stderr, "Cannot create the node key: %v\n", err)
			os.Exit(1)
		}
		os.Stdout.Write(csr)

	case "peer-remove": // run on a remaining node (as root) by kill-nodes, over SSH
		if len(os.Args) < 3 {
			fmt.Println("Usage: goldilocks peer-remove <node-host>")
			os.Exit(1)
		}
		if err := removeMetaPeer(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}

	case "list-roles":
		if len(os.Args) < 3 {
			fmt.Println("Usage: goldilocks list-roles <mesh-name>")
			os.Exit(1)
		}
		targetMesh := os.Args[2]
		nc, _ := mustConnectMesh(targetMesh)
		defer nc.Drain()
		resp, err := workerListRoles(nc, ctx, targetMesh)
		if err != nil {
			fmt.Printf("Cannot list the roles of mesh '%s': %v\n", targetMesh, err)
			os.Exit(1)
		}
		fmt.Print(resp)

	case "version":
		fmt.Println(versionString())

	default:
		fmt.Printf("Unknown command '%s'. Run 'goldilocks help' for usage.\n", command)
		os.Exit(1)
	}
}

func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return positional, nil
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
}

// nodeCommandArgs checks the arguments of a command that SSHes into the
// nodes: <mesh> <ssh-user>, then any others. Exits with the usage line
// when the count is wrong or the user is invalid.
func nodeCommandArgs(args []string, want int, usage string) []string {
	if len(args) != want {
		fmt.Println("Usage: " + usage)
		os.Exit(1)
	}
	if err := validateSSHUser(args[1]); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	return args
}

// parseNodeList turns "host1,host2" into nodes that log in as user.
func parseNodeList(arg, user string) ([]Node, error) {
	var nodes []Node
	for _, host := range strings.Split(arg, ",") {
		host = strings.TrimSpace(host)
		if host == "" {
			continue
		}
		if err := validateNodeHost(host); err != nil {
			return nil, err
		}
		nodes = append(nodes, Node{Host: host, User: user})
	}
	if len(nodes) == 0 {
		return nil, errors.New("No nodes given")
	}
	return nodes, nil
}

func mustConnectMesh(targetMesh string) (*nats.Conn, *GoldilocksConfig) {
	nc, cfg, err := connectMesh(targetMesh)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	return nc, cfg
}

// childEnv is this process's environment without the goldilocks access
// token: the app gets the secrets it asked for in INJECT, never the token
// that could read everything else its user can.
func childEnv() []string {
	env := make([]string, 0, len(os.Environ()))
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, iam.TokenEnvVar+"=") {
			continue
		}
		env = append(env, kv)
	}
	return env
}
