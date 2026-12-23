// add permissions to the operations performed on the vault.
package main

import (
	"context"
	"flag"
	"fmt"
	"github.com/nats-io/nats.go"
	"goldilocks/iam"
	"io"
	"os"
	"os/exec"
	"strings"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] == "-h" || os.Args[1] == "--help" || os.Args[1] == "help" {
		printUsage()
		os.Exit(0)
	}
	command := os.Args[1]
	ctx := context.Background()

	switch command {

	case "cluster-init":
		cli_ini_flgset := flag.NewFlagSet("initialize", flag.ExitOnError)
		ssh_user := cli_ini_flgset.String("ssh-user", "", "SSH user for the nodes (default: $GOLDILOCKS_SSH_USER or ~/.ssh/config)")
		if len(os.Args) < 4 {
			fmt.Println("\nUsage:")
			fmt.Println("  goldilocks cluster-init <mesh-name> <node1,node2,node3....>")
			os.Exit(1)
		}

		meshName := os.Args[2]
		nodesList := strings.Split(os.Args[3], ",")

		if err := cli_ini_flgset.Parse(os.Args[4:]); err != nil {
			fmt.Printf("Error parsing flags: %v\n", err)
			os.Exit(1)
		}

		nodes := make([]Node, 0, len(nodesList))
		for _, host := range nodesList {
			host = strings.TrimSpace(host)
			if host == "" {
				continue
			}

			nodes = append(nodes, Node{Host: host, User: *ssh_user})
		}

		resp, err := InvokeClusterInit(meshName, nodes)
		if err != nil {
			fmt.Printf("Error intializing the cluster: %v", err)
			os.Exit(1)
		}
		fmt.Println(resp)

	case "cluster-decimate":
		deci_flgset := flag.NewFlagSet("decimate", flag.ExitOnError)
		force := deci_flgset.Bool("force", false, "Force deletion of the cluster without any confirmation.")

		posArgs, err := parseInterspersed(deci_flgset, os.Args[2:])
		if err != nil {
			fmt.Printf("Error parsing flags: %v\n", err)
			os.Exit(1)
		}

		if len(posArgs) < 1 {
			fmt.Println("Usage: goldilocks cluster-decimate <mesh-name> [--force]")
			os.Exit(1)
		}

		targetMesh := posArgs[0]
		resp, err := handleClusterDecimate(targetMesh, *force)
		if err != nil {
			fmt.Printf("Cannot decimate the cluster: %s", err)
			os.Exit(1)
		}
		fmt.Println(resp)

	case "add-nodes":
		if len(os.Args) != 4 {
			fmt.Println("Invalid argument declaration.\nUsage:")
			fmt.Println("  goldilocks add-nodes <mesh-name> <node1,node2,node3..>")
			os.Exit(1)
		}
		meshName := os.Args[2]
		newNodesList := strings.Split(os.Args[3], ",")
		nodes := make([]Node, 0, len(newNodesList))
		for _, host := range newNodesList {
			host = strings.TrimSpace(host)
			if host == "" {
				continue
			}

			nodes = append(nodes, Node{Host: host})
		}

		if len(nodes) == 0 {
			fmt.Println("Nodes argument absent, mandatory parameter must be assigned")
			os.Exit(1)
		}

		masterKey, version, err := readKeyBackup()
		if err != nil {
			fmt.Printf("Invalid master key backup: %v\n", err)
			os.Exit(1)
		}
		resp, err := handleNodeAddition(meshName, nodes, masterKey, version)
		clear(masterKey)
		if err != nil {
			fmt.Printf("Cannot add sepcified nodes to the cluster: '%s' at the moment. Please try again.", meshName)
			os.Exit(1)
		}
		fmt.Println(resp)

	case "kill-nodes":
		if len(os.Args) < 4 {
			fmt.Println("Invalid argument declaration.\nUsage:")
			fmt.Println("  goldilocks kill-nodes <mesh-name> <node-x>")
			os.Exit(1)
		}
		meshName := os.Args[2]
		oldNodesList := strings.Split(os.Args[3], ",")
		nodes := make([]Node, 0, len(oldNodesList))
		for _, host := range oldNodesList {
			host = strings.TrimSpace(host)
			if host == "" {
				continue
			}

			nodes = append(nodes, Node{Host: host})
		}
		resp, err := handleNodeKilling(meshName, nodes)
		if err != nil {
			fmt.Printf("Cannot kill the specified nodes on the cluster: '%s' at the moment. Please try again.", meshName)
			os.Exit(1)
		}
		fmt.Println(resp)

	case "cluster-alter":
		if len(os.Args) < 4 {
			fmt.Println("Invalid argument declaration.\nUsage:")
			fmt.Println("  goldilocks cluster-alter <mesh-name> <old-node->new-node>")
			os.Exit(1)
		}
		meshName := os.Args[2]
		upnodes := os.Args[3]
		replacement, err := NodeReplacement(upnodes)
		if err != nil {
			fmt.Printf("Issue replacing the node:%s", err)
			os.Exit(1)
		}
		resp, err := handleClusterMorph(meshName, replacement)
		if err != nil {
			fmt.Printf("Cannot update the following the nodes:%s", err)
			os.Exit(1)
		}
		fmt.Println(resp)

	case "cluster-status":
		if len(os.Args) < 3 {
			fmt.Println("Invalid argument declaration.\nUsage:")
			fmt.Println("  goldilocks cluster-status <mesh-name>")
			os.Exit(1)
		}

		targetMesh := os.Args[2]

		resp, err := invokeClusterHealth(targetMesh)
		if err != nil {
			fmt.Printf("Cannot fetch the current status of the mesh '%s' :%s", targetMesh, err)
			os.Exit(1)
		}
		fmt.Println(resp)

	case "create-vault": // the replicas should match the number of nodes ponder on this
		cv_flgset := flag.NewFlagSet("create-vault", flag.ExitOnError)
		replicas := cv_flgset.Int("replicas", defaultVaultReplicas, "Number of nodes that keep a copy of the vault (default: 3, or every node if fewer)")
		maxSizeMB := cv_flgset.Int64("maxsize", 2, "Max storage capacity in MB (e.g. 2000 for 2GB)")
		maxValueSizeMB := cv_flgset.Int64("maxvaluesize", 1, "Max single value size in MB")
		history := cv_flgset.Int("history", 5, "Number of historical revisions to keep")
		compression := cv_flgset.Bool("compression", true, "Enable S2 stream compression")

		posArgs, err := parseInterspersed(cv_flgset, os.Args[2:])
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
		if err := validateReplicas(*replicas); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		nc, goldcfg := mustConnectMesh(targetMesh)
		defer nc.Drain()

		if *replicas > len(goldcfg.Nodes) {
			fmt.Printf("Replicas cannot be greater than the number of nodes. Provided '%d', maximum expected '%d'\n", *replicas, len(goldcfg.Nodes))
			os.Exit(1)
		}

		spec := vaultSpec{
			Replicas:     *replicas,
			History:      uint8(*history),
			MaxBytes:     *maxSizeMB * 1024 * 1024,
			MaxValueSize: int32(*maxValueSizeMB * 1024 * 1024),
			Compression:  *compression,
		}
		resp, err := workerCreateVault(nc, ctx, targetMesh, targetVault, spec)
		if err != nil {
			fmt.Printf("Error creating the vault: %v", err)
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
			fmt.Printf("Error encountered while fecthing the vaults from mesh '%s': %s", targetMesh, err)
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
			fmt.Printf("Encountered an issue destroying the vault: %v", err)
			os.Exit(1)
		}
		fmt.Println(resp)

	case "set":
		if len(os.Args) < 6 {
			fmt.Println("Usage: goldilocks set <mesh-name> <vault> <key> <value>")
			os.Exit(1)
		}
		targetMesh := os.Args[2]
		targetVault := os.Args[3]
		Key := os.Args[4]
		Value := os.Args[5]
		nc, _ := mustConnectMesh(targetMesh)
		defer nc.Drain()

		resp, err := workerSet(nc, ctx, targetMesh, targetVault, Key, []byte(Value))
		if err != nil {
			fmt.Printf("Couldn't add secret: '%s' to the specified vault: '%s'. Failed with error: %v\n", Key, fmt.Sprintf("%s@%s", targetMesh, targetVault), err)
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

	case "update":
		if len(os.Args) < 6 {
			fmt.Println("Usage: goldilocks update <mesh-name> <vault> <key> <value>")
			os.Exit(1)
		}
		targetMesh := os.Args[2]
		targetVault := os.Args[3]
		Key := os.Args[4]
		Value := os.Args[5]
		nc, _ := mustConnectMesh(targetMesh)
		defer nc.Drain()

		resp, err := workerUpdate(nc, ctx, targetMesh, targetVault, Key, []byte(Value))
		if err != nil {
			fmt.Printf("Secret updation for key '%s' on vault '%s' failed: %v", Key, targetVault, err)
			os.Exit(1)
		}
		fmt.Println(resp)

	case "purge":
		pur_flgset := flag.NewFlagSet("purge", flag.ExitOnError)
		force := pur_flgset.Bool("force", false, "Force deletion of the secret without any history.")

		posArgs, err := parseInterspersed(pur_flgset, os.Args[2:])
		if err != nil {
			fmt.Printf("Error parsing flags: %v\n", err)
			os.Exit(1)
		}
		if len(posArgs) < 3 {
			fmt.Println("Usage: goldilocks purge <mesh-name> <vault> <key> <--force>")
			os.Exit(1)
		}

		targetMesh := posArgs[0]
		targetVault := posArgs[1]
		Key := posArgs[2]
		nc, _ := mustConnectMesh(targetMesh)
		defer nc.Drain()

		resp, err := workerPurge(nc, ctx, targetMesh, targetVault, Key, *force)
		if err != nil {
			fmt.Printf("Cannot purge the key '%s' from the vault '%s', failed with error: '%v", Key, targetVault, err)
			os.Exit(1)
		}
		fmt.Println(resp)

	case "run":
		if len(os.Args) < 3 {
			fmt.Println("Usage: goldilocks run <binary-name> <file-name>")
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

		env := os.Environ()

		injected, err := handleSecretInjection(nc, ctx, goldcfg)
		nc.Drain()
		if err != nil {
			fmt.Printf("Injection failure, failed with error: %v", err)
			os.Exit(1)
		}
		env = append(env, injected...)

		cmd := exec.Command(os.Args[2], os.Args[3:]...)
		cmd.Env = env

		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr

		if err := cmd.Run(); err != nil {
			os.Exit(1)
		}

	case "rotate-key":
		if len(os.Args) < 2 {
			fmt.Println("Usage: goldilocks rotate-key <mesh-name>")
			os.Exit(1)
		}
		fmt.Println("Not implemented yet")

	case "set-seed":
		if len(os.Args) < 3 {
			fmt.Println("Usage: goldilocks set-seed <mesh-name>    (reads the token from stdin)")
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

	case "node-health":
		fmt.Println(localNodeHealthJSON())

	case "nats-auth": // run on a node (as root) by every deploy, over SSH
		if len(os.Args) < 3 {
			fmt.Println("Usage: goldilocks nats-auth <mesh-name>")
			os.Exit(1)
		}
		if err := ensureNATSAuth(natsConfDir, os.Args[2]); err != nil {
			fmt.Fprintf(os.Stderr, "Cannot write the NATS permissions: %v\n", err)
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

func mustConnectMesh(targetMesh string) (*nats.Conn, *GoldilocksConfig) {
	nc, cfg, err := connectMesh(targetMesh)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	return nc, cfg
}
