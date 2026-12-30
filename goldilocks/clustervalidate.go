package main

// Cluster size rules.
//
// Goldilocks accepts a change only when a majority (more than half) of the
// nodes holding that data agree:
//
//	nodes  majority  can lose
//	  1       1         0
//	  2       2         0    <- worse than 1: both must be up
//	  3       2         1
//	  4       3         1    <- no safer than 3
//	  5       3         2
//
// So a mesh always has at least 3 nodes, and copies of a vault or of the
// identity store are kept on 1, 3 or 5 nodes, never 2 or 4.

import (
	"errors"
	"fmt"
)

const (
	minClusterSize       = 3
	defaultVaultReplicas = 3
	maxStreamReplicas    = 5
)

func checkClusterSize(count int) error {
	if count < minClusterSize {
		return fmt.Errorf("A mesh needs at least %d nodes; this mesh would have %d. "+
			"Every change must be confirmed by a majority of nodes: with %d, one can fail and the rest still agree; "+
			"with 2, both must be up, which is less reliable than 1", minClusterSize, count, minClusterSize)
	}
	return nil
}

func validateReplicas(n int) error {
	switch n {
	case 1, 3, 5:
		return nil
	}
	return fmt.Errorf("Replicas must be 1, 3 or 5, got %d. Every change must be confirmed by a majority of the copies: "+
		"2 copies need both up (less reliable than 1) and 4 survive no more failures than 3", n)
}

func identityReplicas(nodeCount int) int {
	if nodeCount >= maxStreamReplicas {
		return maxStreamReplicas
	}
	return minClusterSize
}

// nodesAfterAdding returns the mesh after add-nodes.
func nodesAfterAdding(existing, add []Node) ([]Node, error) {
	if len(existing) == 0 {
		return nil, errors.New("There is no mesh to join: .gold lists no nodes. Use 'goldilocks cluster-init' to create one")
	}
	if len(add) == 0 {
		return nil, errors.New("No nodes to add")
	}
	seen := make(map[string]bool)
	nodes := make([]Node, 0, len(existing)+len(add))
	for _, node := range existing {
		seen[node.Host] = true
		nodes = append(nodes, node)
	}
	for _, node := range add {
		if seen[node.Host] {
			return nil, fmt.Errorf("Node '%s' is already part of the mesh (or listed twice)", node.Host)
		}
		seen[node.Host] = true
		nodes = append(nodes, node)
	}
	if err := checkClusterSize(len(nodes)); err != nil {
		return nil, err
	}
	return nodes, nil
}

// nodesAfterRemoving returns the mesh after kill-nodes.
func nodesAfterRemoving(mesh string, existing, remove []Node) ([]Node, error) {
	inMesh := make(map[string]bool)
	for _, node := range existing {
		inMesh[node.Host] = true
	}
	drop := make(map[string]bool)
	for _, node := range remove {
		if !inMesh[node.Host] {
			return nil, fmt.Errorf("Node '%s' is not part of the mesh '%s'", node.Host, mesh)
		}
		drop[node.Host] = true
	}
	nodes := make([]Node, 0, len(existing))
	for _, node := range existing {
		if !drop[node.Host] {
			nodes = append(nodes, node)
		}
	}
	if len(nodes) == 0 {
		return nil, errors.New("Cannot remove every node. Use 'goldilocks cluster-decimate' to tear down the whole mesh")
	}
	if err := checkClusterSize(len(nodes)); err != nil {
		return nil, fmt.Errorf("%w. To replace a node, add the new one first ('goldilocks add-nodes'), then remove the old one", err)
	}
	return nodes, nil
}

// Vault size limits. NATS refuses any single message over 1 MB by default,
// so a secret can never be bigger than that, whatever the vault allows.
const (
	maxVaultHistory = 64      // NATS KV keeps at most 64 revisions per key
	maxVaultSizeMB  = 1 << 20 // 1 TB; also keeps the byte count far from overflowing
	maxSecretSizeKB = 1024    // 1 MB, the NATS message limit
)

// newVaultSpec checks the create-vault flags before converting them, so a
// large value can never wrap around, and builds the spec sent to the worker.
func newVaultSpec(replicas, history int, maxSizeMB, maxValueKB int64, compression bool) (vaultSpec, error) {
	if history < 1 || history > maxVaultHistory {
		return vaultSpec{}, fmt.Errorf("--history must be 1 to %d, got %d", maxVaultHistory, history)
	}
	if maxSizeMB < 1 || maxSizeMB > maxVaultSizeMB {
		return vaultSpec{}, fmt.Errorf("--maxsize must be 1 to %d MB, got %d", maxVaultSizeMB, maxSizeMB)
	}
	if maxValueKB < 1 || maxValueKB > maxSecretSizeKB {
		return vaultSpec{}, fmt.Errorf("--maxvaluesize must be 1 to %d KB (NATS refuses larger messages), got %d", maxSecretSizeKB, maxValueKB)
	}
	spec := vaultSpec{
		Replicas:     replicas,
		History:      uint8(history),
		MaxBytes:     maxSizeMB << 20,
		MaxValueSize: int32(maxValueKB << 10),
		Compression:  compression,
	}
	return spec, spec.validate()
}

// validate is the worker's check of a vault spec: any client can send one.
func (s vaultSpec) validate() error {
	if err := validateReplicas(s.Replicas); err != nil {
		return err
	}
	if s.History < 1 || int(s.History) > maxVaultHistory {
		return fmt.Errorf("History must be 1 to %d revisions, got %d", maxVaultHistory, s.History)
	}
	if s.MaxBytes < 1<<20 || s.MaxBytes > maxVaultSizeMB<<20 {
		return fmt.Errorf("Vault size must be 1 MB to %d MB, got %d bytes", maxVaultSizeMB, s.MaxBytes)
	}
	if s.MaxValueSize < 1<<10 || s.MaxValueSize > maxSecretSizeKB<<10 {
		return fmt.Errorf("Largest secret must be 1 KB to %d KB, got %d bytes", maxSecretSizeKB, s.MaxValueSize)
	}
	if int64(s.MaxValueSize) > s.MaxBytes {
		return errors.New("The largest secret cannot be bigger than the vault")
	}
	return nil
}
