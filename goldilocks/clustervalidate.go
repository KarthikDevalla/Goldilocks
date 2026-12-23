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

func nodesAfterAdding(existing []string, add []Node) ([]Node, error) {
	if len(existing) == 0 {
		return nil, errors.New("There is no mesh to join: .gold lists no nodes. Use 'goldilocks cluster-init' to create one")
	}
	if len(add) == 0 {
		return nil, errors.New("No nodes to add")
	}
	seen := make(map[string]bool)
	nodes := make([]Node, 0, len(existing)+len(add))
	for _, host := range existing {
		seen[host] = true
		nodes = append(nodes, Node{Host: host})
	}
	for _, node := range add {
		if seen[node.Host] {
			return nil, fmt.Errorf("Node '%s' is already part of the mesh (or listed twice)", node.Host)
		}
		seen[node.Host] = true
		nodes = append(nodes, node)
	}
	// Only a mesh created before this rule can be below the minimum; adding
	// nodes is how it gets back to a safe size, so the result is what counts.
	if err := checkClusterSize(len(nodes)); err != nil {
		return nil, err
	}
	return nodes, nil
}

// nodesAfterRemoving returns the mesh after kill-nodes.
func nodesAfterRemoving(mesh string, existing []string, remove []Node) ([]Node, error) {
	inMesh := make(map[string]bool)
	for _, host := range existing {
		inMesh[host] = true
	}
	drop := make(map[string]bool)
	for _, node := range remove {
		if !inMesh[node.Host] {
			return nil, fmt.Errorf("Node '%s' is not part of the mesh '%s'", node.Host, mesh)
		}
		drop[node.Host] = true
	}
	nodes := make([]Node, 0, len(existing))
	for _, host := range existing {
		if !drop[host] {
			nodes = append(nodes, Node{Host: host})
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

// nodesAfterReplacing returns the mesh after cluster-alter old->new. The new
// node must already have been added with add-nodes (which gives it its
// certificate and master key), so the old node is simply dropped; the new
// node keeps the single place it already has in the list.
func nodesAfterReplacing(mesh string, existing []string, sw NodeSwitch) ([]Node, error) {
	if sw.Old == sw.New {
		return nil, fmt.Errorf("Old and new node are the same: '%s'", sw.Old)
	}
	hasOld, hasNew := false, false
	for _, host := range existing {
		hasOld = hasOld || host == sw.Old
		hasNew = hasNew || host == sw.New
	}
	if !hasOld {
		return nil, fmt.Errorf("Couldn't resolve the node '%s' in mesh '%s'", sw.Old, mesh)
	}
	if !hasNew {
		return nil, fmt.Errorf("Couldn't resolve the new node '%s'. Add it first with 'goldilocks add-nodes %s %s'", sw.New, mesh, sw.New)
	}
	return nodesAfterRemoving(mesh, existing, []Node{{Host: sw.Old}})
}
