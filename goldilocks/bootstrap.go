package main

// Bootstrap: creating the root user of a new mesh.
//
// Clients cannot use JetStream directly, so cluster-init asks a worker to
// write the first identity state. Only the admin may do that, so the request
// carries a proof made from the master key (an HMAC), never the key itself.
//
// cluster-init creates root's token itself and the worker only registers it.
// So a lost reply loses nothing: cluster-init retries, and if the mesh turns
// out to be initialized already, it checks that its own token works.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
)

const (
	errBadBootstrapProof = "Invalid bootstrap proof: this is not the master key of this mesh"
	bootstrapTimeout     = 2 * time.Minute
)

// bootstrapProof binds the mesh, the node count and root's token to the
// master key, so none of them can be swapped in a copied request.
func bootstrapProof(masterKey []byte, mesh string, nodeCount int, rootToken string) []byte {
	mac := hmac.New(sha256.New, masterKey)
	for _, part := range []string{"goldilocks:bootstrap:v1", mesh, strconv.Itoa(nodeCount), rootToken} {
		mac.Write([]byte(part))
		mac.Write([]byte{0})
	}
	return mac.Sum(nil)
}

func validBootstrapProof(masterKey []byte, mesh string, nodeCount int, rootToken string, proof []byte) bool {
	return hmac.Equal(proof, bootstrapProof(masterKey, mesh, nodeCount, rootToken))
}

// workerBootstrap asks a worker to register rootToken as the root user,
// retrying while the new mesh starts up.
func workerBootstrap(nc *nats.Conn, mesh string, nodeCount int, masterKey []byte, rootToken string) error {
	req := workerRequest{
		NodeCount: nodeCount,
		RootToken: rootToken,
		Proof:     bootstrapProof(masterKey, mesh, nodeCount, rootToken),
	}
	deadline := time.Now().Add(bootstrapTimeout)
	for {
		_, err := requestWorker(nc, context.Background(), mesh, workerSubject(mesh, opBootstrap), req)
		if err == nil {
			return nil
		}
		if strings.Contains(err.Error(), "already initialized") {
			// An earlier attempt may have worked and only its reply was
			// lost: if root's token works, the mesh is ours.
			if _, werr := requestWorker(nc, context.Background(), mesh, workerSubject(mesh, opWhoAmI), workerRequest{Token: rootToken}); werr == nil {
				return nil
			}
			return err
		}
		if strings.Contains(err.Error(), errBadBootstrapProof) {
			return errors.New(errBadBootstrapProof)
		}
		// Anything else is the mesh still starting: no worker yet, JetStream
		// not ready, a reply lost while nodes connect. Try again.
		if time.Now().After(deadline) {
			return fmt.Errorf("Workers did not complete the setup in %s: %w", bootstrapTimeout, err)
		}
		time.Sleep(2 * time.Second)
	}
}
