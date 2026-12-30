package main

// Removing a server from JetStream for good.
//
// JetStream keeps its own list of member servers and changes it only when a
// majority agrees. A server that stops answering keeps its seat (it may only
// be rebooting), so kill-nodes must tell JetStream explicitly that a server
// is gone. Only the system account may ask, so 'goldilocks peer-remove' runs
// on a remaining node and logs in there with the system login.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/nats-io/nats.go"
)

// The docs list this API under $JS.API.META; the server has long answered
// on $JS.API.SERVER.REMOVE. Try both.
var serverRemoveSubjects = []string{"$JS.API.SERVER.REMOVE", "$JS.API.META.SERVER.REMOVE"}

// removeMetaPeer runs ON A REMAINING NODE ('goldilocks peer-remove').
func removeMetaPeer(server string) error {
	if err := validateNodeHost(server); err != nil {
		return err
	}
	caPEM, err := os.ReadFile(natsCAFile)
	if err != nil {
		return fmt.Errorf("Cannot read the mesh CA certificate: %w", err)
	}
	tlsConfig, err := tlsConfigForCA(caPEM)
	if err != nil {
		return err
	}
	pass, err := readPassword(systemPassFile)
	if err != nil {
		return err
	}
	nc, err := nats.Connect(workerLocalNATS,
		nats.Name("goldilocks-peer-remove"),
		nats.Secure(tlsConfig),
		nats.UserInfo(natsSystemUser, pass),
	)
	if err != nil {
		return fmt.Errorf("Cannot log in to the local NATS with the system login: %w", err)
	}
	defer nc.Close()

	req, _ := json.Marshal(map[string]string{"peer": server})
	var msg *nats.Msg
	for _, subject := range serverRemoveSubjects {
		msg, err = nc.Request(subject, req, workerTimeout)
		if !errors.Is(err, nats.ErrNoResponders) {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("JetStream did not answer the remove request: %w", err)
	}

	var resp struct {
		Success bool `json:"success"`
		Error   *struct {
			Description string `json:"description"`
		} `json:"error"`
	}
	if err := json.Unmarshal(msg.Data, &resp); err != nil {
		return fmt.Errorf("Bad answer from JetStream: %w", err)
	}
	if resp.Error != nil {
		if strings.Contains(strings.ToLower(resp.Error.Description), "not a member") {
			return nil // already removed by an earlier run
		}
		return fmt.Errorf("JetStream refused to remove '%s': %s", server, resp.Error.Description)
	}
	if !resp.Success {
		return fmt.Errorf("JetStream did not confirm removing '%s'", server)
	}
	return nil
}

// removeJetStreamPeer is the admin side: it runs 'goldilocks peer-remove'
// on the first remaining node that succeeds, retrying while the mesh
// settles after the config reload.
func removeJetStreamPeer(remaining []Node, server string) error {
	return withRetry(func() error {
		var lastErr error
		for _, node := range remaining {
			out, err := runSSH(node, fmt.Sprintf("sudo %s peer-remove %s", goldilocksInstallPath, server), nil)
			if err == nil {
				return nil
			}
			lastErr = fmt.Errorf("via '%s': %s", node.Host, out)
		}
		return fmt.Errorf("Cannot remove '%s' from JetStream: %w", server, lastErr)
	})
}
