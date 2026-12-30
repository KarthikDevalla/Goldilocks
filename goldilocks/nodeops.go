package main

// Commands that touch many nodes (kill-nodes, cluster-decimate) keep going
// when a node does not answer: each step is retried, and a node that still
// fails is skipped and listed in the command's report.

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	nodeAttempts   = 3
	nodeRetryDelay = 5 * time.Second
)

// errNodesSkipped means the command did its job but had to skip some nodes;
// its report says which ones and why.
var errNodesSkipped = errors.New("some nodes were skipped")

// withRetry runs step up to nodeAttempts times, nodeRetryDelay apart, and
// returns the last error if every attempt failed.
func withRetry(step func() error) error {
	var err error
	for attempt := 1; attempt <= nodeAttempts; attempt++ {
		if err = step(); err == nil {
			return nil
		}
		if attempt < nodeAttempts {
			time.Sleep(nodeRetryDelay)
		}
	}
	return err
}

// nodeProblem is a node a command had to skip: the step that failed, and why.
type nodeProblem struct {
	host string
	step string
	err  error
}

// teardownNode removes everything goldilocks put on a node. The first step
// that still fails after retries ends the teardown of that node.
func teardownNode(node Node) *nodeProblem {
	steps := []struct {
		name string
		run  func(Node) error
	}{
		{"stopping NATS", stopNatsServer},
		{"removing the agent and master keys", removeWorkerAndKeys},
		{"removing the JetStream data", wipeNatsData},
		{"removing the NATS service", removeNatsService},
	}
	for _, step := range steps {
		if err := withRetry(func() error { return step.run(node) }); err != nil {
			return &nodeProblem{host: node.Host, step: step.name, err: err}
		}
	}
	return nil
}

// formatProblems is the end-of-command report of skipped nodes.
func formatProblems(problems []nodeProblem) string {
	if len(problems) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n\nThese nodes could not be cleaned up after %d attempts. Please have a look at them:\n", nodeAttempts)
	for _, p := range problems {
		fmt.Fprintf(&b, "  - %s: %s failed: %v\n", p.host, p.step, p.err)
	}
	b.WriteString("Each may still hold its sealed master key and encrypted vault data.\n" +
		"If a machine is lost rather than just offline, wipe its disk.")
	return b.String()
}
