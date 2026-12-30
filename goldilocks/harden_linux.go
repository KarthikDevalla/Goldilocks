//go:build linux

package main

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// hardenProcess protects the agent's memory, where the master keys live:
//   - PR_SET_DUMPABLE=0: no core dumps, and other non-root processes can't
//     attach a debugger or read /proc/<pid>/mem.
//   - mlockall: memory is never swapped to disk. Needs root or
//     LimitMEMLOCK=infinity (set in goldilocks-agent.service).
func hardenProcess() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("disable core dumps: %w", err)
	}
	if err := unix.Mlockall(unix.MCL_CURRENT | unix.MCL_FUTURE); err != nil {
		return fmt.Errorf("lock memory (is LimitMEMLOCK=infinity set?): %w", err)
	}
	return nil
}
