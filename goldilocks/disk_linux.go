//go:build linux

package main

import "golang.org/x/sys/unix"

// diskUsedPercent is how full the filesystem holding path is, as df shows
// it, or -1 if it cannot be read.
func diskUsedPercent(path string) float64 {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil || st.Blocks == 0 {
		return -1
	}
	used := uint64(st.Blocks) - uint64(st.Bfree)
	avail := uint64(st.Bavail)
	if used+avail == 0 {
		return -1
	}
	return float64(used) / float64(used+avail) * 100
}
