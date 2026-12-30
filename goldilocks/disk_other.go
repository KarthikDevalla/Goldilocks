//go:build !linux

package main

func diskUsedPercent(string) float64 { return -1 }
