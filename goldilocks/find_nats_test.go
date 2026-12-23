package main

import "testing"

func TestFindNATSBinary(t *testing.T) {
	binary, err := findNATSBinary("amd64")
	if err != nil {
		t.Fatal(err)
	}

	if len(binary) == 0 {
		t.Fatal("NATS binary is empty")
	}

	t.Logf("NATS binary size: %d bytes", len(binary))
}
