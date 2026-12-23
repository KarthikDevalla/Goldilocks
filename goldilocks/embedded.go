package main

import "embed"

//go:embed embedded/nats-server
var natsBinaries embed.FS

const embeddedNATSVersion = "v2.12.3"
