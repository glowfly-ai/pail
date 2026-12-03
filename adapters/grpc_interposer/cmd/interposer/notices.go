// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import "flag"

// defaultListen is the loopback: the requester-facing port has no TLS in this edition,
// so an interposer started without --listen is reachable from its own host only. A
// deployment that serves another host names the address, and reads the notice below.
const defaultListen = "127.0.0.1:9090"

var listenFlag = flag.String("listen", defaultListen, "requester-facing gRPC listen address (plaintext)")

// plaintextNotices says, once per leg and with its address, that the three connections of
// this edition carry no TLS: requester → interposer, interposer → robot, interposer →
// PAIL agent. Commands, tokens and the agent's answers cross them readable and
// unauthenticated; the interposer belongs on an isolated network. A production profile
// says it as a warning, any other profile as a note.
func plaintextNotices(production bool, listen, upstream, agent string) []string {
	prefix := "PAIL PREFLIGHT NOTE: "
	if production {
		prefix = "PAIL PREFLIGHT WARN: "
	}
	const tail = " — use on an isolated network only"
	return []string{
		prefix + "requester port " + listen + " is plaintext (no TLS, no client authentication)" + tail,
		prefix + "robot connection " + upstream + " is plaintext (no TLS)" + tail,
		prefix + "agent connection " + agent + " is plaintext (no TLS)" + tail,
	}
}
