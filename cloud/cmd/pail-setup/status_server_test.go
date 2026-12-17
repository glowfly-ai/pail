// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import (
	"net"
	"testing"
	"time"
)

// status reads the server certificate from the agent's environment, not the client certificate again: the two expire
// at different times here.
func TestStatusServerCertificateIsTheAgents(t *testing.T) {
	config, root, m := freshPair(t)
	certPEM, _, k := m.leaf(t, leafSpec{cn: m.robot + "-agent", server: true, ips: []net.IP{net.ParseIP("127.0.0.1")},
		dns: []string{"localhost"}, notBefore: m.now.Add(-time.Hour), notAfter: m.now.Add(20 * 24 * time.Hour)})
	mustWrite(t, m.path("grpc_certs/"+m.robot+"/server.crt"), certPEM, 0o644)
	mustWrite(t, m.path("grpc_certs/"+m.robot+"/server.key"), ecKeyPEM(t, k), 0o600)
	if code, out := install(t, root, config, "--no-start"); code != exitOK {
		t.Fatalf("install: exit %d\n%s", code, out)
	}
	code, out := runSetup(t, "status", "--root", root)
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	line(t, out, `client certificate: expires `+stamp(m.now.Add(30*24*time.Hour))+` \(`)
	line(t, out, `server certificate: expires `+stamp(m.now.Add(20*24*time.Hour))+` \(`)
}
