// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import (
	"flag"
	"strings"
	"testing"
)

// Every plaintext leg is named with its address, one line each; a production
// profile says it at the higher level.
func TestPlaintextNoticesNameEveryLeg(t *testing.T) {
	legs := []struct{ name, addr string }{
		{"requester", "0.0.0.0:9090"},
		{"robot", "viam.internal:8080"},
		{"agent", "agent.internal:50051"},
	}
	for _, tc := range []struct {
		production bool
		prefix     string
	}{
		{true, "PAIL PREFLIGHT WARN: "},
		{false, "PAIL PREFLIGHT NOTE: "},
	} {
		got := plaintextNotices(tc.production, legs[0].addr, legs[1].addr, legs[2].addr)
		if len(got) != len(legs) {
			t.Fatalf("production=%v: %d lines, want one per plaintext leg (%d): %q", tc.production, len(got), len(legs), got)
		}
		for i, leg := range legs {
			line := got[i]
			if !strings.HasPrefix(line, tc.prefix) {
				t.Errorf("production=%v: line %d does not start with %q: %q", tc.production, i, tc.prefix, line)
			}
			for _, want := range []string{leg.name, leg.addr, "plaintext"} {
				if !strings.Contains(line, want) {
					t.Errorf("production=%v: line %d lacks %q: %q", tc.production, i, want, line)
				}
			}
			for j, other := range legs {
				if j != i && strings.Contains(line, other.addr) {
					t.Errorf("production=%v: line %d (%s) also names the %s address: %q", tc.production, i, leg.name, other.name, line)
				}
			}
		}
	}
}

// An interposer started without --listen binds the loopback only.
func TestDefaultListenIsLoopback(t *testing.T) {
	f := flag.Lookup("listen")
	if f == nil {
		t.Fatal("no --listen flag is registered at package level")
	}
	if f.DefValue != "127.0.0.1:9090" {
		t.Fatalf("--listen default is %q, want 127.0.0.1:9090", f.DefValue)
	}
}
