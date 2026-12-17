// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
package main

import (
	"crypto/mldsa"
	"os"
	"path/filepath"
	"testing"
)

func TestT06(t *testing.T) {
	d := t.TempDir()
	n := filepath.Join(d, "note")
	k := n + ".pub"
	s := n + ".mldsa65"
	write := func(path string, b []byte) {
		if e := os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	key, e := mldsa.GenerateKey(mldsa.MLDSA65())
	if e != nil {
		t.Fatal(e)
	}
	msg := frozenNote(t)
	write(n, msg)
	write(k, key.PublicKey().Bytes())
	args := []string{"checkpoint", "-origin", "glowfly-anchor-log", "-vkey", filepath.Join(vectors(t, "proof"), "checkpoint.vkey"), "-note", n}
	check := func(want int, extra ...string) {
		t.Helper()
		if got := run(append(args, extra...)); got != want {
			t.Fatalf("got %d want %d", got, want)
		}
	}
	check(0)
	check(2, "-pq-key=")
	check(2, "-pq-key", k)
	sign := func() {
		sig, e := key.Sign(nil, msg, nil)
		if e != nil {
			t.Fatal(e)
		}
		write(s, sig)
	}
	sign()
	check(0, "-pq-key", k)
	check(2, "-pq-key", k, "-pq-key", k)
	write(s, make([]byte, 3309))
	check(1, "-pq-key", k)
	sign()
	write(n, append(msg, '\n'))
	check(1, "-pq-key", k)
	msg[19] ^= 1
	write(n, msg)
	sign()
	check(1, "-pq-key", k)
}
