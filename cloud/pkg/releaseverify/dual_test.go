// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package releaseverify

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"os"
	"testing"
)

func TestT09(t *testing.T) {
	p, k, _ := ed25519.GenerateKey(nil)
	q, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	other, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	m := []byte("fixture.zip 123\n")
	a, b, e := SignManifestDual(m, k, q)
	if e != nil || !ed25519.Verify(p, m, a) || len(b) != 3309 || mldsa.Verify(q.PublicKey(), m, b, nil) != nil {
		t.Fatal(e)
	}
	f := t.TempDir() + "/manifest"
	write := func(x string, data []byte) {
		if err := os.WriteFile(x, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(ok bool) {
		t.Helper()
		if (VerifyManifestDual(f, p, q.PublicKey()) == nil) != ok {
			t.Fatal(ok)
		}
	}
	write(f, m)
	write(f+".sig", a)
	check(false)
	write(f+".mldsa65", b)
	check(true)
	if VerifyManifestDual(f, p, other.PublicKey()) == nil {
		t.Fatal("wrong key")
	}
	for x, data := range map[string][]byte{f: m, f + ".sig": a, f + ".mldsa65": b} {
		if e := os.Remove(x); e != nil {
			t.Fatal(e)
		}
		check(false)
		data[0] ^= 1
		write(x, data)
		check(false)
		data[0] ^= 1
		write(x, data)
		check(true)
	}
}
