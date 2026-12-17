// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package operator

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestT07Files(t *testing.T) {
	p, k, _ := ed25519.GenerateKey(nil)
	q, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	a := map[string]ed25519.PublicKey{"op": p}
	d := t.TempDir()
	b, _ := json.Marshal(map[string][]byte{"op": q.PublicKey().Bytes()})
	for name, data := range map[string][]byte{"/seed": q.Bytes(), "/keys": b, "/bad": {1}} {
		if e := os.WriteFile(d+name, data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	c := []byte("command")
	for _, path := range []string{"", d + "/bad", d + "/missing"} {
		if _, e := SignConfigured(k, c, path, true); e == nil {
			t.Fatal(path)
		}
		if _, e := ConfiguredGuard(a, nil, time.Minute, path, true); e == nil {
			t.Fatal(path)
		}
	}
	s, e := SignConfigured(k, c, d+"/seed", true)
	if e != nil {
		t.Fatal(e)
	}
	old, e := SignConfigured(k, c, "", false)
	if e != nil || len(old) != 64 {
		t.Fatal(e)
	}
	for _, dual := range []bool{false, true} {
		g, e := ConfiguredGuard(a, nil, time.Minute, d+"/keys", dual)
		if e != nil || g.verifyCommand("op", p, c, s) != dual || g.verifyCommand("op", p, c, old) == dual {
			t.Fatal(dual, e)
		}
	}
}
