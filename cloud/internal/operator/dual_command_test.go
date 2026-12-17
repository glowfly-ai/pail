// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package operator

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"fmt"
	"testing"
	"time"
)

func TestT07(t *testing.T) {
	p, k, _ := ed25519.GenerateKey(nil)
	q, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	keys := map[string]ed25519.PublicKey{"op": p}
	pq := map[string]*mldsa.PublicKey{"op": q.PublicKey()}
	for _, verb := range []string{"unlock", "revoke-issuer"} {
		t.Run(verb, func(t *testing.T) {
			now := time.Now().UnixMilli()
			n := make([]byte, 16)
			c := []byte(fmt.Sprintf("pail-%s:v2:id:%d:AAAAAAAAAAAAAAAAAAAAAA==:op", verb, now))
			s, e := SignDualCommand(k, q, c)
			if e != nil || len(s) != 3373 || !ed25519.Verify(p, c, s[:64]) {
				t.Fatal(e)
			}
			run := func(g *Guard, b []byte) error {
				if verb == "unlock" {
					_, err := g.Unlock("id", now, n, b, "op")
					return err
				}
				return g.RevokeIssuerKey("id", "id", now, n, b, "op")
			}
			g := NewDualGuard(keys, nil, pq, time.Minute)
			g.ForceSafeStop("test")
			r := NewDualGuard(nil, keys, pq, time.Minute)
			for _, b := range [][]byte{s[:64], s[:3372], append(s[:len(s):len(s)], 0), s[64:]} {
				if run(g, b) != ErrBadSignature || run(r, b) != ErrBadSignature {
					t.Fatal(len(b))
				}
			}
			for _, i := range []int{0, 64, 3372} {
				s[i] ^= 1
				if run(g, s) != ErrBadSignature || run(r, s) != ErrBadSignature {
					t.Fatal(i)
				}
				s[i] ^= 1
			}
			if run(NewDualGuard(keys, nil, nil, time.Minute), s[:64]) != ErrBadSignature || run(r, s) != ErrRevokedOperatorKey {
				t.Fatal("policy")
			}
			if err := run(g, s); err != nil {
				t.Fatal(err)
			}
			if run(g, s) != ErrNonceReplayed {
				t.Fatal("replay")
			}
		})
	}
}
