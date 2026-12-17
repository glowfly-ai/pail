// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package ag1

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/binary"
	"testing"
)

func TestProfiles(t *testing.T) {
	for i, param := range []mldsa.Parameters{mldsa.MLDSA65(), mldsa.MLDSA44(), mldsa.MLDSA87()} {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		ml, err := mldsa.GenerateKey(param)
		if err != nil {
			t.Fatal(err)
		}
		p := Policy{Purpose: 1, Scope: "r", Epoch: 7, Suite: uint16(i + 1), MaxWire: 8192, Keys: []Key{{1, 2, "e", pub}, {uint16(i + 2), 3, "p", ml.Public().(*mldsa.PublicKey).Bytes()}}}
		h := new(bytes.Buffer)
		h.WriteString("PAIL-AG1")
		for _, v := range []any{uint16(1), uint16(1), byte('r'), uint64(7), uint16(i + 1), byte(2), uint16(1), uint64(2), byte(1), byte('e'), uint16(i + 2), uint64(3), byte(1), byte('p'), uint32(3)} {
			if err := binary.Write(h, binary.BigEndian, v); err != nil {
				t.Fatal(err)
			}
		}
		msg := []byte("abc")
		in := append(bytes.Clone(h.Bytes()), msg...)
		pq, err := ml.Sign(rand.Reader, in, nil)
		if err != nil {
			t.Fatal(err)
		}
		var sig []byte
		for _, s := range [][]byte{ed25519.Sign(priv, in), pq} {
			sig = binary.BigEndian.AppendUint32(sig, uint32(len(s)))
			sig = append(sig, s...)
		}
		for _, detached := range []bool{false, true} {
			p.Detached = detached
			w := append(bytes.Clone(in), sig...)
			if detached {
				w = append(bytes.Clone(h.Bytes()), sig...)
			}
			if err := verify(p, msg, w, trial()); err != nil {
				t.Fatal(i, err)
			}
			if (Verify(p, msg, w) == nil) != (i == 0) {
				t.Fatal("production suite", i)
			}
			reject := func(q Policy, m, b []byte) {
				t.Helper()
				if verify(q, m, b, trial()) == nil {
					t.Fatal("accepted invalid input")
				}
			}
			for _, j := range []int{0, 9, 11, 12, 20, 22, 23, 25, 33, 34, 35, 37, 45, 46, 47, 48, len(w) - len(sig) + 4, len(w) - 1} {
				x := bytes.Clone(w)
				x[j] ^= 1
				reject(p, msg, x)
			}
			reject(p, []byte("abd"), w)
			reject(p, msg, append(bytes.Clone(w), 0))
			for j := range w {
				reject(p, msg, w[:j])
			}
			q := p
			q.MaxWire = len(w) - 1
			reject(q, msg, w)
			q = p
			q.Scope = "other"
			reject(q, msg, w)
			q = p
			q.Epoch++
			reject(q, msg, w)
		}
	}
}
func trial() registry {
	r := standard()
	r[2] = profile{3, mldsa.MLDSA44(), 2420}
	r[3] = profile{4, mldsa.MLDSA87(), 4627}
	return r
}
