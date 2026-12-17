// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
package anchorverify

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"testing"
)

func fixture(t *testing.T, n string) []byte {
	b, e := os.ReadFile("testdata/" + n)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestTA5(t *testing.T) {
	k := fixture(t, "keys.json")
	c := fixture(t, "chain.json")
	if Verify("seal", c, k) != "VERIFIED_TSA_PENDING" || Verify("seal", c, []byte(`{}`)) != "CANNOT_VERIFY" {
		t.Fatal("trust or pending")
	}
	for _, field := range []string{"seq", "root", "checkpoint", "envelope_b64", "mldsa65", "tsa_status", "canon_b64"} {
		t.Run(field, func(t *testing.T) {
			var a []json.RawMessage
			json.Unmarshal(c, &a)
			var m map[string]any
			json.Unmarshal(a[2], &m)
			switch field {
			case "seq":
				m[field] = 4
			case "tsa_status":
				m[field] = "ok"
			default:
				var b []byte
				v, _ := json.Marshal(m[field])
				json.Unmarshal(v, &b)
				b[len(b)-1] ^= 1
				m[field] = b
			}
			a[2], _ = json.Marshal(m)
			bad, _ := json.Marshal(a)
			if Verify("seal", bad, k) != "FINDING" {
				t.Fatal(field)
			}
		})
	}
}
func TestTSV6(t *testing.T) {
	k := fixture(t, "keys.json")
	z := fixture(t, "export.zip")
	if Verify("export", z, k) != "VERIFIED_TSA_PENDING" {
		t.Fatal("export")
	}
	if Verify("export", z, bytes.Replace(k, []byte(`"generation":1`), []byte(`"generation":2`), 1)) != "FINDING" {
		t.Fatal("untrusted generation")
	}
}
func TestInclusion(t *testing.T) {
	a := sha256.Sum256([]byte{0, 1})
	b := sha256.Sum256([]byte{0, 2})
	r := sha256.Sum256(append(append([]byte{1}, a[:]...), b[:]...))
	if !included([]byte{1}, 0, 2, [][]byte{b[:]}, r[:]) || included([]byte{1}, 0, 2, nil, r[:]) || included([]byte{1}, 1, 2, [][]byte{b[:]}, r[:]) {
		t.Fatal("RFC6962")
	}
}
