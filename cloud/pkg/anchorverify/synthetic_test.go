// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
package anchorverify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// Test-only signatures use the synthetic fixture's fixed-width header layout.
func TestTA51Synthetic(t *testing.T) {
	pub, ed, e := ed25519.GenerateKey(nil)
	if e != nil {
		t.Fatal(e)
	}
	ml, e := mldsa.GenerateKey(mldsa.MLDSA65())
	if e != nil {
		t.Fatal(e)
	}
	spki, e := x509.MarshalPKIXPublicKey(ml.Public())
	if e != nil {
		t.Fatal(e)
	}
	sign := func(b []byte) []byte {
		s, e := ml.Sign(nil, b, nil)
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	var keys map[string]any
	json.Unmarshal(fixture(t, "keys.json"), &keys)
	keys["ed25519"] = pub
	keys["mldsa65"] = spki
	k, _ := json.Marshal(keys)
	var chain []json.RawMessage
	json.Unmarshal(fixture(t, "chain.json"), &chain)
	prev := strings.Repeat("0", 64)
	for i, b := range chain {
		var s seal
		if e := json.Unmarshal(b, &s); e != nil {
			t.Fatal(e)
		}
		p := bytes.Split(s.Canon, []byte(":"))
		p[len(p)-2] = []byte(prev)
		s.Canon = bytes.Join(p, []byte(":"))
		s.MLDSA65 = sign(s.Checkpoint)
		w := s.Envelope
		copy(w[31:95], fmt.Sprintf("%x", sha256.Sum256(pub)))
		copy(w[106:170], fmt.Sprintf("%x", sha256.Sum256(spki)))
		copy(w[174:], s.Canon)
		n := 174 + len(s.Canon)
		copy(w[n+2:], ed25519.Sign(ed, w[:n]))
		copy(w[n+68:], sign(w[:n]))
		s.Status = "ok"
		sum := sha256.Sum256(s.Canon)
		s.Token = sum[:]
		chain[i], _ = json.Marshal(s)
		prev = fmt.Sprintf("%x", sha256.Sum256(chain[i]))
	}
	data, _ := json.Marshal(chain)
	if verifyWithTimestamp("seal", data, k, func(b []byte, h [32]byte) bool { return bytes.Equal(b, h[:]) }) != "VERIFIED" || Verify("seal", data, k) == "VERIFIED" {
		t.Fatal("synthetic only")
	}
}
