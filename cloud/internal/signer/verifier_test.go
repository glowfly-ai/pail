// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package signer

import (
	"crypto/ed25519"
	"testing"
)

func TestMessageVerifier(t *testing.T) {
	var v MessageVerifier
	if v.Verify(nil, nil) {
		t.Fatal("missing verifier")
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	v = func(m, s []byte) bool { return ed25519.Verify(pub, m, s) }
	m := []byte("record")
	s := ed25519.Sign(priv, m)
	if !v.Verify(m, s) || v.Verify([]byte("changed"), s) || v.Verify(m, s[:63]) {
		t.Fatal("verification mismatch")
	}
}
