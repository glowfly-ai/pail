// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	km "github.com/glowfly/pail/services/internal/crypto"
	"testing"
	"time"
)

func TestKM2PinSchema(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	p, _ := json.Marshal(km.BundlePayload{BundleVersion: 2, ExpiresAtUnix: time.Now().Unix() + 100, Keys: []km.KeyringEntry{{KeyID: "a", Role: "issuer", PublicKeyB64: base64.StdEncoding.EncodeToString(pub)}}})
	b, e := km.BuildBundle(priv, "r", p)
	if e != nil {
		t.Fatal(e)
	}
	t.Setenv("PAIL_ROOT_PQ_PUBKEY_FILE", t.TempDir()+"/pq")
	if ok, e := applyBundle(b, pub, t.TempDir()+"/dest"); ok || e == nil {
		t.Fatal("schema 1 accepted with PQ pin")
	}
}
