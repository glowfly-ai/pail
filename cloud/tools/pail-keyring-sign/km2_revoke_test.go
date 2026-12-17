// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	km "github.com/glowfly/pail/services/internal/crypto"
	"os"
	"testing"
)

func TestKM2Revoke(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	q, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	der, _ := x509.MarshalPKIXPublicKey(q.PublicKey())
	enc := base64.StdEncoding.EncodeToString
	file := t.TempDir() + "/pq"
	if e := os.WriteFile(file, []byte(enc(der)), 0600); e != nil {
		t.Fatal(e)
	}
	t.Setenv("PAIL_ROOT_PQ_PUBKEY_FILE", file)
	k := km.KeyringEntry{Role: "issuer", KeyID: "first", PublicKeyB64: enc(pub), EdGeneration: 1, MLGeneration: 2, MLKeyID: "pq", MLDSA65SPKIBase64: enc(der)}
	next, _, _ := ed25519.GenerateKey(nil)
	body, _ := json.Marshal(km.BundlePayload{BundleVersion: 1, PolicyGeneration: 3, ExpiresAtUnix: 2000000000, Keys: []km.KeyringEntry{k, {KeyID: "next", Role: "issuer", PublicKeyB64: enc(next)}}})
	sig, _ := q.Sign(nil, append([]byte("pail-keyring-bundle:v2:"), body...), nil)
	b, _ := json.Marshal(km.BundleEnvelopeV2{BundleEnvelope: km.BundleEnvelope{SchemaVersion: 2, RootKeyID: "r", PayloadB64: enc(body), RootSigB64: enc(ed25519.Sign(priv, body))}, RootPQKeyID: "q", RootPQSigB64: enc(sig)})
	out, e := prepareRevoke(b, pub, "first", false)
	if e != nil {
		t.Fatal(e)
	}
	p, e := km.ParsePayloadV2(out)
	if e != nil || p.PolicyGeneration != 3 || len(p.RevokedKeys) != 1 || p.RevokedKeys[0] != k {
		t.Fatal("lost policy or ML fields", e)
	}
}
