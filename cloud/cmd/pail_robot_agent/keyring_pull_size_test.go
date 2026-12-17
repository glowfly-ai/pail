// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/glowfly/pail/services/internal/crypto"
)

// The size limit of a trust input, written out: see internal/crypto/trust_size_limit_test.go.
const pullSizeLimit = 1048576

// dualPulledBundle is a schema 2 bundle of dual entries, sealed by two fresh roots; the ML-DSA root
// is installed for this test as the agent finds it (PAIL_ROOT_PQ_PUBKEY_FILE).
func dualPulledBundle(t *testing.T, active, revoked int) ([]byte, ed25519.PublicKey) {
	t.Helper()
	enc := base64.StdEncoding.EncodeToString
	spki := func() (*mldsa.PrivateKey, string) {
		k, e := mldsa.GenerateKey(mldsa.MLDSA65())
		if e != nil {
			t.Fatal(e)
		}
		der, e := x509.MarshalPKIXPublicKey(k.PublicKey())
		if e != nil {
			t.Fatal(e)
		}
		return k, enc(der)
	}
	entries := func(from, n int) []crypto.KeyringEntry {
		out := make([]crypto.KeyringEntry, 0, n)
		for i := from; i < from+n; i++ {
			pk, _, e := ed25519.GenerateKey(nil)
			if e != nil {
				t.Fatal(e)
			}
			_, ml := spki()
			id := fmt.Sprintf("k%03d", i)
			out = append(out, crypto.KeyringEntry{KeyID: id, Role: "issuer", PublicKeyB64: enc(pk), EdGeneration: 1, MLGeneration: 2, MLKeyID: id + "-pq", MLDSA65SPKIBase64: ml})
		}
		return out
	}
	rootPub, rootPriv, e := ed25519.GenerateKey(nil)
	if e != nil {
		t.Fatal(e)
	}
	pq, pqPub := spki()
	file := filepath.Join(t.TempDir(), "root-pq.pub")
	if e = os.WriteFile(file, []byte(pqPub), 0600); e != nil {
		t.Fatal(e)
	}
	t.Setenv("PAIL_ROOT_PQ_PUBKEY_FILE", file)
	body, e := json.Marshal(crypto.BundlePayload{BundleVersion: 7, PolicyGeneration: 3, IssuedAtUnix: 1000, ExpiresAtUnix: future(),
		Keys: entries(0, active), RevokedKeys: entries(active, revoked)})
	if e != nil {
		t.Fatal(e)
	}
	sig, e := pq.Sign(nil, append([]byte("pail-keyring-bundle:v2:"), body...), nil)
	if e != nil {
		t.Fatal(e)
	}
	bundle, e := json.MarshalIndent(crypto.BundleEnvelopeV2{BundleEnvelope: crypto.BundleEnvelope{SchemaVersion: 2, RootKeyID: "root-1", PayloadB64: enc(body),
		RootSigB64: enc(ed25519.Sign(rootPriv, body))}, RootPQKeyID: "root-pq-1", RootPQSigB64: enc(sig)}, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	return bundle, rootPub
}

// BC-T8: the agent places a pulled bundle of eight dual entries, and the two revoked keys reach the placed file.
func TestApplyBundleEightDualEntriesPlaced(t *testing.T) {
	fetched, rootPub := dualPulledBundle(t, 6, 2)
	if len(fetched) <= 32*1024 {
		t.Fatalf("the bundle is %d bytes: it does not reach the old limit and proves nothing", len(fetched))
	}
	dest := filepath.Join(t.TempDir(), "keyring_bundle.json")
	placed, err := applyBundle(fetched, rootPub, dest)
	if err != nil || !placed {
		t.Fatalf("eight dual entries (%d bytes): placed=%v err=%v", len(fetched), placed, err)
	}
	got, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(got, fetched) {
		t.Fatalf("the placed file is not the pulled bundle: %v", err)
	}
	p, _, err := crypto.VerifyConfiguredBundle(got, rootPub, os.Getenv("PAIL_ROOT_PQ_PUBKEY_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Keys) != 6 || len(p.RevokedKeys) != 2 {
		t.Fatalf("placed bundle: %d active, %d revoked", len(p.Keys), len(p.RevokedKeys))
	}
}

// BC-T8: a pulled bundle above the limit is refused and nothing is written.
func TestApplyBundleAboveTheLimitRefused(t *testing.T) {
	fetched, rootPub := dualPulledBundle(t, 6, 2)
	over := append(append([]byte(nil), fetched...), bytes.Repeat([]byte(" "), pullSizeLimit+1-len(fetched))...)
	dir := t.TempDir()
	dest := filepath.Join(dir, "keyring_bundle.json")
	placed, err := applyBundle(over, rootPub, dest)
	if placed || err == nil || !bytes.Contains([]byte(err.Error()), []byte("TRUST_METADATA_TOO_LARGE")) {
		t.Fatalf("%d bytes: placed=%v err=%v", len(over), placed, err)
	}
	left, _ := os.ReadDir(dir)
	if len(left) != 0 {
		t.Fatalf("a refused bundle left %d file(s) behind", len(left))
	}
	// exactly the limit is still a bundle the agent places
	at := append(append([]byte(nil), fetched...), bytes.Repeat([]byte(" "), pullSizeLimit-len(fetched))...)
	if placed, err = applyBundle(at, rootPub, dest); err != nil || !placed {
		t.Fatalf("exactly %d bytes: placed=%v err=%v", len(at), placed, err)
	}
}
