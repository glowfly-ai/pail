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

	km "github.com/glowfly/pail/services/internal/crypto"
)

// The size limit of a trust input, written out: see internal/crypto/trust_size_limit_test.go.
const toolSizeLimit = 1048576

// dualPayload is a schema 2 payload with the given numbers of active and revoked dual entries.
func dualPayload(t *testing.T, active, revoked int) []byte {
	t.Helper()
	enc := base64.StdEncoding.EncodeToString
	entries := func(from, n int) []km.KeyringEntry {
		out := make([]km.KeyringEntry, 0, n)
		for i := from; i < from+n; i++ {
			pk, _, e := ed25519.GenerateKey(nil)
			if e != nil {
				t.Fatal(e)
			}
			ml, e := mldsa.GenerateKey(mldsa.MLDSA65())
			if e != nil {
				t.Fatal(e)
			}
			der, e := x509.MarshalPKIXPublicKey(ml.PublicKey())
			if e != nil {
				t.Fatal(e)
			}
			id := fmt.Sprintf("k%03d", i)
			out = append(out, km.KeyringEntry{KeyID: id, Role: "issuer", PublicKeyB64: enc(pk), EdGeneration: 1, MLGeneration: 2, MLKeyID: id + "-pq", MLDSA65SPKIBase64: enc(der)})
		}
		return out
	}
	body, e := json.Marshal(km.BundlePayload{BundleVersion: 7, PolicyGeneration: 3, IssuedAtUnix: 1000, ExpiresAtUnix: 2000000000,
		Keys: entries(0, active), RevokedKeys: entries(active, revoked)})
	if e != nil {
		t.Fatal(e)
	}
	return body
}

// BC-T7: the tool signs a bundle of eight dual entries, verifies it and prepares a revocation from it.
func TestSizeLimitToolOnEightDualEntries(t *testing.T) {
	t.Setenv("PAIL_ROOT_PQ_PUBKEY_FILE", "") // --root-pq-pub sets it for the process: put back after the test
	d := t.TempDir()
	path := func(name string) string { return filepath.Join(d, name) }
	if e := cmdGenRoot([]string{"--pq", "--out", path("root.json")}); e != nil {
		t.Fatal(e)
	}
	jf, e := readKeyFile(path("root.json"))
	if e != nil {
		t.Fatal(e)
	}
	seed, e := os.ReadFile(path("root.json.pq"))
	if e != nil {
		t.Fatal(e)
	}
	pq, e := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if e != nil {
		t.Fatal(e)
	}
	der, e := x509.MarshalPKIXPublicKey(pq.PublicKey())
	if e != nil {
		t.Fatal(e)
	}
	for name, text := range map[string]string{"root.pub": jf.PublicKeyB64, "root-pq.pub": base64.StdEncoding.EncodeToString(der)} {
		if e = os.WriteFile(path(name), []byte(text), 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e = os.WriteFile(path("payload.json"), dualPayload(t, 6, 2), 0600); e != nil {
		t.Fatal(e)
	}
	if e = cmdSign([]string{"--schema", "2", "--root-pq", path("root.json.pq"), "--root", path("root.json"), "--payload", path("payload.json"), "--out", path("bundle.json")}); e != nil {
		t.Fatalf("sign: %v", e)
	}
	bundle, e := os.ReadFile(path("bundle.json"))
	if e != nil {
		t.Fatal(e)
	}
	if len(bundle) <= 32*1024 {
		t.Fatalf("the signed bundle is %d bytes: it does not reach the old limit and proves nothing", len(bundle))
	}
	if e = cmdVerify([]string{"--root-pq-pub", path("root-pq.pub"), "--root-pub", path("root.pub"), "--bundle", path("bundle.json")}); e != nil {
		t.Fatalf("verify of eight dual entries (%d bytes): %v", len(bundle), e)
	}
	if e = cmdPrepareRevoke([]string{"--root-pq-pub", path("root-pq.pub"), "--root-pub", path("root.pub"), "--bundle", path("bundle.json"), "--key-id", "k000", "--out", path("revoke.json")}); e != nil {
		t.Fatalf("prepare-revoke on eight dual entries: %v", e)
	}
	next, e := os.ReadFile(path("revoke.json"))
	if e != nil {
		t.Fatal(e)
	}
	p, e := km.ParsePayloadV2(next)
	if e != nil {
		t.Fatal(e)
	}
	if len(p.Keys) != 5 || len(p.RevokedKeys) != 3 || p.BundleVersion != 8 || p.PolicyGeneration != 3 {
		t.Fatalf("revocation payload: %d active, %d revoked, version %d, policy %d", len(p.Keys), len(p.RevokedKeys), p.BundleVersion, p.PolicyGeneration)
	}
	for _, k := range p.RevokedKeys {
		if k.MLDSA65SPKIBase64 == "" {
			t.Fatalf("revoked entry %s lost its ML-DSA key", k.KeyID)
		}
	}
	// The same limit on this path: the bundle padded with spaces to exactly the limit is verified, one byte more
	// is refused for its size. A limit of its own on verify, whatever its value, fails one of the two.
	pad := func(name string, size int) string {
		if e := os.WriteFile(path(name), append(append([]byte(nil), bundle...), bytes.Repeat([]byte(" "), size-len(bundle))...), 0600); e != nil {
			t.Fatal(e)
		}
		return path(name)
	}
	verify := func(file string) error {
		return cmdVerify([]string{"--root-pq-pub", path("root-pq.pub"), "--root-pub", path("root.pub"), "--bundle", file})
	}
	if e = verify(pad("at-limit.json", toolSizeLimit)); e != nil {
		t.Fatalf("verify of a bundle of exactly %d bytes: %v", toolSizeLimit, e)
	}
	if e = verify(pad("over-limit.json", toolSizeLimit+1)); e == nil || e.Error() != "TRUST_METADATA_TOO_LARGE" {
		t.Fatalf("verify of %d bytes: want TRUST_METADATA_TOO_LARGE, got %v", toolSizeLimit+1, e)
	}
	if e = cmdPrepareRevoke([]string{"--root-pq-pub", path("root-pq.pub"), "--root-pub", path("root.pub"), "--bundle", path("at-limit.json"), "--key-id", "k001", "--out", path("revoke2.json")}); e != nil {
		t.Fatalf("prepare-revoke on a bundle of exactly %d bytes: %v", toolSizeLimit, e)
	}
}

// BC-T7: a file the tool reads may be exactly the limit; one byte more is refused before it is used.
func TestSizeLimitToolFileBoundary(t *testing.T) {
	d := t.TempDir()
	at, over := filepath.Join(d, "at"), filepath.Join(d, "over")
	if e := os.WriteFile(at, bytes.Repeat([]byte(" "), toolSizeLimit), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(over, bytes.Repeat([]byte(" "), toolSizeLimit+1), 0600); e != nil {
		t.Fatal(e)
	}
	if b, e := readTrustInput(at); e != nil || len(b) != toolSizeLimit {
		t.Fatalf("a file of exactly %d bytes: %d read, %v", toolSizeLimit, len(b), e)
	}
	if b, e := readTrustInput(over); e == nil || e.Error() != "TRUST_INPUT_TOO_LARGE" || b != nil {
		t.Fatalf("a file of %d bytes: want TRUST_INPUT_TOO_LARGE and nothing read, got %d bytes, %v", toolSizeLimit+1, len(b), e)
	}
}
