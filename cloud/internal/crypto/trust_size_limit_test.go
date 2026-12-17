// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"
)

// The size limit of an inspected trust input. Written out here, not taken from the code under test.
// 128 entries with an ML-DSA-65 public key each, with names of at most 64 characters, make a bundle
// of about 514 KB when the payload is compact and about 525 KB when it is indented as prepare-revoke
// writes it: above 512 KiB, so 1 MiB, the next power of two.
const sizeLimit = 1048576

// sizeRoots holds the two root keys of one test and seals payloads with them.
type sizeRoots struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
	pq   *mldsa.PrivateKey
}

func newSizeRoots(t *testing.T) sizeRoots {
	t.Helper()
	pub, priv, e := ed25519.GenerateKey(nil)
	if e != nil {
		t.Fatal(e)
	}
	pq, e := mldsa.GenerateKey(mldsa.MLDSA65())
	if e != nil {
		t.Fatal(e)
	}
	der, e := x509.MarshalPKIXPublicKey(pq.PublicKey())
	if e != nil {
		t.Fatal(e)
	}
	file := t.TempDir() + "/root-pq.pub"
	if e = os.WriteFile(file, []byte(base64.StdEncoding.EncodeToString(der)), 0600); e != nil {
		t.Fatal(e)
	}
	t.Setenv("PAIL_ROOT_PQ_PUBKEY_FILE", file)
	return sizeRoots{pub, priv, pq}
}

// sealDual signs a schema 2 payload with both roots, in the indented form the signing tool writes.
func (r sizeRoots) sealDual(t *testing.T, payload []byte) []byte {
	t.Helper()
	enc := base64.StdEncoding.EncodeToString
	sig, e := r.pq.Sign(nil, append([]byte("pail-keyring-bundle:v2:"), payload...), nil)
	if e != nil {
		t.Fatal(e)
	}
	out, e := json.MarshalIndent(BundleEnvelopeV2{BundleEnvelope: BundleEnvelope{SchemaVersion: 2, RootKeyID: "root", PayloadB64: enc(payload),
		RootSigB64: enc(ed25519.Sign(r.priv, payload))}, RootPQKeyID: "root-pq", RootPQSigB64: enc(sig)}, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	return out
}

// sizeEntries makes n issuer entries; dual ones carry their own ML-DSA-65 public key.
func sizeEntries(t *testing.T, from, n int, dual bool) []KeyringEntry {
	t.Helper()
	enc := base64.StdEncoding.EncodeToString
	out := make([]KeyringEntry, 0, n)
	for i := from; i < from+n; i++ {
		pk, _, e := ed25519.GenerateKey(nil)
		if e != nil {
			t.Fatal(e)
		}
		k := KeyringEntry{KeyID: fmt.Sprintf("k%03d", i), Role: "issuer", PublicKeyB64: enc(pk)}
		if dual {
			ml, e := mldsa.GenerateKey(mldsa.MLDSA65())
			if e != nil {
				t.Fatal(e)
			}
			der, e := x509.MarshalPKIXPublicKey(ml.PublicKey())
			if e != nil {
				t.Fatal(e)
			}
			k.EdGeneration, k.MLGeneration, k.MLKeyID, k.MLDSA65SPKIBase64 = 1, 2, k.KeyID+"-pq", enc(der)
		}
		out = append(out, k)
	}
	return out
}

// dualBundle is a schema 2 bundle with the given numbers of active and revoked dual entries.
func (r sizeRoots) dualBundle(t *testing.T, active, revoked int) []byte {
	t.Helper()
	body, e := json.Marshal(BundlePayload{BundleVersion: 7, PolicyGeneration: 3, IssuedAtUnix: 1000, ExpiresAtUnix: 2000000000,
		Keys: sizeEntries(t, 0, active, true), RevokedKeys: sizeEntries(t, active, revoked, true)})
	if e != nil {
		t.Fatal(e)
	}
	return r.sealDual(t, body)
}

// padTo adds trailing spaces: the bundle stays the same JSON value under the same signatures.
func padTo(t *testing.T, b []byte, size int) []byte {
	t.Helper()
	if len(b) > size {
		t.Fatalf("bundle of %d bytes cannot be padded to %d", len(b), size)
	}
	return append(append([]byte(nil), b...), bytes.Repeat([]byte(" "), size-len(b))...)
}

func reasonOf(e error) string {
	if e == nil {
		return ""
	}
	return e.Error()
}

// BC-T1: the bundle the review of 2026-12-15 found refused: six active and two revoked dual entries.
func TestSizeLimitDualEightEntries(t *testing.T) {
	r := newSizeRoots(t)
	b := r.dualBundle(t, 6, 2)
	if len(b) <= 32*1024 {
		t.Fatalf("the bundle is %d bytes: it does not reach the old limit and proves nothing", len(b))
	}
	p, _, e := InspectTrustBundle(b, r.pub)
	if e != nil {
		t.Fatalf("eight dual entries (%d bytes) refused: %v", len(b), e)
	}
	if len(p.Keys) != 6 || len(p.RevokedKeys) != 2 || p.PolicyGeneration != 3 {
		t.Fatalf("lost entries: %d active, %d revoked, policy %d", len(p.Keys), len(p.RevokedKeys), p.PolicyGeneration)
	}
}

// BC-T2: the entry limit, not the size, is what stops a dual bundle.
func TestSizeLimitDualEntryLimit(t *testing.T) {
	r := newSizeRoots(t)
	full := r.dualBundle(t, 120, 8)
	if len(full) >= sizeLimit {
		t.Fatalf("128 dual entries make %d bytes: the limit of %d does not hold them", len(full), sizeLimit)
	}
	p, _, e := InspectTrustBundle(full, r.pub)
	if e != nil {
		t.Fatalf("128 dual entries (%d bytes) refused: %v", len(full), e)
	}
	if len(p.Keys)+len(p.RevokedKeys) != 128 {
		t.Fatalf("%d entries", len(p.Keys)+len(p.RevokedKeys))
	}
	over := r.dualBundle(t, 121, 8)
	if _, _, e = InspectTrustBundle(over, r.pub); reasonOf(e) != "TRUST_KEY_LIMIT" {
		t.Fatalf("129 dual entries (%d bytes): want TRUST_KEY_LIMIT, got %v", len(over), e)
	}
}

// BC-T3: exactly the limit passes, one byte more is refused for its size.
func TestSizeLimitBoundary(t *testing.T) {
	r := newSizeRoots(t)
	b := r.dualBundle(t, 6, 2)
	at := padTo(t, b, sizeLimit)
	if _, _, e := InspectTrustBundle(at, r.pub); e != nil {
		t.Fatalf("a valid bundle of exactly %d bytes refused: %v", len(at), e)
	}
	over := padTo(t, b, sizeLimit+1)
	if _, _, e := InspectTrustBundle(over, r.pub); reasonOf(e) != "TRUST_METADATA_TOO_LARGE" {
		t.Fatalf("%d bytes: want TRUST_METADATA_TOO_LARGE, got %v", len(over), e)
	}
}

// BC-T4: the size is judged before a byte is interpreted: neither the encoding nor the JSON is looked at.
func TestSizeLimitComesFirst(t *testing.T) {
	r := newSizeRoots(t)
	for name, input := range map[string][]byte{
		"not UTF-8": bytes.Repeat([]byte{0xff}, sizeLimit+1),
		"not JSON":  bytes.Repeat([]byte("x"), sizeLimit+1),
		"open JSON": append([]byte(`{"schema_version":2,"payload_b64":"`), bytes.Repeat([]byte("A"), sizeLimit)...),
	} {
		if _, _, e := InspectTrustBundle(input, r.pub); reasonOf(e) != "TRUST_METADATA_TOO_LARGE" {
			t.Errorf("%s, %d bytes: want TRUST_METADATA_TOO_LARGE, got %v", name, len(input), e)
		}
	}
	// below the limit the other checks still answer with their own reasons
	if _, _, e := InspectTrustBundle(bytes.Repeat([]byte{0xff}, 100), r.pub); reasonOf(e) != "TRUST_JSON_ENCODING" {
		t.Errorf("100 bytes that are not UTF-8: want TRUST_JSON_ENCODING, got %v", e)
	}
	if _, _, e := InspectTrustBundle([]byte(`{"a":1,"a":2}`), r.pub); reasonOf(e) != "TRUST_DUPLICATE_FIELD" {
		t.Errorf("duplicate member: want TRUST_DUPLICATE_FIELD, got %v", e)
	}
}

// BC-T5: what does not change for a schema 1 bundle.
func TestSizeLimitSchemaOneUnchanged(t *testing.T) {
	pub, priv, e := ed25519.GenerateKey(nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Setenv("PAIL_ROOT_PQ_PUBKEY_FILE", "") // no ML-DSA root: a robot that knows schema 1 only; put back after the test
	seal := func(n int) []byte {
		body, e := json.Marshal(BundlePayload{BundleVersion: 7, IssuedAtUnix: 1000, ExpiresAtUnix: 2000000000, Keys: sizeEntries(t, 0, n, false)})
		if e != nil {
			t.Fatal(e)
		}
		b, e := BuildBundle(priv, "root", body)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	full := seal(128)
	if len(full) > 32*1024 {
		t.Fatalf("128 schema 1 entries make %d bytes: the claim that they fit the old limit is wrong", len(full))
	}
	if p, _, e := InspectTrustBundle(full, pub); e != nil || len(p.Keys) != 128 {
		t.Fatalf("128 schema 1 entries: %v", e)
	}
	if _, _, e := InspectTrustBundle(seal(129), pub); reasonOf(e) != "TRUST_KEY_LIMIT" {
		t.Fatalf("129 schema 1 entries: want TRUST_KEY_LIMIT, got %v", e)
	}
	if _, _, e := InspectTrustBundle(padTo(t, full, sizeLimit+1), pub); reasonOf(e) != "TRUST_METADATA_TOO_LARGE" {
		t.Fatalf("schema 1 above the limit: want TRUST_METADATA_TOO_LARGE, got %v", e)
	}
	// The limit is one value for both schemas: a schema 1 bundle between the old limit and the new one passes.
	for _, size := range []int{32*1024 + 1, 40000, sizeLimit} {
		if p, _, e := InspectTrustBundle(padTo(t, full, size), pub); e != nil || len(p.Keys) != 128 {
			t.Fatalf("schema 1 bundle of %d bytes: %v", size, e)
		}
	}
	var envelope BundleEnvelope
	if e := json.Unmarshal(full, &envelope); e != nil {
		t.Fatal(e)
	}
	sig, e := base64.StdEncoding.DecodeString(envelope.RootSigB64)
	if e != nil || len(sig) != ed25519.SignatureSize {
		t.Fatalf("root signature of %d bytes: %v", len(sig), e)
	}
	sig[0] ^= 1
	envelope.RootSigB64 = base64.StdEncoding.EncodeToString(sig)
	forged, e := json.Marshal(envelope)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e := InspectTrustBundle(forged, pub); e == nil || strings.HasPrefix(e.Error(), "TRUST_") {
		t.Fatalf("a bundle with a broken signature: want the verifier's refusal, got %v", e)
	}
}

// BC-T6: a renewal of the eight-entry dual bundle can be proposed and its signed result validated.
func TestSizeLimitRenewalOfDualBundle(t *testing.T) {
	r := newSizeRoots(t)
	base := r.dualBundle(t, 6, 2)
	p, _, e := VerifyConfiguredBundle(base, r.pub, os.Getenv("PAIL_ROOT_PQ_PUBKEY_FILE"))
	if e != nil {
		t.Fatal(e)
	}
	material, e := TrustMaterialDigest(p)
	if e != nil {
		t.Fatal(e)
	}
	consumers := []RenewalConsumer{{MaxBundleVersion: math.MaxUint64, ID: "gate", LoadedGeneration: "proc-4", Observed: true, RollbackFloor: 7,
		NowMinUnix: 2000000100, NowMaxUnix: 2000000102, MaxRemainingSeconds: 100, RootFingerprint: trustHash(r.pub), MaterialDigest: material}}
	proposal, e := PrepareTrustRenewal(base, r.pub, consumers, 2000000100, 2000000199)
	if e != nil {
		t.Fatalf("renewal of eight dual entries refused: %v", e)
	}
	if len(proposal.Payload) <= 16*1024 {
		t.Fatalf("the proposed payload is %d bytes: it does not carry the eight entries", len(proposal.Payload))
	}
	signed := r.sealDual(t, proposal.Payload)
	if e = ValidateTrustRenewal(base, signed, r.pub, consumers); e != nil {
		t.Fatalf("the signed renewal (%d bytes) refused: %v", len(signed), e)
	}
}
