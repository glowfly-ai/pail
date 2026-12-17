// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package anchor

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

type anchorTestKey struct {
	key ed25519.PrivateKey
	err error
}

func (k anchorTestKey) KeyID() string { return "test-key" }
func (k anchorTestKey) Sign(b []byte) ([]byte, error) {
	if k.err != nil {
		return nil, k.err
	}
	return ed25519.Sign(k.key, b), nil
}

type anchorLegacyKey struct{ anchorTestKey }

func (k anchorLegacyKey) Public() ed25519.PublicKey { return k.key.Public().(ed25519.PublicKey) }
func TestAnchorV1Parity(t *testing.T) {
	k := anchorLegacyKey{anchorTestKey{key: ed25519.NewKeyFromSeed(make([]byte, 32))}}
	head := strings.Repeat("ab", 32)
	var h [32]byte
	for i := range h {
		h[i] = 0xab
	}
	sig := ed25519.Sign(k.key, []byte("pail-anchor:v1:"+head+":12:34:5678"))
	want := Record{RobotID: "robot", KeyID: "test-key", HeadHashHex: head, SegmentSeq: 12, RecordCount: 34, UnixMs: 5678, SigB64: base64.StdEncoding.EncodeToString(sig)}
	got, err := BuildRecord(k, "robot", h, 12, 34, 5678)
	if err != nil || got != want || !VerifyRecord(k.Public(), got) {
		t.Fatalf("v1 mismatch: %v", err)
	}
	got.RecordCount++
	if VerifyRecord(k.Public(), got) {
		t.Fatal("accepted changed count")
	}
	k.err = errors.New("offline")
	got, err = BuildRecord(k, "robot", h, 12, 34, 5678)
	if got != (Record{}) || !errors.Is(err, k.err) {
		t.Fatal("lost signing failure")
	}
}
func TestAnchorSigningBoundary(t *testing.T) {
	k := anchorTestKey{key: ed25519.NewKeyFromSeed(make([]byte, 32))}
	r, err := BuildRecord(k, "r", [32]byte{}, 1, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	verify := func(b, s []byte) bool { calls++; return ed25519.Verify(k.key.Public().(ed25519.PublicKey), b, s) }
	if !verifyRecordWith(verify, r) || calls != 1 {
		t.Fatal("verifier not used")
	}
	if verifyRecordWith(func([]byte, []byte) bool { return false }, r) {
		t.Fatal("ignored rejection")
	}
	r.SigB64 = "!"
	if verifyRecordWith(verify, r) || calls != 1 {
		t.Fatal("invalid encoding passed to verifier")
	}
}
