// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// The optional ML-DSA-65 requirement (-pq-key), one test per refusal so that GUARDS.tsv can
// name the test that turns red when that refusal is removed (G43-G47). Exit codes: 0 verified,
// 1 FINDING, 2 CANNOT-VERIFY (usage and unreadable or malformed inputs).

import (
	"crypto/mldsa"
	"os"
	"path/filepath"
	"testing"
)

type pqCase struct {
	t    *testing.T
	note string
	key  string
	msg  []byte
	sk   *mldsa.PrivateKey
}

func newPQCase(t *testing.T) *pqCase {
	t.Helper()
	d := t.TempDir()
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	c := &pqCase{t: t, note: filepath.Join(d, "note"), key: filepath.Join(d, "note.pub"), msg: frozenNote(t), sk: sk}
	c.write(c.note, c.msg)
	c.write(c.key, sk.PublicKey().Bytes())
	return c
}

func (c *pqCase) write(path string, b []byte) {
	c.t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		c.t.Fatal(err)
	}
}

func (c *pqCase) sign() {
	c.t.Helper()
	sig, err := c.sk.Sign(nil, c.msg, nil)
	if err != nil {
		c.t.Fatal(err)
	}
	c.write(c.note+".mldsa65", sig)
}

func (c *pqCase) run(extra ...string) int {
	args := []string{"checkpoint", "-origin", "glowfly-anchor-log",
		"-vkey", filepath.Join(vectors(c.t, "proof"), "checkpoint.vkey"), "-note", c.note}
	return run(append(args, extra...))
}

func TestPQValidDualSignatureVerifies(t *testing.T) {
	c := newPQCase(t)
	c.sign()
	if got := c.run("-pq-key", c.key); got != 0 {
		t.Fatalf("valid Ed25519 + ML-DSA-65 note: exit %d, want 0", got)
	}
}

// G43: the flag takes exactly one key; a second -pq-key is a usage error, not a replacement.
func TestPQKeyFlagGivenTwiceRefuses(t *testing.T) {
	c := newPQCase(t)
	c.sign()
	other, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	second := c.key + ".2"
	c.write(second, other.PublicKey().Bytes())
	if got := c.run("-pq-key", c.key, "-pq-key", second); got != 2 {
		t.Fatalf("two -pq-key flags: exit %d, want 2", got)
	}
}

// G44: a key file that is not a raw ML-DSA-65 public key refuses; it never disables the check.
func TestPQKeyMustBeAnMLDSA65PublicKey(t *testing.T) {
	c := newPQCase(t)
	c.sign()
	c.write(c.key, []byte("not a key"))
	if got := c.run("-pq-key", c.key); got != 2 {
		t.Fatalf("malformed ML-DSA-65 key: exit %d, want 2", got)
	}
}

// G45: with -pq-key, a note without its .mldsa65 file cannot be verified.
func TestPQSignatureFileIsRequired(t *testing.T) {
	c := newPQCase(t)
	if got := c.run("-pq-key", c.key); got != 2 {
		t.Fatalf("missing .mldsa65: exit %d, want 2 (CANNOT-VERIFY)", got)
	}
}

// G46, G47: a wrong ML-DSA-65 signature over a note whose Ed25519 signature is valid is a FINDING.
func TestPQWrongSignatureIsAFinding(t *testing.T) {
	c := newPQCase(t)
	c.write(c.note+".mldsa65", make([]byte, mldsa.MLDSA65().SignatureSize()))
	if got := c.run("-pq-key", c.key); got != 1 {
		t.Fatalf("zero ML-DSA-65 signature on a valid note: exit %d, want 1", got)
	}
	if got := c.run(); got != 0 {
		t.Fatalf("the same note without -pq-key: exit %d, want 0 (the requirement is opt-in)", got)
	}
}
