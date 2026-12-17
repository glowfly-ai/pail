// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A process killed between writing the state temp file and renaming it leaves
// "<state>.tmp" behind. The next start must take the newer bundle all the same,
// as it did before the temp file was fsynced (independent review 2026-12-15,
// finding R6-1: an exclusive create of that fixed name refused every later
// version until someone deleted the file by hand).
func TestBundleStateLeftoverTempDoesNotBlockTheNextVersion(t *testing.T) {
	rootPub, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	load := func(version uint64) error {
		b, err := BuildBundle(rootPriv, "root-1", makePayload(t, version, futureUnix()))
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "bundle.json")
		writeFile(t, path, b)
		_, err = LoadKeyringBundle(path, rootPub, statePath, testBundlePolicy)
		return err
	}
	if err := load(1); err != nil {
		t.Fatalf("v1 must load: %v", err)
	}
	writeFile(t, statePath+".tmp", []byte("half a write"))
	if err := load(2); err != nil {
		t.Fatalf("v2 must load over a leftover temp file: %v", err)
	}
	if last, err := readBundleState(statePath); err != nil || last != 2 {
		t.Fatalf("floor: got %d err %v, want 2", last, err)
	}
	if _, err := os.Stat(statePath + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("the temp file is still there: %v", err)
	}
	// the floor still holds after the recovery
	if err := load(1); err == nil || !strings.Contains(err.Error(), "rollback rejected") {
		t.Fatalf("v1 after v2 must be a rollback: %v", err)
	}
}

// A malformed envelope is reported as before, whichever schema it claims.
func TestBundleMalformedEnvelopeKeepsItsErrorPrefix(t *testing.T) {
	rootPub, _, _ := ed25519.GenerateKey(rand.Reader)
	_, _, err := VerifyConfiguredBundle([]byte("{not json"), rootPub, "")
	if err == nil || !strings.HasPrefix(err.Error(), "bundle: parse envelope: ") {
		t.Fatalf("got %v", err)
	}
}
