// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The binary measures itself for attestation. How it was started must not
// matter: a command name found on PATH is not a path a file can be read from.
// The measurement is the SHA-256 of the executable's bytes.
func TestSelfMeasurementDoesNotDependOnHowTheBinaryWasStarted(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skip("this platform cannot name the running executable")
	}
	whole, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Args[0]
	os.Args[0] = "interposer" // started by name: not a readable path
	defer func() { os.Args[0] = saved }()
	got, err := selfMeasurement()
	if err != nil {
		t.Fatalf("selfMeasurement: %v", err)
	}
	if len(whole) == 0 || got != sha256.Sum256(whole) {
		t.Fatalf("selfMeasurement is %x, the executable (%d bytes) hashes to %x", got, len(whole), sha256.Sum256(whole))
	}
}

// byte i of the test pattern; no period that divides the piece size
func patternBytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*131 + (i>>7)*17 + 3)
	}
	return b
}

// T-SM-A2: the hash in pieces equals the hash in one call, for files around the
// size of a piece, and the FIPS 180-4 example values.
func TestFileHashInPiecesEqualsTheHashInOneCall(t *testing.T) {
	if measureChunk != 64<<10 {
		t.Fatalf("the piece is %d bytes", measureChunk)
	}
	dir := t.TempDir()
	c := measureChunk
	for _, n := range []int{0, 1, c - 1, c, c + 1, 2 * c, 3*c + 7} {
		b := patternBytes(n)
		p := filepath.Join(dir, fmt.Sprintf("f%d", n))
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := fileSHA256(p)
		if err != nil || got != sha256.Sum256(b) {
			t.Fatalf("%d bytes: got %x err %v, want %x", n, got, err, sha256.Sum256(b))
		}
	}
	for content, want := range map[string]string{
		"abc":                          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		strings.Repeat("a", 1_000_000): "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
	} {
		p := filepath.Join(dir, "fips")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := fileSHA256(p)
		if err != nil || hex.EncodeToString(got[:]) != want {
			t.Fatalf("%d bytes: got %x err %v, want %s", len(content), got, err, want)
		}
	}
}

// T-SM-A2: a file that cannot be read is an error, not a measurement.
func TestFileHashOfAMissingFileIsAnError(t *testing.T) {
	dir := t.TempDir()
	if _, err := fileSHA256(filepath.Join(dir, "not_there")); err == nil {
		t.Fatal("a missing file was measured")
	}
	if _, err := fileSHA256(dir); err == nil {
		t.Fatal("a folder was measured")
	}
}

// T-SM-A2: the memory the hash takes does not grow with the file. A 16 MiB
// file is hashed; everything the process allocates meanwhile stays under 1 MiB.
func TestFileHashHoldsNoCopyOfTheFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "big")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	piece := patternBytes(1 << 20)
	for i := 0; i < 16; i++ {
		if _, err := f.Write(piece); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	got, err := fileSHA256(p)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	for i := 0; i < 16; i++ {
		h.Write(piece)
	}
	if !bytes.Equal(got[:], h.Sum(nil)) {
		t.Fatalf("got %x, want %x", got, h.Sum(nil))
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 1<<20 {
		t.Fatalf("hashing a 16 MiB file allocated %d bytes", grew)
	}
}

// This edition has no observe mode: a policy that asks for it is refused by
// name instead of being run as an enforcing proxy that records nothing.
func TestObservePolicyIsRefusedByName(t *testing.T) {
	if err := unsupportedMode("enforce"); err != nil {
		t.Fatalf("enforce refused: %v", err)
	}
	err := unsupportedMode("observe")
	if err == nil {
		t.Fatal("an observe policy was accepted")
	}
	if !strings.Contains(err.Error(), "no observe mode") {
		t.Fatalf("the refusal does not say why: %v", err)
	}
	if err := unsupportedMode(""); err == nil {
		t.Fatal("an unnamed gate mode was accepted")
	}
}

// The default build_info says what it knows and no more: no version string of
// another build.
func TestDefaultBuildInfoClaimsNoVersion(t *testing.T) {
	if strings.Contains(defaultBuildInfo, "0.1.0") || strings.Contains(defaultBuildInfo, "sk6") {
		t.Fatalf("default build_info carries a stale version: %q", defaultBuildInfo)
	}
	if !strings.HasPrefix(defaultBuildInfo, "pail-build:v1:pep_gate:") || strings.Count(defaultBuildInfo, ":") != 6 {
		t.Fatalf("default build_info is not in the attestation form: %q", defaultBuildInfo)
	}
}
