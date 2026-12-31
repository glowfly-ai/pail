// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// 1.1.9 supplement slice S6d load (function LLD v3 §3.2 R-B13; test LLD T-L1 read rate): measuring reads at
// most swReadBytesPerSec (20 MiB/s by default) and still gives the file's SHA-256.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSWL_ReadRateDefault(t *testing.T) {
	if swReadBytesPerSec != 20<<20 {
		t.Fatalf("default read rate %d, want 20 MiB/s", swReadBytesPerSec)
	}
}

func TestSWL_ReadRateIsCapped(t *testing.T) {
	old := swReadBytesPerSec
	swReadBytesPerSec = 4 << 20
	defer func() { swReadBytesPerSec = old }()
	body := make([]byte, 2<<20)
	_, _ = rand.Read(body)
	p := filepath.Join(t.TempDir(), "big.bin")
	if err := os.WriteFile(p, body, 0o644); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	st := measure(swComponent{ID: "big", Paths: []string{p}})
	took := time.Since(start)
	sum := sha256.Sum256(body)
	if st.deployedState != "present" || st.sha != hex.EncodeToString(sum[:]) {
		t.Fatalf("measure: %+v", st)
	}
	if took < 450*time.Millisecond { // 2 MiB at 4 MiB/s is 500 ms
		t.Fatalf("2 MiB read in %v at a 4 MiB/s cap", took)
	}
	// a missing and an unreadable file keep their states
	if st := measure(swComponent{ID: "x", Paths: []string{p + ".none"}}); st.deployedState != "absent" {
		t.Fatalf("missing: %+v", st)
	}
	if st := measure(swComponent{ID: "x", Paths: []string{filepath.Dir(p)}}); st.deployedState != "unreadable" {
		t.Fatalf("a directory: %+v", st)
	}
}
