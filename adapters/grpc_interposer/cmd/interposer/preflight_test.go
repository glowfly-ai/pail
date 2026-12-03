// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// The binary measures itself for attestation. How it was started must not
// matter: a command name found on PATH is not a path a file can be read from.
func TestSelfMeasurementDoesNotDependOnHowTheBinaryWasStarted(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skip("this platform cannot name the running executable")
	}
	want, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Args[0]
	os.Args[0] = "interposer" // started by name: not a readable path
	defer func() { os.Args[0] = saved }()
	got, err := selfBytes()
	if err != nil {
		t.Fatalf("selfBytes: %v", err)
	}
	if len(got) == 0 || !bytes.Equal(got, want) {
		t.Fatalf("selfBytes returned %d bytes, the executable has %d", len(got), len(want))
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
