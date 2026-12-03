// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

//go:build cgo

package gate

import (
	"os"
	"path/filepath"
	"testing"
)

// These run only where the gate library is linked (the build recipe in
// examples/viam/Dockerfile). They prove that the binding reaches the real
// library, not what the library decides — its own test suite does that.

func repoFile(t *testing.T, rel string) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("../../../..", rel))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("test input missing: %v", err)
	}
	return p
}

// A policy file that does not exist is refused by the library, in its own words.
func TestNewRefusesWithoutPolicy(t *testing.T) {
	g, err := New(Config{RobotID: "robot-1", PolicyPath: filepath.Join(t.TempDir(), "absent.yaml")})
	if err == nil {
		g.Close()
		t.Fatal("the library constructed a gate without a policy file")
	}
	if err.Error() == "" || err.Error() == "pail_gate_new failed without a reason" {
		t.Fatalf("the refusal carries no reason from the library: %q", err)
	}
}

// With the reference policy the library answers: an ABI version, and for a command
// without a token the verdict of conformance case CA-01 (BLOCK, ERR_NO_TOKEN,
// nothing forwarded).
func TestLibraryAnswersThroughTheBinding(t *testing.T) {
	t.Setenv("PAIL_KEYRING_MODE", "unsigned-dev")
	g, err := New(Config{RobotID: "robot-1", PolicyPath: repoFile(t, "config/policy.yaml"),
		KeyringPath: filepath.Join(t.TempDir(), "keyring.json"),
		SkillsFile:  repoFile(t, "config/skills.viam_base.yaml"), RobotClass: "viam_base"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer g.Close()
	if v := g.Info().GetAbiVersion(); v < 1 {
		t.Fatalf("abi_version %d", v)
	}
	out, err := g.Command(Command{Skill: "move", RequestedClass: 1, Measured: map[string]float64{"sls.linear_mps": 0.1, "sls.angular_rps": 0}, LinearNorm: 0.1})
	if err != nil {
		t.Fatalf("Command: %v", err)
	}
	if out.GetState() != "BLOCK" || out.GetReason() != "ERR_NO_TOKEN" || out.GetForward() {
		t.Fatalf("no token: state=%q reason=%q forward=%v, want BLOCK ERR_NO_TOKEN false", out.GetState(), out.GetReason(), out.GetForward())
	}
	if _, err := g.Tick(0); err != nil {
		t.Fatalf("Tick with an empty message: %v", err)
	}
}
