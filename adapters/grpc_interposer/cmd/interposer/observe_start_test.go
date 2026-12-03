// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

//go:build cgo

package main

import (
	"bytes"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Runs only where the gate library is linked (the build recipe). A policy with
// gate_mode: observe makes the real library report observe; the interposer must
// refuse to start (exit 78, the reason by name) and must not open its port.
func TestObservePolicyRefusesToStart(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "interposer")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	policy, err := os.ReadFile("../../../../config/policy.yaml")
	if err != nil {
		t.Fatalf("test input missing: %v", err)
	}
	text := string(policy)
	if !strings.Contains(text, "gate_mode:") {
		text = "gate_mode: observe\n" + text
	} else {
		lines := strings.Split(text, "\n")
		for i, ln := range lines {
			if strings.HasPrefix(ln, "gate_mode:") {
				lines[i] = "gate_mode: observe"
			}
		}
		text = strings.Join(lines, "\n")
	}
	policyPath := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(policyPath, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	table, _ := filepath.Abs("../../interposer.yaml")
	skills, _ := filepath.Abs("../../../../config")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	var stderr bytes.Buffer
	cmd := exec.Command(bin, "--listen", addr, "--table", table, "--skills-dir", skills, "--robot-class", "viam_base",
		"--policy", policyPath, "--keyring", filepath.Join(dir, "keyring.json"))
	cmd.Env = append(os.Environ(), "PAIL_PROFILE=dev", "PAIL_KEYRING_MODE=unsigned-dev")
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	opened := false
	deadline := time.After(10 * time.Second)
wait:
	for {
		select {
		case err := <-done:
			var ee *exec.ExitError
			if !errors.As(err, &ee) || ee.ExitCode() != 78 {
				t.Fatalf("exit: %v, want code 78\n%s", err, stderr.String())
			}
			break wait
		case <-deadline:
			_ = cmd.Process.Kill()
			t.Fatalf("still running after 10 s under an observe policy (port opened: %v)\n%s", opened, stderr.String())
		case <-time.After(20 * time.Millisecond):
			if c, err := net.DialTimeout("tcp", addr, 50*time.Millisecond); err == nil {
				c.Close()
				opened = true
			}
		}
	}
	if opened {
		t.Errorf("the port was opened before the refusal")
	}
	if !strings.Contains(stderr.String(), "no observe mode") || !strings.Contains(stderr.String(), "PAIL PREFLIGHT FAIL") {
		t.Errorf("stderr does not carry the refusal:\n%s", stderr.String())
	}
}
