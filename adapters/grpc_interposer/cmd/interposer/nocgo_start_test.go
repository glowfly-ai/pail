// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

//go:build !cgo

package main

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A binary built without cgo has no gate library. It must refuse to start
// (exit 78, the reason by name) and must not open the requester-facing port.
func TestNoCgoBinaryRefusesToStart(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "interposer")
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("the interposer does not build without cgo: %v\n%s", err, out)
	}
	// Real table and registry, so that the refusal measured here is the gate's and not
	// an earlier preflight's.
	table, err := filepath.Abs("../../interposer.yaml")
	if err != nil {
		t.Fatal(err)
	}
	skills, err := filepath.Abs("../../../../config")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{table, filepath.Join(skills, "skills.viam_base.yaml")} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("test input missing: %v", err)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	var stderr bytes.Buffer
	cmd := exec.Command(bin, "--listen", addr, "--table", table, "--skills-dir", skills, "--robot-class", "viam_base",
		"--policy", filepath.Join(dir, "policy.yaml"), "--keyring", filepath.Join(dir, "keyring.json"))
	cmd.Env = append(os.Environ(), "PAIL_PROFILE=production")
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
			if !errors.As(err, &ee) {
				t.Fatalf("the no-cgo binary ended without a refusal (err=%v)\n%s", err, stderr.String())
			}
			if ee.ExitCode() != 78 {
				t.Fatalf("exit code %d, want 78\n%s", ee.ExitCode(), stderr.String())
			}
			break wait
		case <-deadline:
			_ = cmd.Process.Kill()
			t.Fatalf("the no-cgo binary was still running after 10 s (port opened: %v)\n%s", opened, stderr.String())
		case <-time.After(20 * time.Millisecond):
			if c, err := net.DialTimeout("tcp", addr, 50*time.Millisecond); err == nil {
				c.Close()
				opened = true
			}
		}
	}
	if opened {
		t.Errorf("the no-cgo binary accepted a connection on %s before it refused", addr)
	}
	if c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
		c.Close()
		t.Errorf("%s still accepts connections after the refusal", addr)
	}
	if !strings.Contains(stderr.String(), "libpail_gate is not linked") {
		t.Errorf("stderr does not name the reason %q:\n%s", "libpail_gate is not linked", stderr.String())
	}
	if !strings.Contains(stderr.String(), "PAIL PREFLIGHT FAIL") {
		t.Errorf("stderr does not carry the preflight refusal line:\n%s", stderr.String())
	}
	_ = fmt.Sprint()
}
