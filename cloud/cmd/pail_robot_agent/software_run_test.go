// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// 1.1.9 supplement slice S6e (function LLD v3 v3 A, §3.9; test LLD T-M1, T-B2 run side): the module as the
// agent runs it. Without a manifest it sends one "disabled" record and leaves nothing running; with one it
// measures on its interval, reports to the issuer and serves the declaration socket.
package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func swWaitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func (f *fakeSWIssuer) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.bodies) }

func (f *fakeSWIssuer) entries() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []map[string]any
	for _, b := range f.bodies {
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		out = append(out, m)
	}
	return out
}

// T-M1: no manifest — the build of the agent (T-BI1, 2026-12-22: every start names it first), then one record, module disabled, and afterwards no goroutine, socket or file left open.
func TestSR_M1_NoManifestLeavesNothingRunning(t *testing.T) {
	state := t.TempDir()
	sock := filepath.Join(t.TempDir(), "s.sock")
	runtime.GC()
	base := runtime.NumGoroutine()
	iss := &fakeSWIssuer{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := startSoftwareInventory(ctx, swRunConfig{RobotID: "robot-01", ManifestPath: filepath.Join(state, "absent.yaml"),
		StateDir: state, StatusDir: state, SockPath: sock, Client: iss, DrainEvery: 20 * time.Millisecond})
	swWaitFor(t, "the disabled record", func() bool { return iss.count() == 2 })
	e := iss.entries()[1]
	if e["entry"] != "module" || e["module"].(map[string]any)["state"] != "disabled" {
		t.Fatalf("record: %v", e)
	}
	swWaitFor(t, "the drain to end", func() bool { return r.Idle() })
	swWaitFor(t, "no goroutine left", func() bool { runtime.GC(); return runtime.NumGoroutine() <= base })
	if _, err := os.Stat(sock); err == nil {
		t.Fatal("a disabled module must not open the socket")
	}
}

// With a manifest: it measures on its interval, reports, and serves the socket; stopping ends everything.
func TestSR_RunMeasuresReportsAndStops(t *testing.T) {
	f := newSWFx(t)
	state := t.TempDir()
	d, _ := os.MkdirTemp("/tmp", "swrun")
	defer os.RemoveAll(d)
	sock := filepath.Join(d, "s.sock")
	runtime.GC()
	base := runtime.NumGoroutine()
	iss := &fakeSWIssuer{}
	ctx, cancel := context.WithCancel(context.Background())
	r := startSoftwareInventory(ctx, swRunConfig{RobotID: "robot-01", ManifestPath: f.manifest, ReadbackDir: f.bin,
		StateDir: state, StatusDir: state, SockPath: sock, SockGID: os.Getgid(), Client: iss,
		DrainEvery: 20 * time.Millisecond, IntervalOverride: 30 * time.Millisecond})
	swWaitFor(t, "the initial records", func() bool { return iss.count() >= 5 }) // module + 4 initial
	f.write("fw.bin", "changed")
	swWaitFor(t, "the change", func() bool {
		for _, e := range iss.entries() {
			if e["component_id"] == "safety_plc_fw" && e["change"] == "modified" {
				return true
			}
		}
		return false
	})
	if _, err := os.Stat(sock); err != nil {
		t.Fatalf("socket: %v", err)
	}
	if _, err := os.Stat(filepath.Join(state, "software_status.json")); err != nil {
		t.Fatalf("status file: %v", err)
	}
	cancel()
	r.Wait()
	swWaitFor(t, "no goroutine left after stop", func() bool { runtime.GC(); return runtime.NumGoroutine() <= base })
	boots := map[string]bool{}
	for _, e := range iss.entries() {
		boots[e["boot_id"].(string)] = true
	}
	for b := range boots {
		if len(b) != 32 {
			t.Fatalf("boot id %q is not 128-bit hex", b)
		}
	}
}
