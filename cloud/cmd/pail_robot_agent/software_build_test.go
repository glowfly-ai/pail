// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// The agent names its own build in the blackbox at every start, with or without the software_inventory module (tests
// T-BI1 to T-BI4). It reports what the build put into the program; it reads and hashes nothing for it.
package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/glowfly/pail/services/internal/buildinfo"
)

func setBuild(t *testing.T, version, sha string) string {
	t.Helper()
	v, g := buildinfo.Version, buildinfo.GitSHA
	buildinfo.Version, buildinfo.GitSHA = version, sha
	t.Cleanup(func() { buildinfo.Version, buildinfo.GitSHA = v, g })
	return "pail-build:v1:robot_agent:" + version + ":" + sha + ":-:-"
}

func wantAgentFirst(t *testing.T, recs []map[string]any, build string) {
	t.Helper()
	n := 0
	for i, r := range recs {
		if r["entry"] != "agent" {
			continue
		}
		n++
		if i != 0 || r["seq"] != float64(1) || r["agent"].(map[string]any)["build_info"] != build {
			t.Fatalf("record %d: %v, want the build %s as number 1", i, r, build)
		}
	}
	if n != 1 {
		t.Fatalf("%d build records in one start, want 1: %v", n, recs)
	}
}

// T-BI1: the module is off: the build, the one "disabled" record, and nothing left running.
func TestBI1_BuildWithoutAManifest(t *testing.T) {
	build := setBuild(t, "0.2.11", "0123456789ab")
	runtime.GC()
	base := runtime.NumGoroutine()
	iss := &fakeSWIssuer{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := startSoftwareInventory(ctx, swRunConfig{RobotID: "robot-01", ManifestPath: filepath.Join(t.TempDir(), "absent.yaml"),
		StateDir: t.TempDir(), DrainEvery: 20 * time.Millisecond, Client: iss})
	swWaitFor(t, "two records", func() bool { return iss.count() == 2 })
	wantAgentFirst(t, iss.entries(), build)
	if e := iss.entries()[1]; e["entry"] != "module" || e["module"].(map[string]any)["state"] != "disabled" {
		t.Fatalf("%v", e)
	}
	swWaitFor(t, "the end of the module", func() bool { return r.Idle() })
	swWaitFor(t, "no goroutine left", func() bool { runtime.GC(); return runtime.NumGoroutine() <= base })
}

// T-BI2, T-BI3: once per start, in order, although the issuer was away for the first start; the start does not wait.
func TestBI2_OncePerStartAndKeptWhileTheIssuerIsAway(t *testing.T) {
	f := newSWFx(t)
	state := t.TempDir()
	start := func(c swReportClient) func() {
		ctx, cancel := context.WithCancel(context.Background())
		s := time.Now()
		r := startSoftwareInventory(ctx, swRunConfig{RobotID: "robot-01", ManifestPath: f.manifest, ReadbackDir: f.bin, StateDir: state,
			DrainEvery: 20 * time.Millisecond, IntervalOverride: time.Hour, Client: c})
		if d := time.Since(s); d > 500*time.Millisecond {
			t.Fatalf("the start waited %v", d)
		}
		return func() { cancel(); r.Wait() }
	}
	first := setBuild(t, "0.2.10", "aaaaaaaaaaaa")
	away := &fakeTokenClient{} // answers Unimplemented
	stop := start(away)
	time.Sleep(300 * time.Millisecond)
	stop()
	second := setBuild(t, "0.2.11", "bbbbbbbbbbbb")
	iss := &fakeSWIssuer{}
	stop = start(iss)
	defer stop()
	byBoot := map[string][]map[string]any{}
	var order []string
	swWaitFor(t, "both starts", func() bool {
		byBoot, order = map[string][]map[string]any{}, nil
		for _, e := range iss.entries() {
			b := e["boot_id"].(string)
			if byBoot[b] == nil {
				order = append(order, b)
			}
			byBoot[b] = append(byBoot[b], e)
		}
		return len(order) == 2 && len(byBoot[order[1]]) >= 6
	})
	wantAgentFirst(t, byBoot[order[0]], first)
	wantAgentFirst(t, byBoot[order[1]], second)
}

// A queue without room for observations still takes the build record.
func TestBI2_AFullQueueStillTakesTheBuild(t *testing.T) {
	q := newQueue(t, t.TempDir(), 10)
	m := newSWModule(swModuleConfig{RobotID: "robot-01", BootID: "b", ManifestPath: "", Queue: q, StateDir: t.TempDir()})
	m.open()
	if r := newRecords(q, 0); len(r) == 0 || r[0]["entry"] != "agent" {
		t.Fatalf("%v", r)
	}
}

// T-BI4: nothing is read for the build record (Linux: the kernel's own count).
func TestBI4_NothingIsReadForTheBuild(t *testing.T) {
	rchar := func() int64 {
		b, err := os.ReadFile("/proc/self/io")
		if err != nil {
			t.Skip("no /proc/self/io")
		}
		var n int64
		for _, c := range b[len("rchar: "):] {
			if c < '0' || c > '9' {
				break
			}
			n = n*10 + int64(c-'0')
		}
		return n
	}
	q := newQueue(t, t.TempDir(), 1<<20)
	m := newSWModule(swModuleConfig{RobotID: "robot-01", BootID: "b", ManifestPath: "", Queue: q, StateDir: t.TempDir()})
	before := rchar()
	m.open()
	if n := rchar() - before; n > 100_000 {
		t.Fatalf("%d bytes read", n)
	}
	if q.Len() != 2 {
		t.Fatalf("%d records", q.Len())
	}
}
