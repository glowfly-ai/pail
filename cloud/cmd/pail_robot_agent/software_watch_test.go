// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// 1.1.9 supplement slice S6d (function LLD v3 §3.2; test LLD T-B7-1, T-B7-6): change-watch events measure the
// one component at once, so a short A→B→A change leaves two records that periodic scans alone would miss;
// events that arrive together are merged and counted; a watch overflow is a gap and asks for a full rescan.
// software_watch_linux_test.go checks that real inotify events reach this path.
package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func watchModule(t *testing.T, f *swFx, now *time.Time) (*swModule, *swQueue) {
	t.Helper()
	dir := t.TempDir()
	q := newQueue(t, dir, 1<<20)
	m := newSWModule(swModuleConfig{RobotID: "robot-01", BootID: "boot-1", ManifestPath: f.manifest, ReadbackDir: f.bin,
		StateDir: dir, StatusDir: dir, Queue: q, Now: func() time.Time { return *now }})
	m.Start()
	return m, q
}

func newRecords(q *swQueue, from int) []map[string]any {
	var out []map[string]any
	for _, b := range q.All()[from:] {
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		out = append(out, m)
	}
	return out
}

// T-B7-1: A→B→A within a minute — the events give modified then restored; periodic scans alone give nothing.
func TestSW_B71_EventsCatchShortChanges(t *testing.T) {
	a := strings.Repeat("A", 1<<20)
	f := newSWFx(t)
	now := time.UnixMilli(1804000000000)
	m, q := watchModule(t, f, &now)
	n := q.Len()
	f.write("fw.bin", "B")
	now = now.Add(10 * time.Second)
	m.Event(f.path("fw.bin"), now.UnixMilli())
	f.write("fw.bin", a)
	now = now.Add(10 * time.Second)
	m.Event(f.path("fw.bin"), now.UnixMilli())
	got := newRecords(q, n)
	if len(got) != 2 || got[0]["change"] != "modified" || got[1]["change"] != "restored" {
		t.Fatalf("with events: %v", got)
	}
	if int64(got[1]["observed_change_at_ms"].(float64)) != now.UnixMilli() {
		t.Fatalf("observed_change_at_ms: %v", got[1]["observed_change_at_ms"])
	}
	// the control: the same change seen only by a periodic scan
	f2 := newSWFx(t)
	now2 := time.UnixMilli(1804000000000)
	m2, q2 := watchModule(t, f2, &now2)
	n2 := q2.Len()
	f2.write("fw.bin", "B")
	f2.write("fw.bin", a)
	now2 = now2.Add(time.Minute)
	m2.Scan(false)
	if got := newRecords(q2, n2); len(got) != 0 {
		t.Fatalf("periodic scans alone should see no change: %v", got)
	}
}

// Events for paths outside the manifest are ignored; several events for one component before it is measured
// are one record with their count.
func TestSW_EventsAreMergedAndCounted(t *testing.T) {
	f := newSWFx(t)
	now := time.UnixMilli(1804000000000)
	m, q := watchModule(t, f, &now)
	n := q.Len()
	f.write("params.json", `{"speed":5}`) // changed, but its own event has not come
	m.Event(f.path("not-in-manifest.bin"), now.UnixMilli())
	if len(newRecords(q, n)) != 0 {
		t.Fatal("an event outside the manifest measured a component")
	}
	f.write("params.json", `{"speed":1}`)
	f.write("cfg/a.conf", "a=2")
	m.Queue(f.path("cfg/a.conf"), now.UnixMilli())
	m.Queue(f.path("cfg/b.conf"), now.UnixMilli())
	m.Queue(f.path("cfg/a.conf"), now.UnixMilli())
	m.Flush()
	got := newRecords(q, n)
	if len(got) != 1 || got[0]["component_id"] != "cfg" || got[0]["coalesced"].(float64) != 2 {
		t.Fatalf("merged events: %v", got)
	}
}

// T-B7-2: the same bytes written again — an event, but no record and no merged count.
func TestSW_B72_SameBytesAgainIsNoRecord(t *testing.T) {
	f := newSWFx(t)
	now := time.UnixMilli(1804000000000)
	m, q := watchModule(t, f, &now)
	n := q.Len()
	f.write("params.json", `{"speed":1}`)
	m.Event(f.path("params.json"), now.UnixMilli())
	m.Queue(f.path("params.json"), now.UnixMilli())
	m.Queue(f.path("params.json"), now.UnixMilli())
	m.Flush()
	if got := newRecords(q, n); len(got) != 0 {
		t.Fatalf("same bytes made records: %v", got)
	}
	f.write("params.json", `{"speed":3}`)
	m.Event(f.path("params.json"), now.UnixMilli())
	got := newRecords(q, n)
	if len(got) != 1 || got[0]["coalesced"].(float64) != 0 {
		t.Fatalf("the merged count must not carry over from events that changed nothing: %v", got)
	}
}

// The socket, the watcher and the run loop call the module from different goroutines; run with -race.
// (Found in S6d: the socket called Declare while the loop scanned, with nothing between them.)
func TestSW_ModuleIsSafeForConcurrentUse(t *testing.T) {
	f := newSWFx(t)
	now := time.UnixMilli(1804000000000)
	dir := t.TempDir()
	q := newQueue(t, dir, 1<<20)
	m := newSWModule(swModuleConfig{RobotID: "robot-01", BootID: "boot-1", ManifestPath: f.manifest, ReadbackDir: f.bin,
		StateDir: dir, StatusDir: dir, Queue: q, Now: func() time.Time { return now }})
	m.Start()
	done := make(chan struct{})
	calls := []func(int){
		func(i int) { m.Declare(swDecl{component: "cfg", phase: "before", actor: "a", reason: "r"}) },
		func(i int) { m.Scan(i%2 == 0) },
		func(i int) { m.Event(f.path("params.json"), int64(i)) },
		func(i int) { m.Heartbeat(); m.WriteStatus(); m.AfterDrain(); _ = m.GapOpen() },
		func(i int) { _ = m.WatchDirs() },
	}
	for _, c := range calls {
		go func(c func(int)) {
			for i := 0; i < 50; i++ {
				c(i)
			}
			done <- struct{}{}
		}(c)
	}
	for range calls {
		<-done
	}
}

// The directories to watch are the parents of every component path and of the manifest.
func TestSW_WatchDirs(t *testing.T) {
	f := newSWFx(t)
	now := time.UnixMilli(1804000000000)
	m, _ := watchModule(t, f, &now)
	got := map[string]bool{}
	for _, d := range m.WatchDirs() {
		got[d] = true
	}
	for _, want := range []string{f.path(""), f.path("cfg"), f.dir} {
		if !got[strings.TrimSuffix(want, "/")] {
			t.Fatalf("WatchDirs %v lacks %s", m.WatchDirs(), want)
		}
	}
	if len(got) != 3 {
		t.Fatalf("WatchDirs %v, want 3 directories", m.WatchDirs())
	}
}

// A change to the manifest seen by the watcher reloads it at once.
func TestSW_ManifestEventReloads(t *testing.T) {
	f := newSWFx(t)
	now := time.UnixMilli(1804000000000)
	m, q := watchModule(t, f, &now)
	n := q.Len()
	f.setManifest(t, f.manifestText("robot-01", "plc-main", false))
	m.Event(f.manifest, now.UnixMilli())
	retired := false
	for _, r := range newRecords(q, n) {
		if r["component_id"] == "params" && r["retired"] == true {
			retired = true
		}
	}
	if !retired {
		t.Fatalf("manifest event did not reload: %v", newRecords(q, n))
	}
}

// T-B7-6: a watch overflow is a gap (watch_overflow) and a full rescan follows at once.
func TestSW_B76_OverflowIsAGapAndARescan(t *testing.T) {
	f := newSWFx(t)
	now := time.UnixMilli(1804000000000)
	m, q := watchModule(t, f, &now)
	n := q.Len()
	f.write("params.json", `{"speed":2}`)
	m.Overflow()
	got := newRecords(q, n)
	if len(got) < 2 || got[0]["entry"] != "gap" || got[0]["gap"].(map[string]any)["reason"] != "watch_overflow" {
		t.Fatalf("overflow gap: %v", got)
	}
	found := false
	for _, r := range got[1:] {
		if r["component_id"] == "params" && r["change"] == "modified" {
			found = true
		}
	}
	if !found {
		t.Fatalf("the rescan after the overflow did not report the change: %v", got)
	}
}
