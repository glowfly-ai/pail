// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

//go:build linux

// 1.1.9 supplement slice S6d on Linux (test LLD T-B7-1 with real inotify): the kernel's events reach the
// module, so a short A→B→A change leaves modified then restored; the run loop is wired to the watcher.
package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func pump(t *testing.T, w *swWatcher, m *swModule, want int, q *swQueue, from int) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for q.Len()-from < want {
		select {
		case ev := <-w.Events():
			if ev.Overflow {
				m.Overflow()
			} else {
				m.Event(ev.Path, ev.AtMs)
			}
		case <-deadline:
			t.Fatalf("waited for %d records, have %d: %v", want, q.Len()-from, newRecords(q, from))
		}
	}
}

func TestSWLinux_B71_RealInotify(t *testing.T) {
	f := newSWFx(t)
	now := time.Now()
	m, q := watchModule(t, f, &now)
	w, err := startSWWatcher()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	w.Set(m.WatchDirs())
	n := q.Len()
	f.write("fw.bin", "B")
	pump(t, w, m, 1, q, n)
	f.write("fw.bin", strings.Repeat("A", 1<<20))
	pump(t, w, m, 2, q, n)
	got := newRecords(q, n)
	if got[0]["change"] != "modified" || got[1]["change"] != "restored" {
		t.Fatalf("records: %v", got)
	}
	// an atomic replace (write elsewhere, rename over) is seen too
	tmp := f.path("params.json.new")
	_ = os.WriteFile(tmp, []byte(`{"speed":9}`), 0o644)
	_ = os.Rename(tmp, f.path("params.json"))
	pump(t, w, m, 3, q, n)
	if r := newRecords(q, n)[2]; r["component_id"] != "params" || r["change"] != "modified" {
		t.Fatalf("rename: %v", r)
	}
	// removal
	_ = os.Remove(f.path("params.json"))
	pump(t, w, m, 4, q, n)
	if r := newRecords(q, n)[3]; r["component_id"] != "params" || r["change"] != "removed" {
		t.Fatalf("remove: %v", r)
	}
}

// Set follows the manifest: a directory no longer needed is dropped, a new one is added.
func TestSWLinux_SetFollowsDirs(t *testing.T) {
	w, err := startSWWatcher()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	a, b := t.TempDir(), t.TempDir()
	w.Set([]string{a})
	w.Set([]string{b})
	_ = os.WriteFile(filepath.Join(a, "x"), []byte("1"), 0o644)
	_ = os.WriteFile(filepath.Join(b, "y"), []byte("1"), 0o644)
	select {
	case ev := <-w.Events():
		if ev.Path != filepath.Join(b, "y") {
			t.Fatalf("event from a dropped directory: %v", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no event from the watched directory")
	}
}

// The run loop measures on a watch event without waiting for its interval.
func TestSWLinux_RunUsesTheWatcher(t *testing.T) {
	f := newSWFx(t)
	iss := &fakeSWIssuer{}
	ctx, cancel := context.WithCancel(context.Background())
	r := startSoftwareInventory(ctx, swRunConfig{RobotID: "robot-01", ManifestPath: f.manifest, ReadbackDir: f.bin,
		StateDir: t.TempDir(), DrainEvery: 20 * time.Millisecond, IntervalOverride: time.Hour, Client: iss})
	defer func() { cancel(); r.Wait() }()
	swWaitFor(t, "the initial records", func() bool { return iss.count() >= 5 })
	time.Sleep(100 * time.Millisecond)
	f.write("params.json", `{"speed":7}`)
	swWaitFor(t, "the change through the watcher", func() bool {
		for _, e := range iss.entries() {
			if e["component_id"] == "params" && e["change"] == "modified" {
				return e["observed_change_at_ms"] != nil
			}
		}
		return false
	})
}

// T-AG2 (run side): a small change made while a large file is read is recorded before the large file is done.
func TestSWLinux_SmallChangeDuringALongRead(t *testing.T) {
	f := newLargeFx(t, 4<<20, 64<<20)
	iss := &fakeSWIssuer{}
	ctx, cancel := context.WithCancel(context.Background())
	r := startSoftwareInventory(ctx, swRunConfig{RobotID: "robot-01", ManifestPath: f.manifest, ReadbackDir: f.bin,
		StateDir: t.TempDir(), DrainEvery: 20 * time.Millisecond, IntervalOverride: time.Hour, Client: iss,
		ReadBytesPerSec: 1 << 20}) // the large file takes about 4 s
	defer func() { cancel(); r.Wait() }()
	find := func(id, change string) bool {
		for _, e := range iss.entries() {
			if e["component_id"] == id && e["change"] == change {
				return true
			}
		}
		return false
	}
	swWaitFor(t, "the large file's first record", func() bool { return find("zones", "initial") && find("big", "initial") })
	f.fill(t, 'b', 4<<20)
	time.Sleep(300 * time.Millisecond)
	f.write("zones.yaml", "zone: 2")
	s := time.Now()
	swWaitFor(t, "the small change", func() bool { return find("zones", "modified") })
	if d := time.Since(s); d > 1500*time.Millisecond || find("big", "modified") {
		t.Fatalf("the small change waited %v (large file done: %t)", d, find("big", "modified"))
	}
	swWaitFor(t, "the large change", func() bool { return find("big", "modified") })
}

// T-AG8: one touch or one rewrite of a large file is one read of it, counted by the kernel, although it raises several
// events and periodic scans follow.
func TestSWLinux_OneChangeIsOneReadOfALargeFile(t *testing.T) {
	const size = 20 << 20
	f := newLargeFx(t, size, 64<<20)
	iss := &fakeSWIssuer{}
	ctx, cancel := context.WithCancel(context.Background())
	r := startSoftwareInventory(ctx, swRunConfig{RobotID: "robot-01", ManifestPath: f.manifest, ReadbackDir: f.bin,
		StateDir: t.TempDir(), DrainEvery: 100 * time.Millisecond, IntervalOverride: time.Second, Client: iss})
	defer func() { cancel(); r.Wait() }()
	read := func() int64 {
		b, err := os.ReadFile("/proc/self/io")
		if err != nil {
			t.Skip("no /proc/self/io")
		}
		var n int64
		if _, err := fmt.Sscanf(string(b), "rchar: %d", &n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	time.Sleep(6 * time.Second) // the first measurement and what follows it
	for name, change := range map[string]func(){
		"touch": func() {
			h, err := os.OpenFile(f.big, os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			_ = os.Chtimes(f.big, now, now)
			h.Close()
		},
		"rewrite": func() {
			if err := os.WriteFile(f.big, bytes.Repeat([]byte{'c'}, size), 0o644); err != nil {
				t.Fatal(err)
			}
		},
	} {
		before := read()
		change()
		time.Sleep(6 * time.Second)
		if n := read() - before; n < size || n > size*3/2 {
			t.Errorf("%s: %d bytes read for a file of %d", name, n, size)
		}
	}
	n := 0
	for _, e := range iss.entries() {
		if e["component_id"] == "big" && e["change"] == "modified" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d changes recorded, want the rewrite only", n)
	}
}
