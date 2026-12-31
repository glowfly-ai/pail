// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// Regressions of the software_inventory module found on a real robot on 2026-12-21 (function LLD v3 §3.2, §3.3):
// a large file must not be read again while it is unchanged, nor hold up the start, the status files, the other
// components or the declaring tool; a finished declaration carries the value from before the work; the running
// version is read on every scan.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// largeFx is one large and one small component, read at rate bytes per second.
type largeFx struct {
	*swFx
	big, small string
}

func newLargeFx(t *testing.T, size int, rate int64) *largeFx {
	t.Helper()
	old := swReadBytesPerSec
	swReadBytesPerSec = rate
	t.Cleanup(func() { swReadBytesPerSec = old })
	f := &largeFx{swFx: newSWFx(t)}
	f.big, f.small = f.path("big.bin"), f.path("zones.yaml")
	f.fill(t, 'a', size)
	f.write("zones.yaml", "zone: 1")
	f.setManifest(t, "version: 2\nrobot_id: robot-01\nmachine_serial: m\ncomponents:\n"+
		"  - {id: big, kind: software, required: true, paths: [\""+f.big+"\"]}\n"+
		"  - {id: zones, kind: config, required: true, paths: [\""+f.small+"\"]}\n")
	return f
}

// fill replaces the large file the way an updater does: a new file renamed over the old one.
func (f *largeFx) fill(t *testing.T, b byte, size int) {
	t.Helper()
	tmp := f.path("big.bin") + ".new"
	if err := os.WriteFile(tmp, bytes.Repeat([]byte{b}, size), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, f.path("big.bin")); err != nil {
		t.Fatal(err)
	}
}

func (f *largeFx) module(t *testing.T) (*swModule, *swQueue, string) {
	t.Helper()
	dir := t.TempDir()
	q := newQueue(t, dir, 1<<20)
	m := newSWModule(swModuleConfig{RobotID: "robot-01", BootID: "boot-1", ManifestPath: f.manifest, ReadbackDir: f.bin,
		StateDir: dir, StatusDir: dir, Queue: q})
	return m, q, dir
}

func observed(q *swQueue, from int, id string) []map[string]any {
	var out []map[string]any
	for _, r := range newRecords(q, from) {
		if r["entry"] == "observation" && r["component_id"] == id {
			out = append(out, r)
		}
	}
	return out
}

// T-AG1: a periodic scan reads only what changed (size, time, inode); a full scan reads everything.
func TestLarge_UnchangedFileIsNotReadAgain(t *testing.T) {
	f := newLargeFx(t, 1<<20, 2<<20) // one read takes about 500 ms
	m, q, _ := f.module(t)
	time.Sleep(2200 * time.Millisecond) // a file written this recently could still change within its time stamp
	m.Start()
	took := func(full bool) time.Duration { s := time.Now(); m.Scan(full); return time.Since(s) }
	if d := took(false); d > 250*time.Millisecond {
		t.Fatalf("a periodic scan of unchanged files took %v: the large file was read again", d)
	}
	if d := took(true); d < 400*time.Millisecond {
		t.Fatalf("a full scan took %v: it must read every file", d)
	}
	from := q.Len()
	f.fill(t, 'b', 1<<20) // same size, other bytes
	m.Scan(false)
	if got := observed(q, from, "big"); len(got) != 1 || got[0]["change"] != "modified" {
		t.Fatalf("a change of the same size: %v", got)
	}
	// written again within the resolution of a time stamp: a fresh file is never trusted unread
	if _, ok := m.inv.files[f.big]; ok {
		t.Fatal("a file written a moment ago is trusted without reading it")
	}
	from = q.Len()
	f.write("zones.yaml", "zone: 2")
	m.Scan(false)
	f.write("zones.yaml", "zone: 3")
	m.Scan(false)
	if got := observed(q, from, "zones"); len(got) != 2 {
		t.Fatalf("two quick changes: %v", got)
	}
}

// T-AG2: while a large file is being read, the status files stay fresh.
func TestLarge_StatusIsWrittenDuringALongRead(t *testing.T) {
	f := newLargeFx(t, 2<<20, 1<<20)
	m, _, dir := f.module(t)
	done := make(chan struct{})
	go func() { defer close(done); m.Start() }()
	time.Sleep(300 * time.Millisecond)
	s := time.Now()
	m.WriteStatus()
	if d := time.Since(s); d > 300*time.Millisecond {
		t.Fatalf("the status file waited %v for the read", d)
	}
	select {
	case <-done:
		t.Fatal("the read was over before the check: the test proves nothing")
	default:
	}
	if readStatus(t, dir) == nil {
		t.Fatal("no status")
	}
	<-done
}

// T-AG3: work declared, file changed and measured before the tool says it is done: the closing record names the
// value from before the work. A declaration without a change is no change.
func TestLarge_FinishedWorkCarriesTheValueBeforeIt(t *testing.T) {
	s := newSockFx(t, os.Getgid())
	before := sha([]byte(`{"speed":1}`))
	s.send(t, `{"op":"declare","component_id":"params","phase":"before","actor":"svc-07","reason":"work order 1234"}`)
	s.write("params.json", `{"speed":2}`)
	s.m.Scan(false)
	if r := s.last(t); layer(r, "declare", "phase") != "pending" || layer(r, "deployed", "prev_sha256") != before {
		t.Fatalf("during the work: %v", r)
	}
	s.send(t, `{"op":"declare","component_id":"params","phase":"after","actor":"svc-07","reason":"work order 1234"}`)
	r := s.last(t)
	if layer(r, "declare", "phase") != "after" || r["change"] != "modified" || layer(r, "deployed", "prev_sha256") != before ||
		layer(r, "deployed", "sha256") != sha([]byte(`{"speed":2}`)) {
		t.Fatalf("after the work: %v", r)
	}
	s.send(t, `{"op":"declare","component_id":"params","phase":"after","actor":"svc-07","reason":"checked only"}`)
	if r := s.last(t); r["change"] != "none" || layer(r, "declare", "reason") != "checked only" {
		t.Fatalf("a declaration without a change: %v", r)
	}
}

// T-AG4: the controller starts the new version after the file changed: the next scan reports it once.
func TestLarge_RunningVersionIsReadOnEveryScan(t *testing.T) {
	f := newSWFx(t)
	old := sha(bytes.Repeat([]byte("A"), 1<<20))
	f.readback["safety_plc_fw"] = swRunning{State: "reported", Version: "3.2.1", SHA256: old}
	f.start(t)
	f.take()
	f.write("fw.bin", "new firmware")
	f.inv.Scan(false)
	if r := byID(t, f.take(), "safety_plc_fw"); layer(r, "running", "state") != "mismatch" {
		t.Fatalf("installed but not running yet: %v", r)
	}
	f.readback["safety_plc_fw"] = swRunning{State: "reported", Version: "3.2.2", SHA256: sha([]byte("new firmware"))}
	f.inv.Scan(false)
	got := f.take()
	if len(got) != 1 {
		t.Fatalf("one record for the new running version, got %v", got)
	}
	r := byID(t, got, "safety_plc_fw")
	if r["change"] != "none" || layer(r, "running", "state") != "confirmed" || layer(r, "running", "version") != "3.2.2" {
		t.Fatalf("the new version runs: %v", r)
	}
	f.inv.Scan(false)
	if got := f.take(); len(got) != 0 {
		t.Fatalf("nothing changed since: %v", got)
	}
}

// T-AG5: the agent does not wait for the first measurement of a large file.
func TestLarge_StartDoesNotWait(t *testing.T) {
	f := newLargeFx(t, 2<<20, 1<<20)
	iss := &fakeSWIssuer{}
	ctx, cancel := context.WithCancel(context.Background())
	s := time.Now()
	r := startSoftwareInventory(ctx, swRunConfig{RobotID: "robot-01", ManifestPath: f.manifest, ReadbackDir: f.bin,
		StateDir: t.TempDir(), DrainEvery: 20 * time.Millisecond, IntervalOverride: time.Hour, Client: iss})
	d := time.Since(s)
	defer func() { cancel(); r.Wait() }()
	if d > 500*time.Millisecond {
		t.Fatalf("the start waited %v for the first measurement", d)
	}
	swWaitFor(t, "module, manifest and both components", func() bool { return iss.count() >= 4 })
}

// T-AG6: the tool that declares the end of the work gets its answer, however long the file takes.
func TestLarge_TheToolIsAnsweredAfterALongRead(t *testing.T) {
	f := newLargeFx(t, 6<<20, 64<<20)
	m, q, _ := f.module(t)
	m.Start()
	d, err := os.MkdirTemp("/tmp", "swlarge")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(d)
	srv, err := startSWSocket(filepath.Join(d, "s.sock"), os.Getgid(), m)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	f.fill(t, 'b', 6<<20)
	swReadBytesPerSec = 1 << 20 // about 6 s, longer than the socket's 5 s limit for a request
	c, err := net.Dial("unix", filepath.Join(d, "s.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintln(c, `{"op":"declare","component_id":"big","phase":"after","actor":"svc-07","reason":"w"}`)
	_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
	line, err := bufio.NewReader(c).ReadBytes('\n')
	var a map[string]any
	if err != nil || json.Unmarshal(line, &a) != nil || a["ok"] != true {
		t.Fatalf("answer %q, %v", line, err)
	}
	if got := observed(q, 0, "big"); len(got) != 2 || got[1]["change"] != "modified" {
		t.Fatalf("%v", got)
	}
}

// T-AG7: a file replaced and declared while a scan still reads the old one: the old value is not recorded after the
// new one.
func TestLarge_AnOverlappedReadIsNotRecorded(t *testing.T) {
	f := newLargeFx(t, 1<<20, 64<<20)
	m, q, _ := f.module(t)
	m.Start()
	from := q.Len()
	swReadBytesPerSec = 1 << 20
	done := make(chan struct{})
	go func() { defer close(done); m.Scan(true) }()
	time.Sleep(200 * time.Millisecond)
	f.fill(t, 'b', 1000)
	if _, ok := m.Declare(swDecl{component: "big", phase: "after", actor: "svc-07", reason: "w"}); !ok {
		t.Fatal("refused")
	}
	<-done
	got := observed(q, from, "big")
	if len(got) != 1 || layer(got[0], "deployed", "sha256") != sha(bytes.Repeat([]byte{'b'}, 1000)) {
		t.Fatalf("one change to the new bytes, got %v", got)
	}
}

// T-AG6: a declaration for a small component does not wait for a large file another scan is reading.
func TestLarge_ADeclarationGoesBetweenThePieces(t *testing.T) {
	f := newLargeFx(t, 2<<20, 64<<20)
	m, q, _ := f.module(t)
	m.Start()
	swReadBytesPerSec = 1 << 20 // the scan takes about 2 s
	done := make(chan struct{})
	go func() { defer close(done); m.Scan(true) }()
	time.Sleep(200 * time.Millisecond)
	f.write("zones.yaml", "zone: 2")
	s := time.Now()
	if _, ok := m.Declare(swDecl{component: "zones", phase: "after", actor: "svc-07", reason: "w"}); !ok {
		t.Fatal("refused")
	}
	if d := time.Since(s); d > 900*time.Millisecond {
		t.Fatalf("the declaration waited %v", d)
	}
	<-done
	if got := observed(q, 0, "zones"); len(got) != 2 || layer(got[1], "declare", "actor") != "svc-07" {
		t.Fatalf("%v", got)
	}
}
