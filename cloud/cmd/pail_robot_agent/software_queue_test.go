// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// 1.1.9 supplement slice S6b (function LLD v3 §3.6, §3.9, v3 A; test LLD T-B4, T-B7-3/4/5/7, T-B9 agent side):
// the module's own report queue (a file, fsync, capped), the reporter that sends it to the issuer in seq order,
// the gap records (agent_down, queue_full), the heartbeat and the robot-local status file.
package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"

	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
)

// fakeSWIssuer records every request and answers by a script.
type fakeSWIssuer struct {
	mu     sync.Mutex
	reqs   []*tokenpb.ReportSoftwareRequest
	answer func(req *tokenpb.ReportSoftwareRequest) (*tokenpb.ReportSoftwareResponse, error)
	stored map[string][]uint64 // boot -> seqs recorded
	bodies [][]byte            // every observation recorded (default answer)
}

func (f *fakeSWIssuer) ReportSoftware(_ context.Context, req *tokenpb.ReportSoftwareRequest, _ ...grpc.CallOption) (*tokenpb.ReportSoftwareResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, req)
	if f.stored == nil {
		f.stored = map[string][]uint64{}
	}
	if f.answer != nil {
		return f.answer(req)
	}
	var last uint64
	for _, b := range req.ObservationsJson {
		var o struct{ Seq uint64 }
		_ = json.Unmarshal(b, &o)
		f.stored[req.BootId] = append(f.stored[req.BootId], o.Seq)
		f.bodies = append(f.bodies, b)
		last = o.Seq
	}
	return &tokenpb.ReportSoftwareResponse{Status: "OK", RecordedThroughSeq: last}, nil
}

func obsBytes(boot string, seq int) []byte {
	b, _ := json.Marshal(map[string]any{"v": 1, "entry": "observation", "robot_id": "robot-01", "boot_id": boot, "seq": seq, "measured_at_ms": 1804000000000 + seq})
	return b
}

func newQueue(t *testing.T, dir string, capBytes int) *swQueue {
	t.Helper()
	q, err := openSWQueue(filepath.Join(dir, "software_queue"), capBytes)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

// T-B7-4: what was not yet recorded survives a process death and is sent by the next start, as it was.
func TestSQ_B74_QueueSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	q := newQueue(t, dir, 1<<20)
	for i := 1; i <= 5; i++ {
		if err := q.Push(obsBytes("boot-1", i)); err != nil {
			t.Fatal(err)
		}
	}
	// no Close: the process dies
	q2 := newQueue(t, dir, 1<<20)
	iss := &fakeSWIssuer{}
	if err := swDrain(context.Background(), iss, "robot-01", q2); err != nil {
		t.Fatal(err)
	}
	if got := iss.stored["boot-1"]; len(got) != 5 || got[0] != 1 || got[4] != 5 {
		t.Fatalf("resent after restart: %v", got)
	}
	if q2.Len() != 0 {
		t.Fatalf("drained queue still holds %d", q2.Len())
	}
	// T-B4: the bytes reach the issuer as measured (measured_at_ms untouched)
	if string(iss.reqs[0].ObservationsJson[0]) != string(obsBytes("boot-1", 1)) {
		t.Fatalf("bytes changed on the way: %s", iss.reqs[0].ObservationsJson[0])
	}
}

// T-B9 agent side: batches of at most 64, one boot per request, in seq order; PARTIAL keeps the rest.
func TestSQ_B9_BatchesAndPartial(t *testing.T) {
	dir := t.TempDir()
	q := newQueue(t, dir, 1<<22)
	for i := 1; i <= 70; i++ {
		_ = q.Push(obsBytes("boot-1", i))
	}
	for i := 1; i <= 3; i++ {
		_ = q.Push(obsBytes("boot-2", i))
	}
	calls := 0
	iss := &fakeSWIssuer{}
	iss.answer = func(req *tokenpb.ReportSoftwareRequest) (*tokenpb.ReportSoftwareResponse, error) {
		calls++
		if len(req.ObservationsJson) > 64 {
			t.Fatalf("batch of %d", len(req.ObservationsJson))
		}
		var first struct{ Seq uint64 }
		_ = json.Unmarshal(req.ObservationsJson[0], &first)
		if calls == 1 { // the issuer stops at seq 32
			return &tokenpb.ReportSoftwareResponse{Status: "PARTIAL", RecordedThroughSeq: 32}, nil
		}
		var last struct{ Seq uint64 }
		_ = json.Unmarshal(req.ObservationsJson[len(req.ObservationsJson)-1], &last)
		for _, b := range req.ObservationsJson {
			var o struct {
				BootID string `json:"boot_id"`
			}
			_ = json.Unmarshal(b, &o)
			if o.BootID != req.BootId {
				t.Fatalf("mixed boots in one request")
			}
		}
		iss.stored[req.BootId] = append(iss.stored[req.BootId], first.Seq, last.Seq)
		return &tokenpb.ReportSoftwareResponse{Status: "OK", RecordedThroughSeq: last.Seq}, nil
	}
	for i := 0; i < 5 && q.Len() > 0; i++ {
		_ = swDrain(context.Background(), iss, "robot-01", q)
	}
	if q.Len() != 0 {
		t.Fatalf("left %d", q.Len())
	}
	if got := iss.stored["boot-1"]; len(got) < 2 || got[0] != 33 {
		t.Fatalf("after PARTIAL through 32 the next request starts at 33: %v", got)
	}
	if got := iss.stored["boot-2"]; len(got) != 2 || got[0] != 1 || got[1] != 3 {
		t.Fatalf("boot-2: %v", got)
	}
}

// An unreachable issuer keeps everything.
func TestSQ_ErrorKeepsTheQueue(t *testing.T) {
	q := newQueue(t, t.TempDir(), 1<<20)
	_ = q.Push(obsBytes("boot-1", 1))
	iss := &fakeSWIssuer{answer: func(*tokenpb.ReportSoftwareRequest) (*tokenpb.ReportSoftwareResponse, error) {
		return nil, context.DeadlineExceeded
	}}
	if err := swDrain(context.Background(), iss, "robot-01", q); err == nil || q.Len() != 1 {
		t.Fatalf("err=%v len=%d", err, q.Len())
	}
	iss.answer = func(*tokenpb.ReportSoftwareRequest) (*tokenpb.ReportSoftwareResponse, error) {
		return &tokenpb.ReportSoftwareResponse{Status: "ERROR"}, nil
	}
	if err := swDrain(context.Background(), iss, "robot-01", q); err == nil || q.Len() != 1 {
		t.Fatalf("ERROR status: err=%v len=%d", err, q.Len())
	}
	// an ERROR answer is not trusted even when it names a recorded seq
	iss.answer = func(*tokenpb.ReportSoftwareRequest) (*tokenpb.ReportSoftwareResponse, error) {
		return &tokenpb.ReportSoftwareResponse{Status: "ERROR", RecordedThroughSeq: 1}, nil
	}
	if err := swDrain(context.Background(), iss, "robot-01", q); err == nil || q.Len() != 1 {
		t.Fatalf("ERROR with a seq: err=%v len=%d", err, q.Len())
	}
	// OK that records nothing is no progress: an error, not an endless loop
	iss.answer = func(*tokenpb.ReportSoftwareRequest) (*tokenpb.ReportSoftwareResponse, error) {
		return &tokenpb.ReportSoftwareResponse{Status: "OK", RecordedThroughSeq: 0}, nil
	}
	done := make(chan error, 1)
	go func() { done <- swDrain(context.Background(), iss, "robot-01", q) }()
	select {
	case err := <-done:
		if err == nil || q.Len() != 1 {
			t.Fatalf("OK without progress: err=%v len=%d", err, q.Len())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("OK without progress loops forever")
	}
}

func gapsIn(t *testing.T, q *swQueue) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, b := range q.All() {
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		if m["entry"] == "gap" {
			out = append(out, m["gap"].(map[string]any))
		}
	}
	return out
}

// T-B7-5 and T-B7-7: a full queue stops measuring and opens a queue_full gap (the status file says so); when
// the queue drains, the gap closes and a full rescan is asked for.
func TestSQ_B75_QueueFullGap(t *testing.T) {
	f := newSWFx(t)
	dir := t.TempDir()
	q := newQueue(t, dir, 2048)
	now := time.UnixMilli(1804000000000)
	m := newSWModule(swModuleConfig{RobotID: "robot-01", BootID: "boot-1", ManifestPath: f.manifest, ReadbackDir: f.bin,
		StateDir: dir, StatusDir: dir, Queue: q, Now: func() time.Time { return now }})
	m.Start()
	for i := 0; i < 40 && !m.GapOpen(); i++ {
		f.write("fw.bin", "x"+string(rune('a'+i%26))+time.Duration(i).String())
		m.Scan(false)
	}
	if !m.GapOpen() {
		t.Fatal("the queue never filled")
	}
	st := readStatus(t, dir)
	if st["gap_open"] != true || st["pending_evidence"].(float64) <= 0 {
		t.Fatalf("status file: %v", st)
	}
	open := gapsIn(t, q)
	if len(open) != 1 || open[0]["reason"] != "queue_full" || open[0]["end_ms"].(float64) != 0 {
		t.Fatalf("open gap: %v", open)
	}
	n := q.Len()
	measuredBefore := m.inv.measured["safety_plc_fw"]
	now = now.Add(time.Second)
	f.write("fw.bin", "while full")
	m.Scan(false)
	if q.Len() != n || m.inv.measured["safety_plc_fw"] != measuredBefore {
		t.Fatal("measurement must stop while the queue is full")
	}
	now = now.Add(time.Minute)
	iss := &fakeSWIssuer{}
	_ = swDrain(context.Background(), iss, "robot-01", q)
	m.AfterDrain()
	if m.GapOpen() {
		t.Fatal("drained queue: gap must close")
	}
	closed := gapsIn(t, q)
	if len(closed) != 1 || closed[0]["reason"] != "queue_full" || closed[0]["end_ms"].(float64) == 0 {
		t.Fatalf("closing gap: %v", closed)
	}
	if !m.FullRescanPending() {
		t.Fatal("a closed queue_full gap asks for a full rescan")
	}
	// after the drain and the rescan, every component's current hash has reached the issuer: nothing a
	// full queue refused is lost
	m.Scan(true)
	_ = swDrain(context.Background(), iss, "robot-01", q)
	reported := map[string]bool{}
	for _, b := range iss.bodies {
		var o map[string]any
		_ = json.Unmarshal(b, &o)
		if d, ok := o["deployed"].(map[string]any); ok {
			reported[o["component_id"].(string)+"="+d["sha256"].(string)] = true
		}
	}
	for id, path := range map[string]string{"safety_plc_fw": f.path("fw.bin"), "params": f.path("params.json")} {
		b, _ := os.ReadFile(path)
		if !reported[id+"="+sha(b)] {
			t.Fatalf("%s: current state never reported (%v)", id, reported)
		}
	}
}

// T-B7-3: the agent was down for ten minutes; the next start opens and closes an agent_down gap from the last
// alive time to the start.
func TestSQ_B73_AgentDownGap(t *testing.T) {
	f := newSWFx(t)
	dir := t.TempDir()
	t0 := time.UnixMilli(1804000000000)
	q := newQueue(t, dir, 1<<20)
	m := newSWModule(swModuleConfig{RobotID: "robot-01", BootID: "boot-1", ManifestPath: f.manifest, ReadbackDir: f.bin,
		StateDir: dir, StatusDir: dir, Queue: q, Now: func() time.Time { return t0 }})
	m.Start()
	m.Alive()
	t1 := t0.Add(10 * time.Minute)
	q2 := newQueue(t, dir, 1<<20)
	m2 := newSWModule(swModuleConfig{RobotID: "robot-01", BootID: "boot-2", ManifestPath: f.manifest, ReadbackDir: f.bin,
		StateDir: dir, StatusDir: dir, Queue: q2, Now: func() time.Time { return t1 }})
	m2.Start()
	var down []map[string]any
	for _, g := range gapsIn(t, q2) {
		if g["reason"] == "agent_down" {
			down = append(down, g)
		}
	}
	if len(down) != 1 || int64(down[0]["start_ms"].(float64)) != t0.UnixMilli() || int64(down[0]["end_ms"].(float64)) != t1.UnixMilli() {
		t.Fatalf("agent_down gap: %v", down)
	}
}

// Heartbeat: one record with every component's last measurement time, the queue length and pending evidence.
func TestSQ_Heartbeat(t *testing.T) {
	f := newSWFx(t)
	dir := t.TempDir()
	q := newQueue(t, dir, 1<<20)
	now := time.UnixMilli(1804000000000)
	m := newSWModule(swModuleConfig{RobotID: "robot-01", BootID: "boot-1", ManifestPath: f.manifest, ReadbackDir: f.bin,
		StateDir: dir, StatusDir: dir, Queue: q, Now: func() time.Time { return now }})
	m.Start()
	m.Heartbeat()
	all := q.All()
	var hb map[string]any
	_ = json.Unmarshal(all[len(all)-1], &hb)
	h, _ := hb["heartbeat"].(map[string]any)
	if hb["entry"] != "heartbeat" || h == nil || len(h["last_measured"].([]any)) != 4 || h["queue_len"].(float64) <= 0 {
		t.Fatalf("heartbeat: %v", hb)
	}
}

func readStatus(t *testing.T, dir string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "software_status.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}
