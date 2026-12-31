// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-U6, U7, U8 (0.2.11 delivery queues, slice S7; section 5 of the detailed functional design of the delivery
// queues). An observation the Issuer answers REFUSED for — it can never be written — is kept on the robot with its
// number and hash (software_refused.jsonl, next to the queue file, at most 1 MiB), and the queue sends a gap record
// with the same number in its place: reason "refused". An observation over 16384 bytes (compact JSON, the Issuer's
// limit) never enters the queue: reason "oversize". If the agent's own "refused" gap record is refused again, it is
// kept and removed without a replacement. The queue never stops on such a record.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
)

// dqRefusedLine is one line of software_refused.jsonl.
type dqRefusedLine struct {
	AtMs   int64  `json:"at_ms"`
	BootID string `json:"boot_id"`
	Seq    uint64 `json:"seq"`
	SHA256 string `json:"sha256"`
	Reason string `json:"reason"`
	Record string `json:"record"`
}

func dqRefusedLines(t *testing.T, path string) []dqRefusedLine {
	t.Helper()
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []dqRefusedLine
	for _, l := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
		var x dqRefusedLine
		if err := json.Unmarshal(l, &x); err != nil {
			t.Fatalf("software_refused.jsonl line %q: %v", l, err)
		}
		out = append(out, x)
	}
	return out
}

// dqCaptureLog collects what the agent logs during the test.
func dqCaptureLog(t *testing.T) func() string {
	var mu sync.Mutex
	var b bytes.Buffer
	log.SetOutput(writerFunc(func(p []byte) (int, error) { mu.Lock(); defer mu.Unlock(); return b.Write(p) }))
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return func() string { mu.Lock(); defer mu.Unlock(); return b.String() }
}

// dqRefusingIssuer refuses, once each, the observations whose seq is in refuse (the batch is written up to the one
// before, as the Issuer does), and records everything else.
func dqRefusingIssuer(refuse map[uint64]bool) *fakeSWIssuer {
	f := &fakeSWIssuer{}
	f.answer = func(req *tokenpb.ReportSoftwareRequest) (*tokenpb.ReportSoftwareResponse, error) {
		resp := &tokenpb.ReportSoftwareResponse{Status: "OK"}
		for _, b := range req.ObservationsJson {
			var o struct{ Seq uint64 }
			_ = json.Unmarshal(b, &o)
			if refuse[o.Seq] {
				delete(refuse, o.Seq)
				resp.Status = "REFUSED"
				return resp, nil
			}
			f.stored[req.BootId] = append(f.stored[req.BootId], o.Seq)
			f.bodies = append(f.bodies, b)
			resp.RecordedThroughSeq = o.Seq
		}
		return resp, nil
	}
	return f
}

func dqSHA(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// dqGapOf says whether body is a gap record with this seq and reason.
func dqGapOf(body []byte, seq uint64, reason string) bool {
	var g struct {
		Entry string `json:"entry"`
		Seq   uint64 `json:"seq"`
		Gap   struct {
			Reason string `json:"reason"`
		} `json:"gap"`
	}
	return json.Unmarshal(body, &g) == nil && g.Entry == "gap" && g.Seq == seq && g.Gap.Reason == reason
}

func TestDQU6_RefusedObservationIsKeptAndReplaced(t *testing.T) {
	agentGap := func(seq int) []byte {
		b, _ := json.Marshal(map[string]any{"v": 1, "entry": "gap", "robot_id": "robot-01", "boot_id": "boot-1", "seq": seq,
			"measured_at_ms": 1804000000000, "gap": map[string]any{"start_ms": 1804000000000, "end_ms": 1804000000000, "reason": "refused", "components": []any{}}})
		return b
	}
	cases := []struct {
		name    string
		records [][]byte
		refuse  []uint64
		sent    []uint64 // seqs the Issuer records, in order
		gapAt   uint64   // the seq sent as a "refused" gap record; 0: none
	}{
		{"the first of the batch", [][]byte{obsBytes("boot-1", 1), obsBytes("boot-1", 2), obsBytes("boot-1", 3)}, []uint64{1}, []uint64{1, 2, 3}, 1},
		{"one in the middle", [][]byte{obsBytes("boot-1", 1), obsBytes("boot-1", 2), obsBytes("boot-1", 3)}, []uint64{2}, []uint64{1, 2, 3}, 2},
		{"the agent's own refused gap refused again", [][]byte{agentGap(1), obsBytes("boot-1", 2)}, []uint64{1}, []uint64{2}, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			logs := dqCaptureLog(t)
			dir := t.TempDir()
			q := newQueue(t, dir, 1<<20)
			for _, r := range c.records {
				if err := q.Push(r); err != nil {
					t.Fatal(err)
				}
			}
			refuse := map[uint64]bool{}
			for _, s := range c.refuse {
				refuse[s] = true
			}
			iss := dqRefusingIssuer(refuse)
			for i := 0; i < 5 && q.Len() > 0; i++ {
				_ = swDrain(context.Background(), iss, "robot-01", q)
			}
			if q.Len() != 0 {
				t.Fatalf("the queue stopped: %d left", q.Len())
			}
			if got := iss.stored["boot-1"]; jsonOf(got) != jsonOf(c.sent) {
				t.Fatalf("recorded seqs %v, want %v", got, c.sent)
			}
			for i, s := range iss.stored["boot-1"] {
				isGap := dqGapOf(iss.bodies[i], s, "refused")
				if (s == c.gapAt) != isGap {
					t.Errorf("seq %d recorded as a refused gap: %v, want %v (%s)", s, isGap, s == c.gapAt, iss.bodies[i])
				}
			}
			lines := dqRefusedLines(t, filepath.Join(dir, "software_refused.jsonl"))
			if len(lines) != 1 {
				t.Fatalf("software_refused.jsonl lines: %d, want 1", len(lines))
			}
			orig := c.records[c.refuse[0]-1]
			if l := lines[0]; l.Seq != c.refuse[0] || l.BootID != "boot-1" || l.Reason != "refused" || l.Record != string(orig) || l.SHA256 != dqSHA(orig) || l.AtMs <= 0 {
				t.Errorf("kept line %+v; want seq %d, boot-1, refused, the bytes and their hash", l, c.refuse[0])
			}
			if n := strings.Count(logs(), "refused by the Issuer (sha256 "+dqSHA(orig)+")"); n != 1 {
				t.Errorf("log lines naming the refused observation and its hash: %d, want 1\n%s", n, logs())
			}
		})
	}
}

func jsonOf(v any) string { b, _ := json.Marshal(v); return string(b) }

// dqSizedObservation is an observation of seq whose compact JSON is exactly n bytes.
func dqSizedObservation(t *testing.T, seq, n int) []byte {
	t.Helper()
	m := map[string]any{"v": 1, "entry": "observation", "robot_id": "robot-01", "boot_id": "boot-1", "seq": seq,
		"measured_at_ms": 1804000000000 + seq, "component_id": "c", "note": ""}
	base, _ := json.Marshal(m)
	if n < len(base) {
		t.Fatalf("cannot make %d bytes", n)
	}
	m["note"] = strings.Repeat("x", n-len(base))
	b, _ := json.Marshal(m)
	var c bytes.Buffer
	if err := json.Compact(&c, b); err != nil || c.Len() != n {
		t.Fatalf("made %d bytes, want %d", c.Len(), n)
	}
	return b
}

func TestDQU7_OversizeObservationNeverEntersTheQueue(t *testing.T) {
	logs := dqCaptureLog(t)
	dir := t.TempDir()
	q := newQueue(t, dir, 1<<20)
	m := newSWModule(swModuleConfig{RobotID: "robot-01", BootID: "boot-1", StateDir: dir, Queue: q,
		Now: func() time.Time { return time.UnixMilli(1804000001000) }})
	atLimit, over := dqSizedObservation(t, 1, 16384), dqSizedObservation(t, 2, 16385)
	m.mu.Lock()
	m.push(atLimit)
	m.push(over)
	m.mu.Unlock()
	recs := q.All()
	if len(recs) != 2 || !bytes.Equal(recs[0], atLimit) {
		t.Fatalf("queue: %d records; the first must be the 16384-byte observation as it was", len(recs))
	}
	if !dqGapOf(recs[1], 2, "oversize") {
		t.Fatalf("in place of the 16385-byte observation: %s", recs[1])
	}
	lines := dqRefusedLines(t, filepath.Join(dir, "software_refused.jsonl"))
	if len(lines) != 1 || lines[0].Seq != 2 || lines[0].Reason != "oversize" || lines[0].Record != string(over) || lines[0].SHA256 != dqSHA(over) {
		t.Fatalf("kept lines %+v", lines)
	}
	if !strings.Contains(logs(), "observation seq=2 of boot boot-1 is over 16384 bytes (sha256 "+dqSHA(over)+")") {
		t.Errorf("no log line for the oversize observation:\n%s", logs())
	}
}

func TestDQU8_KeptFileIsBounded(t *testing.T) {
	logs := dqCaptureLog(t)
	dir := t.TempDir()
	kept := filepath.Join(dir, "software_refused.jsonl")
	if err := os.WriteFile(kept, append(bytes.Repeat([]byte("#"), 1<<20-200), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	q := newQueue(t, dir, 1<<20)
	for i := 1; i <= 3; i++ {
		_ = q.Push(dqSizedObservation(t, i, 600))
	}
	iss := dqRefusingIssuer(map[uint64]bool{1: true, 2: true})
	for i := 0; i < 6 && q.Len() > 0; i++ {
		_ = swDrain(context.Background(), iss, "robot-01", q)
	}
	if q.Len() != 0 {
		t.Fatalf("the queue stopped: %d left", q.Len())
	}
	if st, _ := os.Stat(kept); st.Size() > 1<<20 {
		t.Errorf("software_refused.jsonl is %d bytes, over 1 MiB", st.Size())
	}
	got := iss.stored["boot-1"]
	if jsonOf(got) != "[1,2,3]" || !dqGapOf(iss.bodies[0], 1, "refused") || !dqGapOf(iss.bodies[1], 2, "refused") {
		t.Fatalf("recorded %v; both refused observations must be replaced by gaps", got)
	}
	for _, s := range []string{"seq=1 ", "seq=2 "} {
		if !strings.Contains(logs(), "observation "+s+"of boot boot-1 refused by the Issuer") {
			t.Errorf("no log line for %s:\n%s", s, logs())
		}
	}
	if !strings.Contains(logs(), "software_refused.jsonl is full") {
		t.Errorf("no log line that the kept file is full:\n%s", logs())
	}
}
