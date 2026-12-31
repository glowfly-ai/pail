// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-U33b and T-DQ-U34 (0.2.11 delivery queues, design revision 11, sections 3.4 and 3.5): rules the review of slice S14 found
// broken (U33b) or held by no test (U34).

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
)

// A summary taken over at the start has a name too: the stretch after it does not get the same one.
func TestDQU33b_TheNameOfASummaryTakenOver(t *testing.T) {
	dir, c := t.TempDir(), newDQTally()
	drop := func(q *reportQueue) {
		q.mu.Lock()
		q.recordDropLocked(&tokenpb.ReportDecisionRequest{ReasonCode: "ERR_NO_TOKEN", AgentSeq: q.seq.Add(1), DecidedUnixMs: 5000})
		q.mu.Unlock()
		q.cond.Signal()
	}
	q := dqStopQueue(t, &dqStopIssuer{c: c, accept: dqNone}, dir)
	drop(q)
	second := dqStopCopy(t, q, dir)
	q.close()
	q2 := dqStopQueue(t, &dqStopIssuer{c: c, accept: dqAll}, second)
	defer q2.close()
	empty := func() bool { return q2.pending() == 0 }
	if !jointWait(3*time.Second, empty) {
		t.Fatal("the summary taken over was not recorded")
	}
	drop(q2)
	if !jointWait(3*time.Second, empty) {
		t.Fatal("the next summary was not recorded")
	}
	if _, read := c.counts(); read != 2 {
		t.Fatalf("one report dropped before the restart and one after read as %d: %v", read, c.gaps)
	}
}

// A new stretch well behind the last one keeps its own time; one that is moved never ends before it begins.
func TestDQU34a_WhichStretchIsRenamed(t *testing.T) {
	q := dqStopQueue(t, &dqStopIssuer{c: newDQTally(), accept: dqNone}, t.TempDir())
	defer q.close()
	begin := func(ms int64) *gapSummary {
		q.mu.Lock()
		defer q.mu.Unlock()
		q.gap = nil
		q.countDropLocked(&tokenpb.ReportDecisionRequest{ReasonCode: "X", AgentSeq: 1, DecidedUnixMs: ms})
		return q.gap
	}
	for _, tc := range []struct{ ms, first, last int64 }{{50_000, 50_000, 50_000}, {49_999, 50_001, 50_001}, {49_001, 49_001, 49_001}, {40_000, 40_000, 40_000}} {
		if g := begin(tc.ms); g.FirstMS != tc.first || g.LastMS != tc.last {
			t.Errorf("a stretch that begins at %d: first_ms %d last_ms %d, want %d %d", tc.ms, g.FirstMS, g.LastMS, tc.first, tc.last)
		}
	}
}

// Only a queue in memory lets a refused report go without keeping it. With a folder it stays until it can be kept, and is tried
// again after the usual pause, not in a loop.
func TestDQU34b_ARefusedReportThatCannotBeKeptYet(t *testing.T) {
	dir := t.TempDir()
	f := &dqHookIssuer{c: newDQTally(), refuse: true}
	q, err := newReportQueue(f, reportQueueOptions{ReceiptVersion: 1, RobotID: "robot-1", Dir: dir, MaxBytes: 2048, RetryMax: 200 * time.Millisecond, NoJitter: true})
	if err != nil {
		t.Fatal(err)
	}
	defer q.close()
	if err := os.Chmod(dir, 0o500); err != nil { // no new file
		t.Fatal(err)
	}
	restore := func() { _ = os.Chmod(dir, 0o700) }
	defer restore()
	if os.WriteFile(filepath.Join(dir, "probe"), nil, 0o600) == nil {
		t.Skip("this user writes into a read-only folder (root)")
	}
	q.push(dqStopReport(1))
	time.Sleep(700 * time.Millisecond)
	f.mu.Lock()
	tries := f.k
	f.mu.Unlock()
	if q.refused.Load() != 0 || q.pending() != 1 || tries < 2 || tries > 8 {
		t.Fatalf("refused %d, waiting %d, %d tries in 0.7 s; want 0, 1 and a few tries with pauses of 200 ms", q.refused.Load(), q.pending(), tries)
	}
	restore()
	if !jointWait(3*time.Second, func() bool { return q.refused.Load() == 1 && q.pending() == 0 }) {
		t.Fatalf("the folder can be written again: refused %d, waiting %d", q.refused.Load(), q.pending())
	}
	if kept, _ := filepath.Glob(filepath.Join(dir, "rejected-*.json")); len(kept) != 1 {
		t.Fatalf("%d kept files, want 1", len(kept))
	}
}

// As T-DQ-U31d, in memory.
func TestDQU34c_DrainAfterARefusalInMemory(t *testing.T) {
	f := &dqHookIssuer{c: newDQTally(), down: true, refuse: true}
	q := dqStopQueue(t, f, t.TempDir())
	defer q.close()
	q.mu.Lock()
	q.disk.f.Close()
	q.mu.Unlock()
	q.push(dqStopReport(1))
	if !jointWait(2*time.Second, func() bool { q.mu.Lock(); defer q.mu.Unlock(); return q.attempted && q.disk == nil }) {
		t.Fatal("no failed attempt in memory")
	}
	f.set(func() { f.down = false })
	q.kickNow()
	if !jointWait(2*time.Second, func() bool { return q.refused.Load() == 1 && !q.inFlight.Load() }) {
		t.Fatal("report 1 was not refused")
	}
	f.set(func() { f.refuse, f.lat = false, 50*time.Millisecond })
	for n := 2; n <= 4; n++ {
		q.push(dqStopReport(n))
	}
	if q.drain(); q.pending() != 0 {
		t.Fatalf("drain returned while %d reports wait on a working link", q.pending())
	}
}

// A record whose length makes no sense takes the rest of the log with it, counted as one; the queue goes on behind it.
func TestDQU34d_AnUnmeasurableRecordEndsTheLog(t *testing.T) {
	q := dqStopQueue(t, &dqStopIssuer{c: newDQTally(), accept: dqNone}, t.TempDir())
	defer q.close()
	dqStopFill(t, q, 1, 40)
	q.mu.Lock()
	defer q.mu.Unlock()
	before := q.gap.Dropped
	if _, err := q.disk.f.WriteAt([]byte{0xff, 0xff, 0xff, 0xff}, q.disk.head); err != nil {
		t.Fatal(err)
	}
	q.dropOldestLocked()
	if q.gap.Dropped != before+1 || q.disk.records != 0 || q.disk.head != 0 || q.disk.size != 0 {
		t.Fatalf("dropped %d more, %d records, head %d of %d; want 1, 0, 0 of 0", q.gap.Dropped-before, q.disk.records, q.disk.head, q.disk.size)
	}
}

// The file of the log does not grow without end while the queue overflows: what is dead in front is cut off.
func TestDQU34e_TheLogFileStaysBounded(t *testing.T) {
	dir := t.TempDir()
	q := dqStopQueue(t, &dqStopIssuer{c: newDQTally(), accept: dqNone}, dir)
	defer q.close()
	largest := int64(0)
	for n := 1; n <= 400; n++ {
		q.push(dqStopReport(n))
		q.mu.Lock()
		st, err := os.Stat(filepath.Join(dir, reportLogFile))
		q.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if n > 20 { // the first attempt is over
			largest = max(largest, st.Size())
		}
	}
	if largest > 3*2048 { // the cap waits, at most the cap is dead, and one attempt's worth on top
		t.Fatalf("the log file grew to %d bytes with a cap of 2048", largest)
	}
}
