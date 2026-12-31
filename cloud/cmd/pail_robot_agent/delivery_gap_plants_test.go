// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-U32 (0.2.11 delivery queues, design sections 3.1, 3.4, 3.5): rules that hold in the code and that no test held when the
// independent review of revisions 9 and 10 planted defects against them.

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
)

// drain waits for a summary that was there at the call until it has gone out, recorded or refused, and no longer.
func TestDQU32a_DrainAndTheSummaryThatWasThere(t *testing.T) {
	for name, refuse := range map[string]bool{"recorded": false, "refused": true} {
		f := &dqHookIssuer{c: newDQTally(), refuseG: refuse, lat: 150 * time.Millisecond}
		q := dqStopQueue(t, f, t.TempDir())
		q.mu.Lock()
		q.recordDropLocked(dqStopReport(1))
		q.mu.Unlock()
		q.cond.Signal()
		began := time.Now()
		q.drain()
		took := time.Since(began)
		f.mu.Lock()
		answered := len(f.c.gaps)
		f.mu.Unlock()
		if answered != 1 || took > 2*time.Second {
			t.Errorf("%s: drain returned after %v with %d summaries at the Issuer, want 1 within 2 s", name, took, answered)
		}
		q.close()
		jointWait(2*time.Second, func() bool { return !q.inFlight.Load() })
	}
}

// The queue in memory follows the same turns when the Issuer refuses reports: the grown summary goes after exactly one.
func TestDQU32b_TurnsInMemoryWhenReportsAreRefused(t *testing.T) {
	f := &dqHookIssuer{c: newDQTally(), refuse: true, lat: 10 * time.Millisecond}
	q := dqStopQueue(t, f, t.TempDir())
	q.mu.Lock()
	q.disk.f.Close() // the first push finds the log broken and the queue goes on in memory
	q.memCap = 10
	q.mu.Unlock()
	n := 0
	for end := time.Now().Add(time.Second); time.Now().Before(end); time.Sleep(3 * time.Millisecond) {
		n++
		q.push(dqStopReport(n))
	}
	q.mu.Lock()
	waiting := len(q.mem)
	q.mu.Unlock()
	f.mu.Lock()
	order, details := append([]string(nil), f.order...), append([]string(nil), f.details...)
	f.mu.Unlock()
	q.close()
	if q.disk != nil {
		t.Fatal("the queue is not in memory")
	}
	if waiting > 10+8 { // the cap and what comes in during one attempt
		t.Errorf("%d reports wait in memory, the cap is 10", waiting)
	}
	grown, between := 0, 0
	var stretch string
	var dropped uint64
	for i, w := range order {
		if w == "report" {
			between++
			continue
		}
		st, d := dqStretch(details[i])
		if st == stretch && d > dropped {
			if grown++; between != 1 {
				t.Errorf("%d reports went between a summary of %d and its grown successor of %d, want exactly 1", between, dropped, d)
			}
		}
		stretch, dropped, between = st, d, 0
	}
	if grown < 5 {
		t.Errorf("only %d summaries came again grown among %d requests", grown, len(order))
	}
}

// As T-DQ-U21, but the Issuer refused the reports: they are at the Issuer all the same and are not dropped after a restart.
func TestDQU32c_RefusedReportsAreNotDroppedAfterARestart(t *testing.T) {
	dir, c := t.TempDir(), newDQTally()
	f := &dqHookIssuer{c: c, down: true, refuse: true}
	f.hook = func(k int, _ *tokenpb.ReportDecisionRequest) {
		if k == 6 {
			f.set(func() { f.down = true })
		}
	}
	q := dqStopQueue(t, f, dir)
	defer q.close()
	for n := 1; n <= 10; n++ {
		q.push(dqStopReport(n))
	}
	f.set(func() { f.down = false })
	q.kickNow()
	if !jointWait(5*time.Second, func() bool { return q.refused.Load() == 6 }) || q.dropped.Load() != 0 {
		t.Fatalf("refused %d, dropped %d; want 6 and 0", q.refused.Load(), q.dropped.Load())
	}
	second := dqStopCopy(t, q, dir)
	q2 := dqStopQueue(t, &dqStopIssuer{c: c, accept: dqNone}, second)
	defer q2.close()
	dqStopFill(t, q2, 11, 50)
	dqStopStart(t, dqStopCopy(t, q2, second), c)
	dqStopCheck(t, c, 50)
}

// The summary was recorded but the head cannot be saved: the file of the summary stays, and with it the mark.
func TestDQU32d_SummaryRecordedWhileTheHeadCannotBeSaved(t *testing.T) {
	dir, c := t.TempDir(), newDQTally()
	f := &dqHookIssuer{c: c, down: true}
	f.hook = func(int, *tokenpb.ReportDecisionRequest) { f.set(func() { f.down = true }) } // takes one request, the summary
	q := dqStopQueue(t, f, dir)
	defer q.close()
	dqStopFill(t, q, 1, 40)
	if err := os.Mkdir(filepath.Join(dir, reportHeadFile+".tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	f.set(func() { f.down = false })
	q.kickNow()
	if !jointWait(5*time.Second, func() bool { q.mu.Lock(); defer q.mu.Unlock(); return q.gap == nil }) {
		t.Fatal("the summary was not recorded")
	}
	dqStopStart(t, dqStopCopy(t, q, dir), c)
	dqStopCheck(t, c, 40)
}

// The log was rewritten and saving its head failed: the next report is written only when the head is saved.
func TestDQU32e_HeadSavedBeforeTheRewrittenLogFillsAgain(t *testing.T) {
	dir, c := t.TempDir(), newDQTally()
	q := dqStopQueue(t, &dqStopIssuer{c: c, accept: dqNone}, dir)
	defer q.close()
	dqStopFill(t, q, 1, 18)
	q.mu.Lock()
	fresh, err := q.disk.writeTail()
	if err == nil {
		err = q.disk.saveHeadBeforeSwap(fresh)
	}
	if err == nil {
		err = q.disk.swap(fresh) // and the last step of compact fails
	}
	q.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	q.push(dqStopReport(19))
	b, err := os.ReadFile(filepath.Join(dir, reportHeadFile))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "00000000000000000000\n" {
		q.mu.Lock()
		head := q.disk.head
		q.mu.Unlock()
		if head == 0 {
			t.Fatalf("a report was written while the head file still told of the old log: %q", b)
		}
	}
	dqStopStart(t, dqStopCopy(t, q, dir), c)
	dqStopCheck(t, c, 19)
}

// A record that cannot be measured has no mark; the mark of the report dropped before it stays.
func TestDQU32f_TheMarkBeforeAnUnmeasurableRecordStays(t *testing.T) {
	dir := t.TempDir()
	q := dqStopQueue(t, &dqStopIssuer{c: newDQTally(), accept: dqNone}, dir)
	defer q.close()
	dqStopFill(t, q, 1, 40)
	q.mu.Lock()
	defer q.mu.Unlock()
	mark, end := q.gap.LastFrame, q.gap.LastEnd
	if _, err := q.disk.f.WriteAt([]byte{0xff, 0xff, 0xff, 0xff}, q.disk.head); err != nil { // the length of the next record
		t.Fatal(err)
	}
	q.dropOldestLocked()
	if mark == "" || q.gap.LastFrame != mark || q.gap.LastEnd != end {
		t.Fatalf("mark %q at %d became %q at %d", mark, end, q.gap.LastFrame, q.gap.LastEnd)
	}
}

// first_seq and last_seq span what was dropped, whatever the order.
func TestDQU32g_TheSpanOfASummary(t *testing.T) {
	g := &gapSummary{}
	for _, seq := range []uint64{7, 3, 9, 5} {
		g.add(&tokenpb.ReportDecisionRequest{AgentSeq: seq, DecidedUnixMs: int64(1000 - seq)})
	}
	if g.FirstSeq != 3 || g.LastSeq != 9 || g.FirstMS != 993 || g.LastMS != 997 || g.Dropped != 4 {
		t.Fatalf("%+v", g)
	}
}
