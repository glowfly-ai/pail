// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-U31 (0.2.11 delivery queues, design revision 11, sections 3.4 and 3.5): cases the independent review of revisions 9 and 10 found.

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
)

// A fatal report whose write-ahead record outlived its copy in the queue lies in the log twice, byte for byte. The mark of the
// dropped one must not be found in the other: the reports between them would be skipped.
func TestDQU31a_TheMarkMeansOneRecordOnly(t *testing.T) {
	dir, c := t.TempDir(), newDQTally()
	none := &dqStopIssuer{c: c, accept: dqNone}
	q := dqStopQueue(t, none, dir)
	fatal := dqStopReport(1)
	fatal.Fatal, fatal.ReceiptContractVersion, fatal.ReportDigest = true, 0, nil
	fatal.ReasonCode = "ERR_ESTOP"
	q.stamp(fatal)
	if !q.writeAheadFatal(fatal) || !q.pushFatalWithAck(fatal, nil) {
		t.Fatal("the fatal report was not written ahead and queued")
	}
	for n := 2; n <= 6; n++ {
		q.push(dqStopReport(n))
	}
	second := dqStopCopy(t, q, dir) // stopped before the write-ahead record was cleared
	b, err := os.ReadFile(filepath.Join(dir, fatalWALName(fatal)))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(second, fatalWALName(fatal)), b, 0o600); err != nil {
		t.Fatal(err)
	}
	q.close()
	q2 := dqStopQueue(t, none, second)
	n := 9
	for k := 7; k <= n; k++ {
		q2.push(dqStopReport(k))
	}
	if d := q2.dropped.Load(); d != 0 {
		t.Fatalf("dropped %d before the test drops one", d)
	}
	q2.mu.Lock()
	q2.dropOldestLocked() // the first copy alone, as an overflow by one report does
	if q2.dropped.Load() != 1 {
		t.Fatalf("dropped %d, the test needs the first copy alone", q2.dropped.Load())
	}
	_ = q2.disk.persistHead(true) // a second has passed
	q2.mu.Unlock()
	third := dqStopCopy(t, q2, second)
	q2.close()
	dqStopStart(t, third, c)
	for k := 2; k <= n; k++ {
		if c.reports[dqStopReport(k).GetReportId()] == 0 {
			t.Errorf("report %d neither arrived nor is it counted (1 counted: the first copy of the fatal report)", k)
		}
	}
}

// After a start on a rewritten log the head file is plain again, so a head saved in place means what it says.
func TestDQU31b_AHeadSavedInPlaceCountsAfterARewrite(t *testing.T) {
	dir, c := t.TempDir(), newDQTally()
	q := dqStopQueue(t, &dqStopIssuer{c: c, accept: dqNone}, dir)
	dqStopFill(t, q, 1, 18)
	q.mu.Lock()
	fresh, err := q.disk.writeTail()
	if err == nil {
		err = q.disk.saveHeadBeforeSwap(fresh)
	}
	if err == nil {
		err = q.disk.swap(fresh)
	}
	q.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	second := dqStopCopy(t, q, dir)
	q.close()
	// from here on no file can be made in the folder's place of the head, but an open one can be written
	if err := os.Mkdir(filepath.Join(second, reportHeadFile+".tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	left := 5 // the summary and four reports
	q2 := dqStopQueue(t, &dqStopIssuer{c: c, accept: func(*tokenpb.ReportDecisionRequest) bool { left--; return left >= 0 }}, second)
	if !jointWait(3*time.Second, func() bool { return q2.sent.Load() == 5 }) {
		t.Fatalf("sent %d, want 5", q2.sent.Load())
	}
	third := dqStopCopy(t, q2, second)
	q2.close()
	q3 := dqStopQueue(t, &dqStopIssuer{c: c, accept: dqNone}, third)
	dqStopFill(t, q3, 19, 50)
	fourth := dqStopCopy(t, q3, third)
	q3.close()
	dqStopStart(t, fourth, c)
	dqStopCheck(t, c, 50)
}

// The log broke and the queue went on in memory: there is no folder to keep a refused report in, and it must not hold the others.
func TestDQU31c_ARefusedReportDoesNotBlockTheMemoryQueue(t *testing.T) {
	c := newDQTally()
	f := &dqHookIssuer{c: c, refuse: true}
	q := dqStopQueue(t, f, t.TempDir())
	defer q.close()
	q.mu.Lock()
	q.disk.f.Close()
	q.mu.Unlock()
	for n := 1; n <= 5; n++ {
		q.push(dqStopReport(n))
	}
	if !jointWait(3*time.Second, func() bool { return q.pending() == 0 }) {
		t.Fatalf("%d of 5 reports wait behind a refused one", q.pending())
	}
	if q.disk != nil || q.refused.Load() != 5 {
		t.Fatalf("in memory %v, refused %d; want true and 5", q.disk == nil, q.refused.Load())
	}
}

// An attempt that failed and then was refused is over: drain waits again for what comes next.
func TestDQU31d_DrainWaitsAfterAFailureThatEndedInARefusal(t *testing.T) {
	f := &dqHookIssuer{c: newDQTally(), down: true, refuse: true}
	q := dqStopQueue(t, f, t.TempDir())
	defer q.close()
	q.push(dqStopReport(1))
	if !jointWait(2*time.Second, func() bool { q.mu.Lock(); defer q.mu.Unlock(); return q.attempted }) {
		t.Fatal("no failed attempt")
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
	q.drain()
	if p := q.pending(); p != 0 {
		t.Fatalf("drain returned while %d reports wait on a working link", p)
	}
}

// The refused report has left the queue even when the head cannot be saved: whoever waits for its fate is told.
func TestDQU31e_ARefusalIsToldWhenTheHeadCannotBeSaved(t *testing.T) {
	dir := t.TempDir()
	q := dqStopQueue(t, &dqHookIssuer{c: newDQTally(), refuse: true}, dir)
	defer q.close()
	if err := os.Mkdir(filepath.Join(dir, reportHeadFile+".tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	fate := make(chan bool, 2)
	q.pushWithAck(dqStopReport(1), func(delivered bool) { fate <- delivered })
	select {
	case delivered := <-fate:
		if delivered {
			t.Fatal("a refused report was told as delivered")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("nobody was told that the report was refused")
	}
}

// What came in while an attempt hung is trimmed in one step: one save of the summary, not one for each report, and the
// queue is not locked for as long as thousands of saves take.
func TestDQU31f_ALongAttemptIsTrimmedInOneStep(t *testing.T) {
	c := newDQTally()
	f := &dqHeldIssuer{c: c, seen: make(chan struct{}), release: make(chan struct{})}
	dir := t.TempDir()
	q := dqStopQueue(t, f, dir)
	defer q.close()
	q.push(dqStopReport(1))
	<-f.seen
	for n := 2; n <= 2000; n++ {
		q.push(dqStopReport(n))
	}
	if q.dropped.Load() != 0 {
		t.Fatal("reports were dropped while report 1 was on its way")
	}
	q.mu.Lock()
	before := q.disk.gapSaves
	q.mu.Unlock()
	close(f.release)
	if !jointWait(5*time.Second, func() bool { return q.dropped.Load() > 1900 }) {
		t.Fatalf("dropped %d", q.dropped.Load())
	}
	q.mu.Lock()
	saves, live := q.disk.gapSaves-before, q.disk.liveBytes()
	q.mu.Unlock()
	if saves > 3 || live > 2048 {
		t.Fatalf("the summary was saved %d times for %d dropped reports, %d bytes wait; want at most 3 saves (one for the drop, one when it is sent) and 2048 bytes", saves, q.dropped.Load(), live)
	}
	dqStopStart(t, dqStopCopy(t, q, dir), c)
	dqStopCheck(t, c, 2000)
}
