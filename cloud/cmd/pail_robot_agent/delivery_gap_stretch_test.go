// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-U27 to U30 (0.2.11 delivery queues, design revision 10, sections 3.1 and 3.5).
//
// U27: first_ms names a stretch for its readers (G-UIR-06), so it is set at the first drop of the stretch and does not
// change, whatever is dropped later: the largest number per first_ms, added, is the number of reports dropped.
// U28: drain waits for the reports that were in the queue when it was called, not for those that came later.
// U29: a report the Issuer refuses is a report that went: the grown summary goes after it.
// U30: a grown summary with no report behind it goes out at once.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
	"google.golang.org/grpc"
)

// dqHookIssuer records in the tally and calls hook (outside its lock) before it answers request k (1, 2, ...).
type dqHookIssuer struct {
	tokenpb.TokenServiceClient
	mu      sync.Mutex
	c       *dqTally
	down    bool
	refuse  bool // reports (not summaries) get a terminal refusal
	refuseG bool // so do summaries
	lat     time.Duration
	k       int
	hook    func(k int, in *tokenpb.ReportDecisionRequest)
	order   []string // "gap" or "report", as they came
	details []string // their details
}

func (f *dqHookIssuer) ReportDecision(_ context.Context, in *tokenpb.ReportDecisionRequest, _ ...grpc.CallOption) (*tokenpb.ReportDecisionResponse, error) {
	f.mu.Lock()
	if f.down {
		f.mu.Unlock()
		return nil, errDQDown
	}
	f.k++
	k, hook, lat := f.k, f.hook, f.lat
	gap := in.GetReasonCode() == reportGapReason
	refused := f.refuse && !gap || f.refuseG && gap
	word := "report"
	if gap {
		word = "gap"
	}
	f.order, f.details = append(f.order, word), append(f.details, in.GetDetail())
	f.mu.Unlock()
	if hook != nil {
		hook(k, in)
	}
	time.Sleep(lat)
	f.c.record(in)
	r := dqRecorded(in)
	if refused {
		r.Accepted = false
		r.Receipt.Effect = tokenpb.EffectStatus_REJECTED
		r.Receipt.Disposition = tokenpb.ReceiptDisposition_TERMINAL_REJECTED
	}
	return r, nil
}

func (f *dqHookIssuer) set(change func()) { f.mu.Lock(); defer f.mu.Unlock(); change() }

func dqStretchCheck(t *testing.T, q *reportQueue, c *dqTally) {
	t.Helper()
	if _, read := c.counts(); read != q.dropped.Load() {
		t.Fatalf("the queue dropped %d reports, its summaries read as %d (stretches %v)", q.dropped.Load(), read, c.gaps)
	}
}

// A stop record states the gate's own decision time, which can be older than that of reports dropped before it.
func TestDQU27a_AnOlderReportDroppedLaterDoesNotRenameTheStretch(t *testing.T) {
	c := newDQTally()
	f := &dqHookIssuer{c: c, down: true}
	q := dqStopQueue(t, f, t.TempDir())
	defer q.close()
	n := 100
	push := func(older int64) {
		n++
		r := dqStopReport(n)
		r.DecidedUnixMs -= older
		q.push(r)
	}
	for i := 0; i < 60; i++ {
		push(0)
	}
	push(10_000)
	f.set(func() {
		f.down = false
		f.hook = func(k int, in *tokenpb.ReportDecisionRequest) {
			if k == 1 { // the first summary is on its way: it grows, and the old report is among the dropped
				for i := 0; i < 20; i++ {
					push(0)
				}
			}
		}
	})
	q.kickNow()
	if !jointWait(5*time.Second, func() bool { return q.pending() == 0 }) {
		t.Fatalf("%d still wait", q.pending())
	}
	if f.order[0] != "gap" || strings.Count(strings.Join(f.order, " "), "gap") < 2 {
		t.Fatalf("the test needs a summary that grows on its way: %v", f.order)
	}
	dqStretchCheck(t, q, c)
}

func TestDQU27b_AStretchThatBeginsWithAnUnreadableRecord(t *testing.T) {
	c := newDQTally()
	f := &dqHookIssuer{c: c}
	q := dqStopQueue(t, f, t.TempDir())
	defer q.close()
	drop := func(r *tokenpb.ReportDecisionRequest) {
		q.mu.Lock()
		q.recordDropLocked(r)
		q.mu.Unlock()
		q.cond.Signal()
	}
	f.set(func() {
		f.hook = func(k int, in *tokenpb.ReportDecisionRequest) {
			if k == 1 {
				drop(&tokenpb.ReportDecisionRequest{ReasonCode: "ERR_NO_TOKEN", AgentSeq: 9, DecidedUnixMs: 5000})
			}
		}
	})
	drop(&tokenpb.ReportDecisionRequest{ReasonCode: "?corrupt"}) // no time: first_ms 0
	if !jointWait(5*time.Second, func() bool { return q.pending() == 0 && q.dropped.Load() == 2 }) {
		t.Fatalf("%d still wait", q.pending())
	}
	dqStretchCheck(t, q, c)
}

// A saved summary taken over after a restart keeps its first_ms, 0 included: it may have been recorded with it.
func TestDQU27c_ASummaryTakenOverKeepsItsName(t *testing.T) {
	for _, first := range []int64{0, 7000} {
		dir, c := t.TempDir(), newDQTally()
		b, _ := json.Marshal(gapSummary{Dropped: 3, FirstMS: first, Reasons: map[string]uint64{"?corrupt": 3}, Durable: true})
		if err := os.WriteFile(filepath.Join(dir, reportGapFile), b, 0o600); err != nil {
			t.Fatal(err)
		}
		c.record(&tokenpb.ReportDecisionRequest{ReasonCode: reportGapReason, Detail: (&gapSummary{Dropped: 3, FirstMS: first}).detail()})
		f := &dqHookIssuer{c: c, down: true}
		q := dqStopQueue(t, f, dir)
		q.mu.Lock()
		q.recordDropLocked(&tokenpb.ReportDecisionRequest{ReasonCode: "ERR_NO_TOKEN", AgentSeq: 9, DecidedUnixMs: 5000})
		q.mu.Unlock()
		f.set(func() { f.down = false })
		q.kickNow()
		if !jointWait(5*time.Second, func() bool { return q.pending() == 0 }) {
			t.Fatalf("%d still wait", q.pending())
		}
		if _, read := c.counts(); read != 4 {
			t.Errorf("first_ms %d: 3 dropped before the restart and 1 after, read as %d (stretches %v)", first, read, c.gaps)
		}
		q.close()
	}
}

func TestDQU28_DrainWaitsForTheReportsThereAtTheCall(t *testing.T) {
	c := newDQTally()
	f := &dqHookIssuer{c: c, lat: 10 * time.Millisecond}
	q := dqStopQueue(t, f, t.TempDir())
	defer q.close()
	stop, stopped := make(chan struct{}), make(chan struct{})
	var mu sync.Mutex
	pushed := 0
	go func() { // faster than the Issuer answers: the queue never empties
		defer close(stopped)
		for n := 1; ; n++ {
			select {
			case <-stop:
				return
			case <-time.After(3 * time.Millisecond):
			}
			q.push(dqStopReport(n))
			mu.Lock()
			pushed = n
			mu.Unlock()
		}
	}()
	defer func() { close(stop); <-stopped }()
	if !jointWait(5*time.Second, func() bool { return q.dropped.Load() > 20 }) {
		t.Fatal("no steady overflow")
	}
	mu.Lock()
	there := pushed
	mu.Unlock()
	began := time.Now()
	q.drain()
	took := time.Since(began)
	if took > 2*time.Second {
		t.Fatalf("drain took %v; about 15 reports were there at the call and each needs about 20 ms", took)
	}
	// nothing that was there at the call waits any more: the oldest waiting report came later
	q.mu.Lock()
	defer q.mu.Unlock()
	oldest, _ := q.disk.oldest()
	if got := oldest.GetDecidedUnixMs() - dqStopBaseMS; got <= int64(there) {
		t.Fatalf("drain returned after %v while report %d waits; reports up to %d were there at the call", took, got, there)
	}
}

func TestDQU28b_DrainOnAnEmptyQueueAndOnADeadLink(t *testing.T) {
	f := &dqHookIssuer{c: newDQTally()}
	q := dqStopQueue(t, f, t.TempDir())
	defer q.close()
	timed := func() time.Duration { b := time.Now(); q.drain(); return time.Since(b) }
	if d := timed(); d > 200*time.Millisecond {
		t.Errorf("empty queue: drain took %v", d)
	}
	f.set(func() { f.down = true })
	for n := 1; n <= 5; n++ {
		q.push(dqStopReport(n))
	}
	if d := timed(); d > time.Second {
		t.Errorf("dead link: drain took %v, want the end of one failed attempt", d)
	}
}

// While reports overflow without end, a summary that grew on its way goes out again after exactly one report: also when
// the Issuer refuses that report (its place in the queue is free all the same), and when it refuses the summary. A summary
// that did not grow is gone, and then reports may follow one another.
func TestDQU29_AGrownSummaryGoesAfterExactlyOneReport(t *testing.T) {
	for name, f := range map[string]*dqHookIssuer{
		"reports refused":   {c: newDQTally(), refuse: true},
		"summaries refused": {c: newDQTally(), refuseG: true},
	} {
		f.lat = 10 * time.Millisecond
		q := dqStopQueue(t, f, t.TempDir())
		n := 0
		for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(3 * time.Millisecond) {
			n++
			q.push(dqStopReport(n))
		}
		f.mu.Lock() // as of now: once the pushes stop, no report may be waiting
		order, details := append([]string(nil), f.order...), append([]string(nil), f.details...)
		f.mu.Unlock()
		q.close()
		jointWait(2*time.Second, func() bool { return !q.inFlight.Load() }) // the last answer may still write its file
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
					t.Errorf("%s: %d reports went between a summary of %d and its grown successor of %d (request %d), want exactly 1", name, between, dropped, d, i)
				}
			}
			stretch, dropped, between = st, d, 0
		}
		if grown < 5 {
			t.Errorf("%s: only %d summaries came again grown among %d requests: %.300s", name, grown, len(order), strings.Join(order, " "))
		}
	}
}

func TestDQU30_AGrownSummaryWithNoReportBehindItGoesOut(t *testing.T) {
	c := newDQTally()
	f := &dqHookIssuer{c: c}
	q := dqStopQueue(t, f, t.TempDir())
	defer q.close()
	drop := func(n int) {
		q.mu.Lock()
		q.recordDropLocked(dqStopReport(n))
		q.mu.Unlock()
		q.cond.Signal()
	}
	f.set(func() {
		f.hook = func(k int, _ *tokenpb.ReportDecisionRequest) {
			if k == 1 {
				drop(2)
			}
		}
	})
	drop(1)
	if !jointWait(3*time.Second, func() bool { return q.pending() == 0 && q.dropped.Load() == 2 }) {
		t.Fatalf("the grown summary waits although no report does")
	}
	dqStretchCheck(t, q, c)
}
