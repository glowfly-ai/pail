// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-U20 and U21 (0.2.11 delivery queues, design revision 9, section 3.4 items 8 and 9): a report that reached the
// Issuer is not counted as dropped, and no other report leaves the queue in its place.

import (
	"context"
	"sync"
	"testing"
	"time"

	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
	"google.golang.org/grpc"
)

// dqHeldIssuer records the first report, holds its answer until release, and takes nothing after it.
type dqHeldIssuer struct {
	tokenpb.TokenServiceClient
	c       *dqTally
	seen    chan struct{}
	release chan struct{}
	mu      sync.Mutex
	n       int
}

func (f *dqHeldIssuer) ReportDecision(_ context.Context, in *tokenpb.ReportDecisionRequest, _ ...grpc.CallOption) (*tokenpb.ReportDecisionResponse, error) {
	f.mu.Lock()
	f.n++
	first := f.n == 1
	f.mu.Unlock()
	if !first {
		return nil, errDQDown
	}
	f.c.record(in)
	close(f.seen)
	<-f.release
	return dqRecorded(in), nil
}

// overflowInFlight pushes report 1, waits until it is on its way, overflows the queue, lets the answer come, and
// returns the agent_seq of every report pushed.
func (f *dqHeldIssuer) overflowInFlight(t *testing.T, q *reportQueue) map[string]uint64 {
	t.Helper()
	seqs := map[string]uint64{}
	push := func(n int) {
		r := dqStopReport(n)
		q.push(r)
		seqs[r.GetReportId()] = r.GetAgentSeq()
	}
	push(1)
	select {
	case <-f.seen:
	case <-time.After(5 * time.Second):
		t.Fatal("report 1 was not sent")
	}
	for n := 2; n <= 40; n++ {
		push(n)
	}
	close(f.release)
	settled := func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.n > 1 // the next attempt has begun, so the answer to report 1 has been taken in
	}
	if !jointWait(5*time.Second, settled) {
		t.Fatal("no attempt after report 1 was answered")
	}
	return seqs
}

func TestDQU20a_ReportOnItsWayIsNotDropped(t *testing.T) {
	dir, c := t.TempDir(), newDQTally()
	f := &dqHeldIssuer{c: c, seen: make(chan struct{}), release: make(chan struct{})}
	q := dqStopQueue(t, f, dir)
	defer q.close()
	seqs := f.overflowInFlight(t, q)
	q.mu.Lock()
	if q.gap == nil {
		q.mu.Unlock()
		t.Fatal("40 reports into 2 KiB dropped none")
	}
	first, last, dropped, waiting := q.gap.FirstSeq, q.gap.LastSeq, q.gap.Dropped, q.disk.records
	q.mu.Unlock()
	if 1+int(dropped)+waiting != 40 {
		t.Errorf("in the running agent 1 arrived, %d are counted as dropped, %d wait: together %d of 40", dropped, waiting, 1+int(dropped)+waiting)
	}
	dqStopStart(t, dqStopCopy(t, q, dir), c)
	missing := 0
	for id, seq := range seqs {
		inRange := seq >= first && seq <= last
		if arrived := c.reports[id] > 0; arrived && inRange {
			t.Errorf("%s (agent_seq %d) arrived, and the summary counts %d..%d as dropped", id, seq, first, last)
		} else if !arrived {
			missing++
			if !inRange {
				t.Errorf("%s (agent_seq %d) neither arrived nor lies in the dropped range %d..%d", id, seq, first, last)
			}
		}
	}
	if uint64(missing) != dropped {
		t.Errorf("%d reports are missing, the summary counts %d", missing, dropped)
	}
	dqStopCheck(t, c, 40)
}

func TestDQU20b_ReportOnItsWayIsNotDroppedFromMemory(t *testing.T) {
	c := newDQTally()
	f := &dqHeldIssuer{c: c, seen: make(chan struct{}), release: make(chan struct{})}
	q, err := newReportQueue(f, reportQueueOptions{RobotID: "robot-1", MemCap: 10, RetryMax: 20 * time.Millisecond, NoJitter: true})
	if err != nil {
		t.Fatal(err)
	}
	defer q.close()
	seqs := f.overflowInFlight(t, q)
	q.mu.Lock()
	defer q.mu.Unlock()
	sent := seqs[dqStopReport(1).GetReportId()]
	if q.gap == nil || q.gap.FirstSeq <= sent {
		t.Fatalf("report 1 (agent_seq %d) arrived and is counted as dropped: %+v", sent, q.gap)
	}
	if got := 1 + int(q.gap.Dropped) + len(q.mem); got != 40 {
		t.Fatalf("1 arrived, %d dropped, %d wait: together %d of 40", q.gap.Dropped, len(q.mem), got)
	}
}

// The agent stops within a second of delivering reports; the next one overflows before the Issuer is back.
func TestDQU21_DeliveredReportsAreNotDroppedAfterARestart(t *testing.T) {
	dir, c := t.TempDir(), newDQTally()
	var mu sync.Mutex
	left := 0
	q := dqStopQueue(t, &dqStopIssuer{c: c, accept: func(*tokenpb.ReportDecisionRequest) bool {
		mu.Lock()
		defer mu.Unlock()
		left--
		return left >= 0
	}}, dir)
	defer q.close()
	for n := 1; n <= 10; n++ { // below the cap: nothing is dropped
		q.push(dqStopReport(n))
	}
	mu.Lock()
	left = 6
	mu.Unlock()
	q.kickNow()
	if !jointWait(5*time.Second, func() bool { return q.sent.Load() == 6 }) || q.dropped.Load() != 0 {
		t.Fatalf("sent %d, dropped %d; want 6 and 0", q.sent.Load(), q.dropped.Load())
	}
	second := dqStopCopy(t, q, dir)
	q2 := dqStopQueue(t, &dqStopIssuer{c: c, accept: dqNone}, second)
	defer q2.close()
	dqStopFill(t, q2, 11, 50)
	dqStopStart(t, dqStopCopy(t, q2, second), c)
	dqStopCheck(t, c, 50)
}
