// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// The replay loop and the live path at work together (0.2.11, list row 147; T-SC-17 and T-SC-18 of the design), and
// two cases beside them (T-SC-19, T-SC-20). Expected values: section 2, items 3, 4 and 6 to 8 of the design.

import (
	"context"
	"testing"
	"time"

	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// T-SC-17: from the moment a stop is reported no further completion starts, neither from the loop nor from the
// live path; both are at work when it comes.
func TestSC17_NoCompletionStartsWhileAStopWaits(t *testing.T) {
	s := &scCalls{slow: 100 * time.Millisecond}
	p, _, o := scProxy2(t, s, "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8")
	s.set(func() { s.away = true })
	for n := 1; n <= 7; n++ {
		scReport(t, p, scStep("r", n))
	}
	s.set(func() { s.away = false })
	n0 := len(s.calls())
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _ = p.ReportDecision(ctx, scStep("r", 8))
	}()
	if !jointWait(3*time.Second, func() bool { return len(s.calls()) >= n0+2 }) {
		t.Fatal("precondition: the waiting completions are not on their way")
	}
	done := make(chan struct{})
	go func() { defer close(done); _, _ = p.ReportDecision(context.Background(), scStop("s1")) }()
	for o.stopping.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond) // a completion that had passed the check has started by now
	before := len(s.calls())
	<-done
	at := -1
	for i, x := range s.calls() {
		if x == "stop" {
			at = i
			break
		}
	}
	if at < 0 || at > before { // at < before: the stop had gone already when the calls were counted
		t.Fatalf("calls %v: the stop is number %d and %d had started when it was reported", s.calls(), at, before)
	}
	scWaitEmpty(t, o)
}

// T-SC-18: the live path is ahead of the loop; what it has delivered the loop does not send again.
func TestSC18_TheLoopSkipsWhatTheLivePathDelivered(t *testing.T) {
	s := &scCalls{}
	p, _, o := scProxy2(t, s, "t1", "t2", "t3", "t4", "t5")
	s.set(func() { s.away = true })
	for n := 1; n <= 4; n++ {
		scReport(t, p, scStep("r", n))
	}
	n0 := len(s.calls())
	for len(s.calls()) == n0 { // the loop has just made its pass; the next one is 250 ms away
		time.Sleep(time.Millisecond)
	}
	time.Sleep(10 * time.Millisecond)
	s.cmu.Lock()
	s.slow, s.started = 100*time.Millisecond, nil
	s.cmu.Unlock()
	s.set(func() { s.away = false })
	scReport(t, p, scStep("r", 5)) // about 500 ms: the loop reads its list in the middle of it
	scWaitEmpty(t, o)
	n := map[string]int{}
	for _, x := range s.calls() {
		n[x]++
	}
	for _, x := range []string{"t1", "t2", "t3", "t4"} {
		if n[x] != 1 {
			t.Fatalf("sent %v, want t1 to t4 once each", s.calls())
		}
	}
}

// T-SC-19: the loop was faster and the file of the step that has just ended is gone; the gate still gets the
// Issuer's answer, not an empty one.
func TestSC19_TheLoopWasFaster(t *testing.T) {
	s := &scIssuer{}
	o := scOutbox(t, s)
	out, err := o.deliverBehind(context.Background(), scStep("r", 1)) // never saved: as if delivered and removed
	if err != nil || !out.GetAccepted() || out.GetReceipt().GetReportId() != "r-1" {
		t.Fatalf("answer %v, error %v; want the Issuer's receipt", out, err)
	}
}

// T-SC-20: what may still change stays on the list of reconcile, and so does a report of the old contract, which no
// outbox holds.
func TestSC20_ReconcileKeepsWhatMayStillBeAccepted(t *testing.T) {
	old := scStep("r", 1)
	old.ReceiptContractVersion = 0
	for name, c := range map[string]struct {
		first *tokenpb.ReportDecisionRequest
		err   error
	}{
		"unavailable":  {scStep("r", 1), status.Error(codes.Unavailable, "not now")},
		"old contract": {old, status.Error(codes.InvalidArgument, "never")},
	} {
		t.Run(name, func(t *testing.T) {
			s := &scIssuer{errs: map[string]error{"t1": c.err}}
			m := newTokenMirror(s, "robot-1", time.Hour)
			m.pendingRep = []*tokenpb.ReportDecisionRequest{c.first, scStep("r", 2)}
			m.reconcile()
			scWant(t, s.got())
			if len(m.pendingRep) != 2 {
				t.Fatalf("%d reports on the list, want both", len(m.pendingRep))
			}
		})
	}
}
