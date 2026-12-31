// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// The rules around the order of step completions (0.2.11, list row 147; T-SC-9 to T-SC-13, T-SC-15 and T-SC-16 of
// the design). Expected values: requirements SC-R1 to SC-R5 and section 2 of the design.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/glowfly/pail/services/internal/corecomm"
	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// scCalls records every call as it starts, and can make it slow or silent.
type scCalls struct {
	scIssuer
	cmu     sync.Mutex
	started []string
	slow    time.Duration
	silent  bool // no answer until the caller gives up
	noProof bool // answers without a receipt
}

func (s *scCalls) ReportDecision(ctx context.Context, in *tokenpb.ReportDecisionRequest, o ...grpc.CallOption) (*tokenpb.ReportDecisionResponse, error) {
	s.cmu.Lock()
	s.started = append(s.started, in.TokenId)
	slow, silent, noProof := s.slow, s.silent, s.noProof
	s.cmu.Unlock()
	if silent {
		<-ctx.Done()
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	if noProof {
		return &tokenpb.ReportDecisionResponse{Accepted: true}, nil
	}
	time.Sleep(slow)
	return s.scIssuer.ReportDecision(ctx, in, o...)
}

func (s *scCalls) calls() []string {
	s.cmu.Lock()
	defer s.cmu.Unlock()
	return append([]string{}, s.started...)
}

func scOther(r *tokenpb.ReportDecisionRequest, chain string) *tokenpb.ReportDecisionRequest {
	r.ChainId = chain
	r.ReportDigest, _ = corecomm.ReportDigest(r)
	return r
}

func scStop(id string) *tokenpb.ReportDecisionRequest {
	r := &tokenpb.ReportDecisionRequest{RobotId: "robot-1", ChainId: "chain-1", TokenId: "stop", Decision: tokenpb.Decision_ESTOP,
		ReasonCode: "ERR_SAFETY", Fatal: true, ReportId: id, ReceiptContractVersion: 1}
	r.ReportDigest, _ = corecomm.ReportDigest(r)
	return r
}

var scOutcomeUnknown = status.Error(codes.Unavailable, corecomm.ReportOutcomeUnknown)

// T-SC-9: the later run has the smaller name; in the earlier run the clock went back between its two reports.
func TestSC9_RunsByTheirStartReportsByTheirNumber(t *testing.T) {
	o := scOutbox(t, &scIssuer{away: true},
		scStamped("a", 1, "agent-a", 1, 3000), scStamped("a", 2, "agent-a", 2, 4000),
		scStamped("z", 3, "agent-z", 1, 9500), scStamped("z", 4, "agent-z", 2, 1000))
	list, err := o.waiting()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range list {
		got = append(got, r.TokenId)
	}
	scWant(t, got, "t3", "t4", "t1", "t2")
}

// scAnswered reports a step on the live path and wants the Issuer's own answer.
func scAnswered(t *testing.T, p *tokenProxy, r *tokenpb.ReportDecisionRequest) {
	t.Helper()
	if out := scReport(t, p, r); !out.Accepted || out.GetReceipt().GetStorage() != tokenpb.StorageLevel_ISSUER_DURABLE {
		t.Fatalf("the gate's answer is not the Issuer's: %v", out)
	}
}

// T-SC-10
func TestSC10_WhatAStepThatJustEndedWaitsFor(t *testing.T) {
	unanswered := status.Error(codes.Unavailable, "not now")
	t.Run("not for another chain", func(t *testing.T) {
		s := &scIssuer{errs: map[string]error{"t9": unanswered}}
		p, _, o := scProxy(t, s, "t1", "t2")
		if err := o.save(scOther(scStamped("o", 9, "agent-a", 1, 1), "chain-2")); err != nil {
			t.Fatal(err)
		}
		scAnswered(t, p, scStep("r", 1))
	})
	t.Run("not for a report whose answer will not change", func(t *testing.T) {
		for name, s := range map[string]*scIssuer{
			"refused": {refuse: map[string]bool{"t1": true}},
			"invalid": {errs: map[string]error{"t1": status.Error(codes.InvalidArgument, "never")}},
		} {
			t.Run(name, func(t *testing.T) {
				p, _, _ := scProxy(t, s, "t1", "t2")
				s.set(func() { s.away = true })
				scReport(t, p, scStep("r", 1))
				s.set(func() { s.away = false })
				scAnswered(t, p, scStep("r", 2))
			})
		}
	})
	t.Run("not for a waiting stop", func(t *testing.T) {
		s := &scIssuer{errs: map[string]error{"stop": unanswered}}
		p, _, o := scProxy(t, s, "t1")
		if err := o.save(scStop("s1")); err != nil {
			t.Fatal(err)
		}
		scAnswered(t, p, scStep("r", 1))
	})
	t.Run("not for a later step", func(t *testing.T) {
		s := &scIssuer{}
		p, _, _ := scProxy(t, s, "t1", "t2")
		s.set(func() { s.away = true })
		scReport(t, p, scStep("r", 1))
		scReport(t, p, scStep("r", 2))
		s.set(func() { s.away, s.errs = false, map[string]error{"t2": unanswered} })
		scAnswered(t, p, scStep("r", 1)) // the gate sends step 1 again
	})
	t.Run("not beyond the gate's deadline", func(t *testing.T) {
		s := &scCalls{}
		p, _, _ := scProxy2(t, s, "t1", "t2")
		s.set(func() { s.away = true })
		scReport(t, p, scStep("r", 1))
		s.cmu.Lock()
		s.silent = true
		s.cmu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		began := time.Now()
		_, _ = p.ReportDecision(ctx, scStep("r", 2))
		if took := time.Since(began); took > time.Second { // the replay loop's own limit is 3 s
			t.Fatalf("the gate gave 200 ms and waited %v", took)
		}
	})
}

// scProxy2 is scProxy over a client that records its calls.
func scProxy2(t *testing.T, s *scCalls, tokens ...string) (*tokenProxy, *tokenMirror, *coreOutbox) {
	t.Helper()
	p, m, o := scProxy(t, &s.scIssuer, tokens...)
	o.mu.Lock()
	o.c = s
	o.mu.Unlock()
	return p, m, o
}

// T-SC-11
func TestSC11_WhichAnswersHoldTheChain(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		goOn bool
	}{
		{"confirmed", nil, true},
		{"refused for good", corecomm.ErrTerminalRejected, true},
		{"invalid", status.Error(codes.InvalidArgument, "x"), true},
		{"conflict", status.Error(codes.AlreadyExists, "x"), true},
		{"outcome unknown", scOutcomeUnknown, false},
		{"unavailable", status.Error(codes.Unavailable, "x"), false},
		{"capacity", status.Error(codes.ResourceExhausted, "x"), false},
		{"deadline", status.Error(codes.DeadlineExceeded, "x"), false},
		{"no usable receipt", corecomm.ErrPending, false},
		{"stepped aside", errStopFirst, false},
	} {
		if got := settledDelivery(c.err); got != c.goOn {
			t.Errorf("%s: the next completion may go = %v, want %v", c.name, got, c.goOn)
		}
	}
}

// T-SC-12
func TestSC12_TheReplayLoopGoesOn(t *testing.T) {
	t.Run("past an unanswered stop", func(t *testing.T) {
		s := &scIssuer{errs: map[string]error{"stop": status.Error(codes.Unavailable, "not now")}}
		o := scOutbox(t, s, scStop("s1"), scStamped("r", 1, "agent-a", 1, 1000), scStamped("r", 2, "agent-a", 2, 2000))
		if !jointWait(5*time.Second, func() bool { return o.pendingCount() == 1 }) {
			t.Fatalf("%d reports wait, want only the stop", o.pendingCount())
		}
		scWant(t, s.got(), "t1", "t2")
	})
	t.Run("past an unreadable file, and says so", func(t *testing.T) {
		s := &scIssuer{away: true}
		o := scOutbox(t, s, scStamped("r", 1, "agent-a", 1, 1000), scStamped("r", 2, "agent-a", 2, 2000))
		if err := os.WriteFile(filepath.Join(o.dir, "0000.pending"), []byte("not a report"), 0o600); err != nil {
			t.Fatal(err)
		}
		s.set(func() { s.away = false })
		if !jointWait(5*time.Second, func() bool { return o.pendingCount() == 1 && !o.healthy() }) {
			t.Fatalf("%d reports wait (want the unreadable one), healthy=%v (want a fault)", o.pendingCount(), o.healthy())
		}
		scWant(t, s.got(), "t1", "t2")
	})
}

// T-SC-13
func TestSC13_ReconcileAndTheAnswersItGets(t *testing.T) {
	list := func(m *tokenMirror) int { m.mu.Lock(); defer m.mu.Unlock(); return len(m.pendingRep) }
	t.Run("refused, a window held", func(t *testing.T) {
		s := &scIssuer{refuse: map[string]bool{"t1": true}}
		p, m, _ := scProxy(t, s, "t2", "t3")
		_ = p
		m.mu.Lock()
		m.pendingRep = []*tokenpb.ReportDecisionRequest{scStep("r", 1)}
		m.mu.Unlock()
		before := s.getCalls.Load()
		m.reconcile()
		if list(m) != 0 || !m.leaseHeld() || s.getCalls.Load() != before {
			t.Fatalf("list %d, window held %v, new requests %d; want 0, true, 0", list(m), m.leaseHeld(), s.getCalls.Load()-before)
		}
	})
	t.Run("refused, no window", func(t *testing.T) {
		s := &scIssuer{refuse: map[string]bool{"t1": true}}
		s.first, s.tokenIDs = 2, []string{"t2"}
		m := newTokenMirror(s, "robot-1", time.Hour)
		m.pendingRep = []*tokenpb.ReportDecisionRequest{scStep("r", 1)}
		m.reconcile()
		if list(m) != 0 || s.getCalls.Load() != 1 {
			t.Fatalf("list %d, requests for a window %d; want 0 and 1", list(m), s.getCalls.Load())
		}
	})
	t.Run("an answer that is no refusal", func(t *testing.T) { // the gate may still send the report again
		for _, e := range []error{status.Error(codes.InvalidArgument, "never"), scOutcomeUnknown} {
			s := &scIssuer{errs: map[string]error{"t1": e}}
			s.first, s.tokenIDs = 3, []string{"t3"}
			m := newTokenMirror(s, "robot-1", time.Hour)
			m.pendingRep = []*tokenpb.ReportDecisionRequest{scStep("r", 1), scStep("r", 2)}
			m.reconcile()
			scWant(t, s.got())
			if list(m) != 2 {
				t.Fatalf("%v: %d reports on the list, want both", e, list(m))
			}
		}
	})
	t.Run("no receipt", func(t *testing.T) {
		s := &scCalls{noProof: true}
		m := newTokenMirror(s, "robot-1", time.Hour)
		m.pendingRep = []*tokenpb.ReportDecisionRequest{scStep("r", 1), scStep("r", 2)}
		m.reconcile()
		scWant(t, s.calls(), "t1")
		if list(m) != 2 {
			t.Fatalf("%d reports on the list, want both", list(m))
		}
	})
}

// T-SC-15: ten completions wait and an eleventh has just ended when the robot stops.
func TestSC15_AStopWaitsForOneDeliveryAtMost(t *testing.T) {
	s := &scCalls{slow: 100 * time.Millisecond}
	var ids []string
	for n := 1; n <= 11; n++ {
		ids = append(ids, fmt.Sprintf("t%d", n))
	}
	p, _, _ := scProxy2(t, s, ids...)
	s.set(func() { s.away = true })
	for n := 1; n <= 10; n++ {
		scReport(t, p, scStep("r", n))
	}
	s.set(func() { s.away = false })
	n0 := len(s.calls())
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, _ = p.ReportDecision(ctx, scStep("r", 11))
	}()
	if !jointWait(3*time.Second, func() bool { return len(s.calls()) >= n0+2 }) {
		t.Fatal("precondition: the waiting completions are not on their way")
	}
	before := len(s.calls())
	scAnswered(t, p, scStop("s1"))
	at := -1
	for i, x := range s.calls() {
		if x == "stop" {
			at = i
			break
		}
	}
	if at < before || at-before > 1 { // one may start between the count and the stop's arrival
		t.Fatalf("%d completions left after the stop was reported and before it was sent, want at most 1: %v", at-before, s.calls()[n0:])
	}
	if !jointWait(10*time.Second, func() bool { return p.f.core.pendingCount() == 0 }) {
		t.Fatalf("%d completions never went after the stop", p.f.core.pendingCount())
	}
}

// T-SC-16
func TestSC16_AWaitingCompletionIsSentOnce(t *testing.T) {
	s := &scCalls{}
	p, _, o := scProxy2(t, s, "t1", "t2", "t3", "t4")
	s.set(func() { s.away = true })
	for n := 1; n <= 3; n++ {
		scReport(t, p, scStep("r", n))
	}
	s.cmu.Lock()
	s.slow = 150 * time.Millisecond // longer than half the replay interval: both senders are at work together
	s.cmu.Unlock()
	time.Sleep(300 * time.Millisecond)
	s.set(func() { s.away = false })
	s.cmu.Lock()
	s.started = nil
	s.cmu.Unlock()
	scReport(t, p, scStep("r", 4))
	scWaitEmpty(t, o)
	n := map[string]int{}
	for _, x := range s.calls() {
		n[x]++
	}
	// a call that began before the link was back may be repeated: count from the first answer
	if n["t2"] != 1 || n["t3"] != 1 {
		t.Fatalf("sent %v, want the waiting completions once each", s.calls())
	}
}
