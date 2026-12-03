// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package hold

import (
	"errors"
	"testing"
	"time"

	tokenv1 "github.com/glowfly/pail/services/proto/tokenv1"

	"github.com/glowfly/pail/adapters/grpc_interposer/internal/gate"
	"github.com/glowfly/pail/adapters/grpc_interposer/internal/gate/abi"
)

// A permit end makes commands stale at once, and waits for a send in progress
// only with its Stop — not while it holds the decision lock. A send that is slow
// to get onto the wire must not freeze the gate: ticks, token updates and
// decisions go on.
func TestASlowSendDoesNotFreezeTheGate(t *testing.T) {
	r := &fakeRobot{}
	h := newHold(r)
	g := &fakeGate{command: permit()}
	w := Wrap(ctx, g, h)
	if _, _, err := w.Decide(gate.Command{}); err != nil {
		t.Fatal(err)
	}
	tk, err := h.Begin()
	if err != nil {
		t.Fatal(err)
	}
	inSend, release := make(chan struct{}), make(chan struct{})
	sendDone := make(chan error, 1)
	go func() {
		sendDone <- h.Send(tk, func(string) error { close(inSend); <-release; return nil })
	}()
	<-inSend
	// the tick ends the permit while that send is still on its way
	g.tick = &abi.TickOutcome{Step: &abi.Outcome{Path: "step", State: "PERMIT", Reason: "OK", Fired: true, StepComplete: true, EffectiveMode: "enforce"}}
	ticked := make(chan struct{})
	go func() { _, _ = w.Tick(0); close(ticked) }()
	// the epoch has moved on without waiting for the send
	deadline := time.Now().Add(time.Second)
	for {
		if _, err := h.BeginAt(tk.Epoch); errors.Is(err, ErrPermitEnded) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the permit end waited for the send before it made later commands stale")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// and the gate is not frozen: another caller gets through the decision lock
	other := make(chan error, 1)
	go func() { other <- w.SetToken(true, &tokenv1.GetActiveTokenResponse{}) }()
	select {
	case <-other:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("a token update waited behind a permit end that was waiting for a send")
	}
	select {
	case <-ticked:
		t.Fatal("the Stop of the permit end did not wait for the send in progress")
	default:
	}
	close(release)
	if err := <-sendDone; err != nil {
		t.Fatal(err)
	}
	<-ticked
	if calls := r.seen(); calls[len(calls)-1] != "stop:s1" {
		t.Fatalf("robot calls %v: want the Stop after the send", calls)
	}
}

// A session start that belongs to a permit that has ended is discarded. A new
// permit that arrived while that start was in flight still gets its own session.
func TestTheNextPermitGetsItsOwnSession(t *testing.T) {
	r := &fakeRobot{startGate: make(chan struct{})}
	h := newHold(r)
	first := make(chan struct{})
	go func() { h.Outcome(ctx, "command", true, "PERMIT/OK"); close(first) }()
	time.Sleep(50 * time.Millisecond)
	h.Outcome(ctx, "recheck", false, "BLOCK/ERR_REVOKED") // the first permit ends while its session is starting
	second := make(chan struct{})
	go func() { h.Outcome(ctx, "command", true, "PERMIT/OK"); close(second) }() // a new permit
	time.Sleep(50 * time.Millisecond)
	close(r.startGate)
	<-first
	<-second
	tk, err := h.Begin()
	if err != nil {
		t.Fatalf("the new permit has no session: %v (robot calls %v)", err, r.seen())
	}
	if tk.SID == "s1" {
		t.Fatalf("the new permit rides on the session started for the ended one: %+v", tk)
	}
}

// Done says whether the permit ended while the forwarded call ran: the caller
// must not treat the robot's answer as belonging to the current permit then.
func TestDoneSaysWhetherThePermitEndedMeanwhile(t *testing.T) {
	r := &fakeRobot{}
	h := newHold(r)
	h.Outcome(ctx, "command", true, "PERMIT/OK")
	tk, _ := h.Begin()
	if stale := h.Done(ctx, tk); stale {
		t.Fatal("Done reports an ended permit while it is held")
	}
	h.Outcome(ctx, "step", false, "PERMIT/OK")
	if stale := h.Done(ctx, tk); !stale {
		t.Fatal("Done does not report that the permit ended")
	}
}

// A call the requester abandoned is followed by a Stop: nobody is waiting for
// that motion any more.
func TestAnAbandonedCallIsFollowedByAStop(t *testing.T) {
	r := &fakeRobot{}
	h := newHold(r)
	h.Outcome(ctx, "command", true, "PERMIT/OK")
	h.Abandoned(ctx, "requester cancelled")
	calls := r.seen()
	if calls[len(calls)-1] != "stop:s1" {
		t.Fatalf("robot calls %v: no Stop under the held session after an abandoned call", calls)
	}
	if h.Current() != "s1" {
		t.Fatal("abandoning one call ended the session of the permit")
	}
}

// The heartbeat is given more time than its period: a robot link that is slower
// than the period is not read as a lost session.
func TestHeartbeatDeadlineFollowsTheWindow(t *testing.T) {
	for _, tc := range []struct{ window, want time.Duration }{
		{2 * time.Second, time.Second},
		{600 * time.Millisecond, 300 * time.Millisecond},
		{90 * time.Millisecond, 50 * time.Millisecond},
		{0, 250 * time.Millisecond},
	} {
		if got := BeatTimeout(tc.window); got != tc.want {
			t.Errorf("BeatTimeout(%v) = %v, want %v", tc.window, got, tc.want)
		}
	}
}
