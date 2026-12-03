// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package hold

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

// fakeRobot records every call that would reach the robot, in order.
type fakeRobot struct {
	mu        sync.Mutex
	calls     []string
	startErr  error
	beatErr   error
	stopErr   error
	nextID    int
	window    time.Duration
	startGate chan struct{} // when set, StartSession blocks until it is closed
}

func (f *fakeRobot) note(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, s)
}

func (f *fakeRobot) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeRobot) StartSession(ctx context.Context) (string, time.Duration, error) {
	if f.startGate != nil {
		select {
		case <-f.startGate:
		case <-ctx.Done():
			return "", 0, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.startErr != nil {
		f.calls = append(f.calls, "start:err")
		return "", 0, f.startErr
	}
	f.nextID++
	id := fmt.Sprintf("s%d", f.nextID)
	f.calls = append(f.calls, "start:"+id)
	w := f.window
	if w == 0 {
		w = 2 * time.Second
	}
	return id, w, nil
}

func (f *fakeRobot) Heartbeat(_ context.Context, id string) error {
	f.note("beat:" + id)
	return f.beatErr
}

func (f *fakeRobot) Probe(context.Context) error {
	f.note("probe")
	return nil
}

func (f *fakeRobot) Stop(_ context.Context, sid string) error {
	f.note("stop:" + sid)
	return f.stopErr
}

func newHold(r Robot) *Hold {
	return New(r, func(string, map[string]any) {})
}

func count(calls []string, prefix string) int {
	n := 0
	for _, c := range calls {
		if len(c) >= len(prefix) && c[:len(prefix)] == prefix {
			n++
		}
	}
	return n
}

var ctx = context.Background()

// A permit opens one robot session; a judged forward runs with that session.
func TestPermitOpensASessionAndForwardsWithIt(t *testing.T) {
	r := &fakeRobot{}
	h := newHold(r)
	h.Outcome(ctx, "command", true, "PERMIT/OK")
	h.Outcome(ctx, "command", true, "PERMIT/OK")
	if got := count(r.seen(), "start:"); got != 1 {
		t.Fatalf("%d sessions started for one permit", got)
	}
	tk, err := h.Begin()
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	sent := ""
	if err := h.Send(tk, func(sid string) error { sent = sid; return nil }); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if sent != "s1" || h.Current() != "s1" {
		t.Fatalf("forwarded with session %q, current %q, want s1", sent, h.Current())
	}
}

// The gate said PERMIT, then the permit ended before the
// command was sent. The command must not be sent, and Stop must have been.
func TestAPermitThatEndedBeforeTheSendIsNotForwarded(t *testing.T) {
	r := &fakeRobot{}
	h := newHold(r)
	h.Outcome(ctx, "command", true, "PERMIT/OK")
	tk, err := h.Begin()
	if err != nil {
		t.Fatal(err)
	}
	h.Outcome(ctx, "step", false, "PERMIT/OK") // the tick fires the step deadline
	called := false
	err = h.Send(tk, func(string) error { called = true; return nil })
	if !errors.Is(err, ErrPermitEnded) {
		t.Fatalf("Send after the permit ended: %v, want ErrPermitEnded", err)
	}
	if called {
		t.Fatal("the command was sent after the permit ended")
	}
	calls := r.seen()
	if calls[len(calls)-1] != "stop:s1" {
		t.Fatalf("robot calls %v: the last one is not the Stop of the ended permit", calls)
	}
	if h.Current() != "" {
		t.Fatalf("a session is still held after the permit ended: %q", h.Current())
	}
}

// A send that started before the permit end completes before Stop is sent: the
// robot never receives Stop first and the command after it.
func TestStopWaitsForASendInProgress(t *testing.T) {
	r := &fakeRobot{}
	h := newHold(r)
	h.Outcome(ctx, "command", true, "PERMIT/OK")
	tk, _ := h.Begin()
	inSend, release := make(chan struct{}), make(chan struct{})
	sendDone := make(chan error, 1)
	go func() {
		sendDone <- h.Send(tk, func(sid string) error {
			close(inSend)
			<-release
			r.note("drive:" + sid)
			return nil
		})
	}()
	<-inSend
	ended := make(chan struct{})
	go func() {
		h.Outcome(ctx, "recheck", false, "BLOCK/ERR_ISSUER_UNREACHABLE")
		close(ended)
	}()
	select {
	case <-ended:
		t.Fatal("the permit end did not wait for the send in progress")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err := <-sendDone; err != nil {
		t.Fatalf("Send: %v", err)
	}
	<-ended
	calls := r.seen()
	if len(calls) < 3 || calls[len(calls)-2] != "drive:s1" || calls[len(calls)-1] != "stop:s1" {
		t.Fatalf("robot calls %v: want the drive command and then Stop", calls)
	}
}

// The robot may handle two calls in either order even when they were sent in
// order. When a forwarded call returns and the permit ended meanwhile, Stop is
// sent once more.
func TestStopIsRepeatedWhenAForwardedCallOutlivesThePermit(t *testing.T) {
	r := &fakeRobot{}
	h := newHold(r)
	h.Outcome(ctx, "command", true, "PERMIT/OK")
	tk, _ := h.Begin()
	if err := h.Send(tk, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	h.Done(ctx, tk)
	if got := count(r.seen(), "stop:"); got != 0 {
		t.Fatalf("Stop sent although the permit is still held: %v", r.seen())
	}
	h.Outcome(ctx, "step", false, "PERMIT/OK")
	h.Done(ctx, tk)
	if got := count(r.seen(), "stop:"); got != 2 {
		t.Fatalf("%d Stops, want 2 (the permit end and the late return): %v", got, r.seen())
	}
}

// Without a robot session nothing judged is forwarded, and
// the safe state is still executed when the permit ends (without a session id).
func TestNoSessionNoForward(t *testing.T) {
	r := &fakeRobot{startErr: errors.New("unavailable")}
	h := newHold(r)
	h.Outcome(ctx, "command", true, "PERMIT/OK")
	if _, err := h.Begin(); !errors.Is(err, ErrNoSession) {
		t.Fatalf("Begin without a session: %v, want ErrNoSession", err)
	}
	h.Outcome(ctx, "step", false, "PERMIT/OK")
	calls := r.seen()
	if calls[len(calls)-1] != "stop:" {
		t.Fatalf("robot calls %v: the permit end did not send a Stop without a session id", calls)
	}
	// a later permit tries again
	r.mu.Lock()
	r.startErr = nil
	r.mu.Unlock()
	h.Outcome(ctx, "command", true, "PERMIT/OK")
	if _, err := h.Begin(); err != nil {
		t.Fatalf("Begin after the robot answered again: %v", err)
	}
}

// A gate that cannot be ticked or told its token decides
// nothing. The hold stops the robot and refuses judged forwards until both work.
func TestGateFaultStopsAndRefuses(t *testing.T) {
	r := &fakeRobot{}
	h := newHold(r)
	h.Outcome(ctx, "command", true, "PERMIT/OK")
	h.Fault(ctx, FaultTick, "rc=-3")
	if calls := r.seen(); calls[len(calls)-1] != "stop:s1" {
		t.Fatalf("robot calls %v: a tick fault did not stop the robot", calls)
	}
	if _, err := h.Begin(); !errors.Is(err, ErrGateFault) {
		t.Fatalf("Begin under a tick fault: %v, want ErrGateFault", err)
	}
	h.Fault(ctx, FaultTick, "rc=-3") // repeated faults do not repeat the Stop
	if got := count(r.seen(), "stop:"); got != 1 {
		t.Fatalf("%d Stops for one fault episode", got)
	}
	h.Fault(ctx, FaultToken, "rc=-2")
	h.Clear(FaultTick)
	if _, err := h.Begin(); !errors.Is(err, ErrGateFault) {
		t.Fatalf("Begin while the token fault is still set: %v, want ErrGateFault", err)
	}
	h.Clear(FaultToken)
	h.Outcome(ctx, "command", true, "PERMIT/OK")
	if _, err := h.Begin(); err != nil {
		t.Fatalf("Begin after both faults cleared and a new permit: %v", err)
	}
}

// A failed heartbeat means the robot no longer has the session: nothing judged
// is forwarded, and a Stop is sent without a session id.
func TestHeartbeatFailureDropsTheSession(t *testing.T) {
	r := &fakeRobot{}
	h := newHold(r)
	h.Outcome(ctx, "command", true, "PERMIT/OK")
	r.mu.Lock()
	r.beatErr = errors.New("session expired")
	r.mu.Unlock()
	if ok := h.Beat(ctx); ok {
		t.Fatal("Beat reports the link up although the heartbeat failed")
	}
	if _, err := h.Begin(); !errors.Is(err, ErrNoSession) {
		t.Fatalf("Begin after a failed heartbeat: %v, want ErrNoSession", err)
	}
	calls := r.seen()
	if calls[len(calls)-1] != "stop:" {
		t.Fatalf("robot calls %v: no Stop after the heartbeat failed", calls)
	}
}

// Without a session the heartbeat is a read-only probe of the link.
func TestBeatProbesWithoutASession(t *testing.T) {
	r := &fakeRobot{}
	h := newHold(r)
	if !h.Beat(ctx) {
		t.Fatal("Beat reports the link down although the probe answered")
	}
	if calls := r.seen(); len(calls) != 1 || calls[0] != "probe" {
		t.Fatalf("robot calls %v, want one probe", calls)
	}
}

// A session start that hangs does not make anyone else wait.
func TestAHangingSessionStartBlocksNobodyElse(t *testing.T) {
	r := &fakeRobot{startGate: make(chan struct{})}
	h := newHold(r)
	started := make(chan struct{})
	go func() {
		h.Outcome(ctx, "command", true, "PERMIT/OK")
		close(started)
	}()
	time.Sleep(50 * time.Millisecond)
	done := make(chan string, 1)
	go func() { done <- h.Current() }()
	select {
	case sid := <-done:
		if sid != "" {
			t.Fatalf("a session id exists before StartSession returned: %q", sid)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("Current waited for the hanging StartSession")
	}
	close(r.startGate)
	<-started
}

// A permit that ended while its session was still starting does not keep it.
func TestASessionThatArrivesAfterThePermitEndedIsNotKept(t *testing.T) {
	r := &fakeRobot{startGate: make(chan struct{})}
	h := newHold(r)
	started := make(chan struct{})
	go func() {
		h.Outcome(ctx, "command", true, "PERMIT/OK")
		close(started)
	}()
	time.Sleep(50 * time.Millisecond)
	h.Outcome(ctx, "recheck", false, "BLOCK/ERR_REVOKED")
	close(r.startGate)
	<-started
	if h.Current() != "" {
		t.Fatalf("a session opened for an ended permit is held: %q", h.Current())
	}
	if _, err := h.Begin(); !errors.Is(err, ErrNoSession) {
		t.Fatalf("Begin: %v, want ErrNoSession", err)
	}
}

// The heartbeat period follows the robot's window.
func TestHeartbeatPeriodFollowsTheWindow(t *testing.T) {
	for _, tc := range []struct{ window, want time.Duration }{
		{2 * time.Second, 250 * time.Millisecond},
		{600 * time.Millisecond, 200 * time.Millisecond},
		{90 * time.Millisecond, 50 * time.Millisecond},
		{0, 250 * time.Millisecond},
	} {
		if got := Period(tc.window); got != tc.want {
			t.Errorf("Period(%v) = %v, want %v", tc.window, got, tc.want)
		}
	}
}

// Shutdown executes the safe state.
func TestShutdownStopsTheRobot(t *testing.T) {
	r := &fakeRobot{}
	h := newHold(r)
	h.Outcome(ctx, "command", true, "PERMIT/OK")
	h.Shutdown(ctx)
	calls := r.seen()
	if calls[len(calls)-1] != "stop:s1" || h.Current() != "" {
		t.Fatalf("robot calls %v, session %q: shutdown did not stop and drop", calls, h.Current())
	}
	if _, err := h.Begin(); err == nil {
		t.Fatal("a judged forward is possible after shutdown")
	}
	// a hold that never had a permit still sends one Stop at shutdown
	r2 := &fakeRobot{}
	h2 := newHold(r2)
	h2.Shutdown(ctx)
	if got := count(r2.seen(), "stop:"); got != 1 {
		t.Fatalf("%d Stops at the shutdown of an idle hold, want 1", got)
	}
}
