// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package hold

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/glowfly/pail/adapters/grpc_interposer/internal/gate"
)

// A send can ask, while it runs, whether its permit is still the one in force:
// a permit that ended after the send began says no, before the Stop of that end
// is sent (that Stop waits for the send).
func TestASendCanSeeThatItsPermitEnded(t *testing.T) {
	r := &fakeRobot{}
	h := newHold(r)
	w := Wrap(ctx, &fakeGate{command: permit()}, h)
	if _, _, err := w.Decide(gate.Command{}); err != nil {
		t.Fatal(err)
	}
	tk, err := h.Begin()
	if err != nil {
		t.Fatal(err)
	}
	var first, later bool
	ended := make(chan struct{})
	err = h.SendWhile(tk, func(_ string, still func() bool) error {
		first = still()
		go func() { h.Outcome(ctx, "step", false, "PERMIT/OK"); close(ended) }()
		for deadline := time.Now().Add(time.Second); h.Epoch() == tk.Epoch && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
		later = still()
		if n := count(r.seen(), "stop"); n != 0 {
			t.Errorf("%d Stops were sent while the send was still running", n)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !first || later {
		t.Fatalf("still() = %v at the start and %v after the permit ended, want true and false", first, later)
	}
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Fatal("the permit's end did not finish after the send returned")
	}
}

type panickyStop struct {
	*fakeRobot
	armed bool
}

func (p *panickyStop) Stop(c context.Context, sid string) error {
	if p.armed {
		p.armed = false
		panic("the robot client broke")
	}
	return p.fakeRobot.Stop(c, sid)
}

// A Stop that breaks while a lost heartbeat is handled must not leave the
// forwarding lock held: later sends and later Stops would wait for ever.
func TestABrokenStopAfterALostHeartbeatDoesNotLockForwarding(t *testing.T) {
	r := &panickyStop{fakeRobot: &fakeRobot{}}
	h := newHold(r)
	w := Wrap(ctx, &fakeGate{command: permit()}, h)
	if _, _, err := w.Decide(gate.Command{}); err != nil {
		t.Fatal(err)
	}
	r.fakeRobot.beatErr = errors.New("no such session")
	r.armed = true
	func() {
		defer func() { _ = recover() }()
		h.Beat(ctx)
	}()
	r.fakeRobot.beatErr = nil
	done := make(chan error, 1)
	go func() {
		if _, _, err := w.Decide(gate.Command{}); err != nil {
			done <- err
			return
		}
		tk, err := h.Begin()
		if err != nil {
			done <- err
			return
		}
		done <- h.Send(tk, func(string) error { return nil })
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("a send after the broken Stop never got the forwarding lock")
	}
}
