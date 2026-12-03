// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package hold

import (
	"errors"
	"testing"

	tokenv1 "github.com/glowfly/pail/services/proto/tokenv1"

	"github.com/glowfly/pail/adapters/grpc_interposer/internal/gate"
	"github.com/glowfly/pail/adapters/grpc_interposer/internal/gate/abi"
)

// fakeGate answers what the test sets and records what it was told.
type fakeGate struct {
	command   *abi.Outcome
	tick      *abi.TickOutcome
	complete  *abi.Outcome
	tickErr   error
	tokenErr  error
	tokens    []bool // the `reachable` of every SetToken call
	observed  []string
	commanded int
}

func (f *fakeGate) Info() *abi.Info { return &abi.Info{} }
func (f *fakeGate) Close()          {}
func (f *fakeGate) SetToken(reachable bool, _ *tokenv1.GetActiveTokenResponse) error {
	f.tokens = append(f.tokens, reachable)
	if reachable {
		return f.tokenErr
	}
	return nil
}
func (f *fakeGate) ObserveSafety(level, source string, _ int64) (*abi.Outcome, error) {
	f.observed = append(f.observed, level+"/"+source)
	return &abi.Outcome{}, nil
}
func (f *fakeGate) ObserveEvidence(string, float64, string, int64) error { return nil }
func (f *fakeGate) Command(gate.Command) (*abi.Outcome, error) {
	f.commanded++
	return f.command, nil
}
func (f *fakeGate) Tick(int64) (*abi.TickOutcome, error) { return f.tick, f.tickErr }
func (f *fakeGate) CompleteStep(string) (*abi.Outcome, error) {
	return f.complete, nil
}

func permit() *abi.Outcome {
	return &abi.Outcome{Path: "command", State: "PERMIT", Reason: "OK", Forward: true, PermitActive: true, EffectiveMode: "enforce"}
}

func ended(path, state, reason string) *abi.Outcome {
	return &abi.Outcome{Path: path, State: state, Reason: reason, PermitActive: false, EffectiveMode: "enforce"}
}

// The decision and the bookkeeping of its permit edge are one step: when Decide
// returns a PERMIT the session exists, and the epoch it returns is the permit's.
func TestDecideAppliesThePermitEdgeBeforeItReturns(t *testing.T) {
	r := &fakeRobot{}
	h := newHold(r)
	g := &fakeGate{command: permit()}
	w := Wrap(ctx, g, h)
	out, epoch, err := w.Decide(gate.Command{Skill: "move"})
	if err != nil || out.GetState() != "PERMIT" {
		t.Fatalf("Decide: %v %v", out, err)
	}
	tk, err := h.BeginAt(epoch)
	if err != nil || tk.SID != "s1" {
		t.Fatalf("BeginAt(decision epoch): %+v %v", tk, err)
	}
	// the tick ends the permit; the decision's epoch is no longer the hold's
	g.tick = &abi.TickOutcome{Step: &abi.Outcome{Path: "step", State: "PERMIT", Reason: "OK", Fired: true, StepComplete: true, PermitActive: false, EffectiveMode: "enforce"}}
	if _, err := w.Tick(0); err != nil {
		t.Fatal(err)
	}
	if _, err := h.BeginAt(epoch); !errors.Is(err, ErrPermitEnded) {
		t.Fatalf("BeginAt(old epoch) after the permit ended: %v, want ErrPermitEnded", err)
	}
	if calls := r.seen(); calls[len(calls)-1] != "stop:s1" {
		t.Fatalf("robot calls %v: the tick's permit end did not stop the robot", calls)
	}
	// a new permit is a new epoch: the old decision cannot ride on it
	if _, _, err := w.Decide(gate.Command{Skill: "move"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.BeginAt(epoch); !errors.Is(err, ErrPermitEnded) {
		t.Fatalf("an old decision was accepted under a new permit: %v", err)
	}
}

// A tick that fails is a gate that decides nothing.
func TestATickErrorStopsTheRobotUntilATickSucceeds(t *testing.T) {
	r := &fakeRobot{}
	h := newHold(r)
	g := &fakeGate{command: permit()}
	w := Wrap(ctx, g, h)
	if _, _, err := w.Decide(gate.Command{}); err != nil {
		t.Fatal(err)
	}
	g.tickErr = errors.New("rc=-3")
	if _, err := w.Tick(0); err == nil {
		t.Fatal("the wrapper hid the tick error")
	}
	if calls := r.seen(); calls[len(calls)-1] != "stop:s1" {
		t.Fatalf("robot calls %v: a failed tick did not stop the robot", calls)
	}
	if _, err := h.Begin(); !errors.Is(err, ErrGateFault) {
		t.Fatalf("Begin after a failed tick: %v, want ErrGateFault", err)
	}
	g.tickErr, g.tick = nil, &abi.TickOutcome{}
	if _, err := w.Tick(0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := w.Decide(gate.Command{}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Begin(); err != nil {
		t.Fatalf("Begin after the tick recovered and a new permit: %v", err)
	}
}

// A token the gate could not take is a token nobody
// checked. The gate is told the lookup went unanswered and the robot is stopped.
func TestASetTokenErrorIsTreatedAsAnUnansweredLookup(t *testing.T) {
	r := &fakeRobot{}
	h := newHold(r)
	g := &fakeGate{command: permit(), tokenErr: errors.New("rc=-2")}
	w := Wrap(ctx, g, h)
	if _, _, err := w.Decide(gate.Command{}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetToken(true, &tokenv1.GetActiveTokenResponse{}); err == nil {
		t.Fatal("the wrapper hid the SetToken error")
	}
	if len(g.tokens) != 2 || g.tokens[0] != true || g.tokens[1] != false {
		t.Fatalf("SetToken calls %v: want the failed one and then an unreachable view", g.tokens)
	}
	if calls := r.seen(); calls[len(calls)-1] != "stop:s1" {
		t.Fatalf("robot calls %v: a failed SetToken did not stop the robot", calls)
	}
	if _, err := h.Begin(); !errors.Is(err, ErrGateFault) {
		t.Fatalf("Begin: %v, want ErrGateFault", err)
	}
	g.tokenErr = nil
	if err := w.SetToken(true, &tokenv1.GetActiveTokenResponse{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := w.Decide(gate.Command{}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Begin(); err != nil {
		t.Fatalf("Begin after SetToken recovered and a new permit: %v", err)
	}
}

// The safety feed of this adapter is the robot link, and it is named as that
// (it does not say that the robot is safe): an answered link is reported to the
// gate as level OK from source VIAM_LINK, an unanswered one is not reported.
func TestLinkFeedIsNamedAsWhatItIs(t *testing.T) {
	r := &fakeRobot{}
	h := newHold(r)
	g := &fakeGate{}
	w := Wrap(ctx, g, h)
	if _, err := w.Link(true, 1000); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Link(false, 2000); err != nil {
		t.Fatal(err)
	}
	if len(g.observed) != 1 || g.observed[0] != "OK/VIAM_LINK" {
		t.Fatalf("safety observations %v, want exactly one OK from VIAM_LINK", g.observed)
	}
	if LinkSource != "VIAM_LINK" {
		t.Fatalf("LinkSource = %q", LinkSource)
	}
}

// A limit of this edition, stated in the README: the wrapper does not tick before a
// command; a command is judged on the state the last periodic tick left.
func TestDecideDoesNotTickFirst(t *testing.T) {
	h := newHold(&fakeRobot{})
	g := &tickCounter{fakeGate: fakeGate{command: ended("command", "BLOCK", "ERR_NO_TOKEN")}}
	w := Wrap(ctx, g, h)
	if _, _, err := w.Decide(gate.Command{}); err != nil {
		t.Fatal(err)
	}
	if g.ticks != 0 || g.commanded != 1 {
		t.Fatalf("Decide made %d ticks and %d commands, want 0 and 1", g.ticks, g.commanded)
	}
}

type tickCounter struct {
	fakeGate
	ticks int
}

func (c *tickCounter) Tick(now int64) (*abi.TickOutcome, error) {
	c.ticks++
	return c.fakeGate.Tick(now)
}
