// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package hold

import (
	"context"
	"sync"

	tokenv1 "github.com/glowfly/pail/services/proto/tokenv1"

	"github.com/glowfly/pail/adapters/grpc_interposer/internal/gate"
	"github.com/glowfly/pail/adapters/grpc_interposer/internal/gate/abi"
)

// LinkSource is the name of this adapter's safety feed. The feed says one
// thing only: the robot link answered. It does not say the robot is safe; the
// robot's own fault or emergency-stop state is not read.
const LinkSource = "VIAM_LINK"

// Gate is the decision library with the hold kept in step: every call into the
// library and the bookkeeping of its outcome happen under one lock, so permit
// edges reach the hold in the order the library decided them. A call that fails
// where the library should have ticked or taken a token becomes a gate fault.
//
// It implements gate.Gate.
type Gate struct {
	mu  sync.Mutex
	g   gate.Gate
	h   *Hold
	ctx context.Context
}

// Wrap binds a gate to a hold. ctx bounds the robot-side calls the hold makes.
func Wrap(ctx context.Context, g gate.Gate, h *Hold) *Gate {
	return &Gate{g: g, h: h, ctx: ctx}
}

type act struct {
	run func(context.Context, string)
	why string
}

// applyLocked books one outcome into the hold. Caller holds w.mu.
func (w *Gate) applyLocked(o *abi.Outcome, acts []act) []act {
	if o == nil || o.GetEffectiveMode() == "observe" {
		return acts
	}
	return append(acts, act{run: w.h.apply(o.GetPermitActive()), why: o.GetPath() + ":" + o.GetState() + "/" + o.GetReason()})
}

func (w *Gate) runAll(acts []act) {
	for _, a := range acts {
		a.run(w.ctx, a.why)
	}
}

// Decide judges one command and returns the outcome together with the permit
// epoch it was decided in. The epoch is what hold.BeginAt takes: a command is
// forwarded only while that epoch is still the hold's.
func (w *Gate) Decide(c gate.Command) (out *abi.Outcome, epoch uint64, err error) {
	var acts []act
	w.locked(func() {
		if out, err = w.g.Command(c); err != nil {
			return
		}
		acts = w.applyLocked(out, nil)
		epoch = w.h.Epoch()
	})
	if err != nil {
		return nil, 0, err
	}
	w.runAll(acts)
	return out, epoch, nil
}

// locked runs f under the decision lock and releases it also when the library
// binding panics: a lock left held would stop every later tick.
func (w *Gate) locked(f func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	f()
}

func (w *Gate) Command(c gate.Command) (*abi.Outcome, error) {
	out, _, err := w.Decide(c)
	return out, err
}

// Tick services the step timer and the recheck. An error means neither ran:
// the robot is stopped and nothing judged is forwarded until a tick succeeds.
func (w *Gate) Tick(nowMs int64) (to *abi.TickOutcome, err error) {
	var acts []act
	w.locked(func() {
		if to, err = w.g.Tick(nowMs); err != nil {
			return
		}
		if r := to.GetRecheck(); r != nil && r.GetState() != "" {
			acts = w.applyLocked(r, acts)
		}
		if s := to.GetStep(); s != nil && (s.GetFired() || s.GetState() != "") {
			acts = w.applyLocked(s, acts)
		}
	})
	if err != nil {
		w.h.Fault(w.ctx, FaultTick, err.Error())
		return nil, err
	}
	w.h.Clear(FaultTick)
	w.runAll(acts)
	return to, nil
}

// SetToken hands the newest lookup result to the library. If the library
// cannot take it, it is told instead that the lookup went unanswered — a token
// nobody checked is not a token — and the robot is stopped until a later result
// is taken.
func (w *Gate) SetToken(reachable bool, resp *tokenv1.GetActiveTokenResponse) error {
	var err error
	w.locked(func() {
		if err = w.g.SetToken(reachable, resp); err != nil {
			_ = w.g.SetToken(false, nil)
		}
	})
	if err != nil {
		w.h.Fault(w.ctx, FaultToken, err.Error())
		return err
	}
	w.h.Clear(FaultToken)
	return nil
}

func (w *Gate) CompleteStep(skill string) (out *abi.Outcome, err error) {
	var acts []act
	w.locked(func() {
		if out, err = w.g.CompleteStep(skill); err == nil {
			acts = w.applyLocked(out, nil)
		}
	})
	w.runAll(acts)
	return out, err
}

func (w *Gate) ObserveSafety(level, source string, observedMs int64) (out *abi.Outcome, err error) {
	var acts []act
	w.locked(func() {
		if out, err = w.g.ObserveSafety(level, source, observedMs); err == nil && out.GetState() != "" {
			acts = w.applyLocked(out, nil)
		}
	})
	w.runAll(acts)
	return out, err
}

// Link feeds the safety input from the robot link. An answered link is level
// OK from LinkSource; an unanswered one is not reported at all, so the feed goes
// absent and the library treats it as stale.
func (w *Gate) Link(answered bool, nowMs int64) (*abi.Outcome, error) {
	if !answered {
		return nil, nil
	}
	return w.ObserveSafety("OK", LinkSource, nowMs)
}

func (w *Gate) ObserveEvidence(objectID string, confidence float64, source string, receivedMs int64) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.g.ObserveEvidence(objectID, confidence, source, receivedMs)
}

func (w *Gate) Info() *abi.Info { return w.g.Info() }

func (w *Gate) Close() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.g.Close()
}
