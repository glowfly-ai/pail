// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// Package hold is the interposer's hold on the robot: the one robot session
// that lives while a PAIL permit does, the safe-state Stop that ends it, and
// the gate every judged command passes on its way to the robot.
//
// The rule it enforces: a judged command reaches the robot only under the
// permit that the gate decided it under, and only with the session of that
// permit. When a permit ends, the epoch moves on and the session is forgotten at
// once, which makes every command not yet sent stale; the Stop that follows
// waits for commands that are being sent, so it goes out after them. Whatever makes the gate unable to
// decide (a tick or a token call that fails), and whatever loses the session (a
// failed heartbeat), is handled the same way: Stop, and nothing judged is
// forwarded until there is a permit and a session again.
package hold

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Robot is what the hold does on the robot side.
type Robot interface {
	// StartSession opens the robot session and returns its id and heartbeat window.
	StartSession(ctx context.Context) (id string, window time.Duration, err error)
	// Heartbeat keeps the session alive.
	Heartbeat(ctx context.Context, id string) error
	// Probe is a read-only call: is the robot link up when no session is held?
	Probe(ctx context.Context) error
	// Stop executes the safe state. sid is the session to send it under; "" sends it
	// without a session.
	Stop(ctx context.Context, sid string) error
}

// Why a judged command is not forwarded although the gate permitted it.
var (
	ErrPermitEnded = errors.New("the permit ended before the command was forwarded")
	ErrNoSession   = errors.New("no robot session is held")
	ErrGateFault   = errors.New("the gate cannot be ticked or told its token")
	ErrShutdown    = errors.New("the interposer is shutting down")
)

// Fault names a way the gate can become unable to decide.
type Fault uint8

const (
	FaultTick  Fault = 1 << iota // pail_gate_tick failed: no deadline and no recheck is applied
	FaultToken                   // pail_gate_set_token failed: the gate does not have the current token view
	FaultPanic                   // a handler panicked: the state of this process is not trusted
)

func (f Fault) String() string {
	switch f {
	case FaultTick:
		return "tick"
	case FaultToken:
		return "set_token"
	case FaultPanic:
		return "panic"
	}
	return "fault"
}

// Ticket is the right to send one judged command: the session it is sent
// under and the permit epoch it was decided in.
type Ticket struct {
	SID   string
	Epoch uint64
}

const (
	callTimeout  = 2 * time.Second
	maxPeriod    = 250 * time.Millisecond
	minPeriod    = 50 * time.Millisecond
	windowFactor = 3
)

// Period is how often a session with the given heartbeat window is
// heartbeated: a third of the window, never slower than 250 ms and never faster
// than 50 ms. A window of zero is treated as unknown.
func Period(window time.Duration) time.Duration {
	if window <= 0 {
		return maxPeriod
	}
	p := window / windowFactor
	if p > maxPeriod {
		return maxPeriod
	}
	if p < minPeriod {
		return minPeriod
	}
	return p
}

// BeatTimeout is how long one heartbeat may take: half the window, and never
// less than the heartbeat period. A robot link that is slower than the period
// is then not read as a lost session; one slower than half the window is.
func BeatTimeout(window time.Duration) time.Duration {
	if window <= 0 {
		return maxPeriod
	}
	if t := window / 2; t > Period(window) {
		return t
	}
	return Period(window)
}

// Hold is safe for concurrent use.
type Hold struct {
	robot Robot
	log   func(kind string, kv map[string]any)

	// fwd orders sends against the Stop of a permit end on the wire: a send holds
	// it shared; the Stop takes it exclusively, so it waits for sends in progress
	// and goes out after them. The epoch itself changes under mu, without waiting.
	fwd sync.RWMutex

	mu       sync.Mutex
	id       string
	window   time.Duration
	epoch    uint64 // moves on at every permit end, session loss and fault
	permit   bool
	faults   Fault
	shutdown bool
	starting chan struct{} // non-nil while a StartSession is in flight
}

// New returns a hold with no permit and no session. log receives the session
// and stop lines of the gate log; it may be nil.
func New(robot Robot, log func(kind string, kv map[string]any)) *Hold {
	if log == nil {
		log = func(string, map[string]any) {}
	}
	return &Hold{robot: robot, log: log}
}

// Current is the session id pass rows are stamped with ("" = none).
func (h *Hold) Current() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.id
}

// Window is the heartbeat window of the held session (0 = none).
func (h *Hold) Window() time.Duration {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.id == "" {
		return 0
	}
	return h.window
}

// Epoch is the current permit epoch.
func (h *Hold) Epoch() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.epoch
}

// Outcome applies one gate outcome: permitActive is the gate's permit_active
// after the decision, what names the outcome in the stop line. Callers that
// need decisions applied in decision order use Wrap, which calls apply under
// the same lock as the gate call.
func (h *Hold) Outcome(ctx context.Context, path string, permitActive bool, what string) {
	h.apply(permitActive)(ctx, path+":"+what)
}

// apply changes the state for one outcome and returns the robot-side work that
// follows from it (a session start, or a Stop). The state change happens here,
// so that outcomes applied in order leave the state in order; the returned
// function does the network calls and must be called exactly once. It holds no
// lock when it returns: a caller may hold its own lock around apply without
// making anyone wait for the robot.
func (h *Hold) apply(permitActive bool) func(ctx context.Context, why string) {
	h.mu.Lock()
	if permitActive {
		if !h.shutdown && h.faults == 0 {
			h.permit = true
		}
		need := h.permit && h.id == ""
		epoch := h.epoch
		h.mu.Unlock()
		if !need {
			return func(context.Context, string) {}
		}
		return func(ctx context.Context, _ string) { h.ensure(ctx, epoch) }
	}
	if !h.permit {
		h.mu.Unlock()
		return func(context.Context, string) {}
	}
	return h.endLocked()
}

// end ends the permit: epoch on, session forgotten, then Stop.
func (h *Hold) end() func(ctx context.Context, why string) {
	h.mu.Lock()
	return h.endLocked()
}

// endLocked is called with mu held and releases it. From here on every command
// not yet sent is stale. The returned function sends the Stop; it takes the
// forwarding lock exclusively first, so the Stop follows every send that had
// already passed its check.
func (h *Hold) endLocked() func(ctx context.Context, why string) {
	old := h.id
	h.id = ""
	h.permit = false
	h.epoch++
	h.mu.Unlock()
	return func(ctx context.Context, why string) {
		h.fwd.Lock()
		defer h.fwd.Unlock()
		h.stop(ctx, old, why)
	}
}

func (h *Hold) stop(ctx context.Context, sid, why string) {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), callTimeout)
	defer cancel()
	err := h.robot.Stop(cctx, sid)
	kv := map[string]any{"why": why, "session": sid, "stop_err": "<nil>"}
	if err != nil {
		kv["stop_err"] = err.Error()
	}
	h.log("stop", kv)
}

// ensure opens the robot session of the permit decided in `epoch`. The RPC
// runs without any lock; a second caller waits for the first one's result
// instead of starting another session. A session that arrives after the permit
// ended is not kept.
func (h *Hold) ensure(ctx context.Context, epoch uint64) {
	h.mu.Lock()
	for {
		if h.id != "" || !h.permit || h.epoch != epoch {
			h.mu.Unlock()
			return
		}
		wait := h.starting
		if wait == nil {
			break
		}
		// Another start is in flight. If it was for this epoch it gives this caller its
		// session; if it was for a permit that has ended it is discarded, and this
		// caller then starts its own.
		h.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return
		}
		h.mu.Lock()
	}
	done := make(chan struct{})
	h.starting = done
	h.mu.Unlock()

	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	id, window, err := h.robot.StartSession(cctx)
	cancel()

	h.mu.Lock()
	h.starting = nil
	kept := false
	if err == nil && id != "" && h.permit && h.epoch == epoch && h.id == "" && h.faults == 0 && !h.shutdown {
		h.id, h.window, kept = id, window, true
	}
	h.mu.Unlock()
	close(done)
	switch {
	case err != nil:
		h.log("session", map[string]any{"event": "upstream_start_failed", "error": err.Error()})
	case kept:
		h.log("session", map[string]any{"event": "upstream_start", "id": id, "window_ms": window.Milliseconds()})
	default:
		h.log("session", map[string]any{"event": "upstream_start_unused", "id": id})
	}
}

// Begin returns the ticket of a command decided now.
func (h *Hold) Begin() (Ticket, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.ticket(h.epoch)
}

// BeginAt returns the ticket of a command decided in `epoch`; a permit that
// ended since then makes it stale, also when another permit has begun.
func (h *Hold) BeginAt(epoch uint64) (Ticket, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.ticket(epoch)
}

func (h *Hold) ticket(epoch uint64) (Ticket, error) {
	switch {
	case h.shutdown:
		return Ticket{}, ErrShutdown
	case h.faults != 0:
		return Ticket{}, ErrGateFault
	case epoch != h.epoch:
		return Ticket{}, ErrPermitEnded
	case h.id == "":
		return Ticket{}, ErrNoSession
	}
	return Ticket{SID: h.id, Epoch: h.epoch}, nil
}

// Send runs send — which must put the command on the wire and return, not wait
// for the robot's answer — unless the ticket's permit has ended. A permit end
// waits for a send in progress, so the Stop of that end follows the command.
func (h *Hold) Send(tk Ticket, send func(sid string) error) error {
	return h.SendWhile(tk, func(sid string, _ func() bool) error { return send(sid) })
}

// SendWhile is Send for a send that can take time before it writes (a stream
// that has to be opened first): `still` tells it whether the ticket's permit is
// still the one in force, so that it can give up instead of writing a command
// whose permit ended while it waited.
func (h *Hold) SendWhile(tk Ticket, send func(sid string, still func() bool) error) error {
	h.fwd.RLock()
	defer h.fwd.RUnlock()
	still := func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return tk.Epoch == h.epoch && h.faults == 0 && !h.shutdown
	}
	if !still() {
		return ErrPermitEnded
	}
	return send(tk.SID, still)
}

// Done is called when a forwarded call has returned. The robot may have
// handled the command after the Stop of a permit that ended meanwhile, so in
// that case Stop is sent again.
//
// It returns whether the permit had ended: the robot's answer then does not
// belong to the permit that is held now, if any. The Stop is sent under whatever
// session is held at that moment, which can be a later permit's — stopping that
// permit's motion as well is the safe direction.
func (h *Hold) Done(ctx context.Context, tk Ticket) (stale bool) {
	h.mu.Lock()
	stale = tk.Epoch != h.epoch
	sid := h.id
	h.mu.Unlock()
	if stale {
		h.stop(ctx, sid, "forwarded_call_returned_after_permit_end")
	}
	return stale
}

// Abandoned is called when the requester gave up on a judged call that was
// already sent (it cancelled, or its deadline passed). Nobody is waiting for
// that motion any more: Stop is sent under the held session. The permit and its
// session are untouched.
func (h *Hold) Abandoned(ctx context.Context, why string) {
	h.mu.Lock()
	sid := h.id
	h.mu.Unlock()
	h.stop(ctx, sid, "abandoned_call:"+why)
}

// Beat heartbeats the held session, or probes the link when there is none, and
// reports whether the robot answered. A heartbeat that fails means the robot no
// longer has the session: it is forgotten, commands in flight become stale and
// Stop is sent without a session.
func (h *Hold) Beat(ctx context.Context) bool {
	h.mu.Lock()
	id, window := h.id, h.window
	h.mu.Unlock()
	cctx, cancel := context.WithTimeout(ctx, BeatTimeout(window))
	defer cancel()
	if id == "" {
		return h.robot.Probe(cctx) == nil
	}
	err := h.robot.Heartbeat(cctx, id)
	if err == nil {
		return true
	}
	h.mu.Lock()
	lost := h.id == id
	if lost {
		h.id = ""
		h.epoch++
	}
	h.mu.Unlock()
	if lost {
		h.log("session", map[string]any{"event": "heartbeat_failed", "id": id, "error": err.Error()})
		func() {
			h.fwd.Lock()
			defer h.fwd.Unlock()
			h.stop(ctx, "", "heartbeat_failed")
		}()
	}
	return false
}

// Fault records that the gate cannot decide. The first fault of an episode
// stops the robot and forgets the session; judged forwards are refused until
// every fault is cleared.
func (h *Hold) Fault(ctx context.Context, f Fault, detail string) {
	h.mu.Lock()
	first := h.faults == 0
	h.faults |= f
	h.mu.Unlock()
	if !first {
		return
	}
	h.end()(ctx, "gate_fault:"+f.String()+" "+detail)
}

// Clear ends one kind of fault. A permit and a session are needed again before
// anything judged is forwarded.
func (h *Hold) Clear(f Fault) {
	h.mu.Lock()
	h.faults &^= f
	h.mu.Unlock()
}

// Shutdown executes the safe state once and refuses every later forward.
func (h *Hold) Shutdown(ctx context.Context) {
	h.mu.Lock()
	h.shutdown = true
	h.mu.Unlock()
	h.end()(ctx, "shutdown")
}

// StopAfterShutdown (0.2.8, list row 36): the last Stop, after the calls in flight at shutdown had their time.
// A command still in flight at the first Stop may have taken effect after it; this one is sent after those calls
// ended or the shutdown's bound passed, with whatever session is still held (none, normally).
func (h *Hold) StopAfterShutdown(ctx context.Context) {
	h.mu.Lock()
	sid := h.id
	h.mu.Unlock()
	h.stop(ctx, sid, "after_shutdown")
}
