// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// Package proxy is the requester-facing gRPC server of the interposer:
// every method the requester calls lands in one unknown-service handler,
// is looked up in the treatment table, and is either judged by the gate,
// forwarded as-is, answered locally (sessions), or refused. Bytes are never
// re-encoded on the forwarded path (contract I-3): the codec is raw.
package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/durationpb"

	robotpb "go.viam.com/api/robot/v1"

	"github.com/glowfly/pail/adapters/grpc_interposer/internal/gate"
	"github.com/glowfly/pail/adapters/grpc_interposer/internal/gate/abi"
	"github.com/glowfly/pail/adapters/grpc_interposer/internal/hold"
	"github.com/glowfly/pail/adapters/grpc_interposer/internal/table"
)

// Frame is the raw wire payload of one message — what the codec hands us and
// what we hand upstream, byte for byte.
type Frame struct{ B []byte }

// RawCodec keeps the name "proto" so the content-type on the wire is unchanged
// while the payload is passed through untouched.
type RawCodec struct{}

func (RawCodec) Marshal(v any) ([]byte, error) {
	f, ok := v.(*Frame)
	if !ok {
		return nil, fmt.Errorf("raw codec: %T is not a *Frame", v)
	}
	return f.B, nil
}

func (RawCodec) Unmarshal(data []byte, v any) error {
	f, ok := v.(*Frame)
	if !ok {
		return fmt.Errorf("raw codec: %T is not a *Frame", v)
	}
	f.B = append([]byte(nil), data...)
	return nil
}

func (RawCodec) Name() string { return "proto" }

// SessionIDHeader is the metadata key Viam clients use to tie a request to a
// session ("viam-sid"); the interposer stamps ITS session on forwarded calls.
const SessionIDHeader = "viam-sid"

// Outcome is what the proxy tells the rest of the interposer about a judged
// command, after the gate spoke. The proxy does not decide what to report or
// stop — main does, from the same Outcome (contract I-5 wiring lives there).
type Outcome struct {
	Method   string
	Skill    string
	Measured map[string]float64
	Out      *abi.Outcome
	Forward  bool
}

// Holder is the hold on the robot as the proxy uses it (internal/hold): the
// session forwarded calls are stamped with, and the gate a judged command passes
// on its way to the robot.
type Holder interface {
	// Current is the id of the session the interposer holds with the robot ("" = none).
	Current() string
	// BeginAt returns the right to send a command decided in the given permit epoch.
	BeginAt(epoch uint64) (hold.Ticket, error)
	// SendWhile puts the command on the wire unless its permit has ended; `still`
	// answers that question again while the send is on its way.
	SendWhile(hold.Ticket, func(sid string, still func() bool) error) error
	// Done is called when the robot has answered the forwarded call (or the call's
	// own bound has passed); it says whether the permit ended meanwhile.
	Done(context.Context, hold.Ticket) (stale bool)
	// Abandoned is called when the requester gave up on a call that was already sent.
	Abandoned(ctx context.Context, why string)
}

// Decider is a gate that says which permit epoch it decided a command in
// (hold.Wrap). A gate without it decides in whatever epoch the hold is in.
type Decider interface {
	Decide(gate.Command) (*abi.Outcome, uint64, error)
}

// Deps is everything the proxy needs and nothing it owns.
type Deps struct {
	Table    *table.Table
	Gate     gate.Gate
	Upstream *grpc.ClientConn
	// Hold is required: without it no judged command is forwarded.
	Hold Holder
	// Component is the robot component this interposer serves (the base). A judged
	// request that names another one is refused.
	Component string
	// OnPanic is told when a handler panicked (after the call was refused).
	OnPanic func(recovered any)
	// CallBound is how long the interposer waits for the robot's answer to a
	// judged call, whatever the requester does meanwhile (default 60 s).
	CallBound time.Duration
	// LinkWait is how long a judged command waits for the robot link to be
	// connected before it is refused (default 300 ms).
	LinkWait time.Duration
	// ReportHealthy is contract I-5: an enforcing gate may not forward while
	// reports fail — there would be a decision the ledger never sees.
	ReportHealthy func() bool
	// OnOutcome receives every judged outcome (report, stop-once, gate log).
	OnOutcome func(Outcome)
	// OnComplete receives the completion outcome of a `complete: response` row.
	OnComplete func(Outcome)
	Log        func(kind string, kv map[string]any)
	// HeartbeatWindow is what local sessions promise the requester.
	HeartbeatWindow time.Duration
}

type Proxy struct {
	d        Deps
	descs    sync.Map // method → protoreflect.MessageDescriptor
	localSID atomic.Value
	// Counters for the rig and the tests (G-ADP-17 reads upstreamSessions == 0
	// for requester-originated session calls).
	LocalSessions      atomic.Int64
	LocalHeartbeats    atomic.Int64
	Refused            atomic.Int64
	Judged             atomic.Int64
	Forwarded          atomic.Int64
	ForwardedResponses atomic.Int64

	// newStream opens the stream of one judged call to the robot.
	newStream func(ctx context.Context, method string) (grpc.ClientStream, error)
}

func New(d Deps) *Proxy {
	if d.HeartbeatWindow == 0 {
		d.HeartbeatWindow = 2 * time.Second
	}
	if d.Log == nil {
		d.Log = func(string, map[string]any) {}
	}
	if d.CallBound <= 0 {
		d.CallBound = 60 * time.Second
	}
	if d.LinkWait <= 0 {
		d.LinkWait = 300 * time.Millisecond
	}
	p := &Proxy{d: d}
	p.newStream = func(ctx context.Context, method string) (grpc.ClientStream, error) {
		return d.Upstream.NewStream(ctx, &grpc.StreamDesc{}, method, grpc.ForceCodec(RawCodec{}))
	}
	return p
}

// requesterLeftFirst waits for the first of the two and reports whether the
// requester's call ended before the robot answered.
func requesterLeftFirst(left, answered <-chan struct{}) bool {
	select {
	case <-left:
		// A call's context also ends when the call is over. If the answer is
		// there, that is what happened, whichever of the two was seen first.
		select {
		case <-answered:
			return false
		default:
			return true
		}
	case <-answered:
		return false
	}
}

// errLinkSlow: the stream of a judged call did not open within the link wait.
var errLinkSlow = errors.New("the robot link did not take the command within the link wait")

// errRequesterLeft: the requester's call ended while the gate was judging it; the permitted command is not sent
// (0.2.8, list row 36). Sending it would only be followed by the Stop of an abandoned call.
var errRequesterLeft = errors.New("the requester's call ended before the command was sent")

// unanswered reports whether a judged call ended without the robot's own
// answer: the interposer's bound passed, or the link broke under the call. The
// status codes of those ends are taken for that also when the robot itself
// answered with one of them: a Stop too many is the safe side.
func unanswered(callCtx context.Context, callErr error) bool {
	if callErr == nil {
		return false
	}
	if callCtx.Err() != nil || status.Code(callErr) == codes.Unavailable {
		return true
	}
	// The bound is enforced at both ends of the link; the far end's status can
	// arrive before this end's context says that the bound has passed.
	// 0.2.8 (list row 36): INTERNAL, UNKNOWN and DATA_LOSS are also what a link that broke under the call gives
	// (a reset stream, a truncated frame); they are not taken as the robot's answer either.
	c := status.Code(callErr)
	return c == codes.DeadlineExceeded || c == codes.Canceled || c == codes.Internal || c == codes.Unknown || c == codes.DataLoss
}

// ServerOptions wires the proxy into a grpc.Server: raw codec + the one handler.
func (p *Proxy) ServerOptions() []grpc.ServerOption {
	return []grpc.ServerOption{
		grpc.ForceServerCodec(RawCodec{}),
		grpc.UnknownServiceHandler(p.Handle),
	}
}

func refuse(code codes.Code, why string) error {
	return status.Error(code, "PAIL: "+why)
}

// Handle is the unknown-service handler: one entry for every method. A panic
// below it refuses the call instead of ending the process with the robot moving:
// the owner of the hold is told and decides what the process is still good for.
func (p *Proxy) Handle(srv any, ss grpc.ServerStream) (err error) {
	defer func() {
		if rec := recover(); rec != nil {
			p.Refused.Add(1)
			p.d.Log("refuse", map[string]any{"why": fmt.Sprintf("handler panic: %v", rec)})
			if p.d.OnPanic != nil {
				p.d.OnPanic(rec)
			}
			err = refuse(codes.Internal, "internal error while handling the call — refused")
		}
	}()
	return p.handle(srv, ss)
}

func (p *Proxy) handle(_ any, ss grpc.ServerStream) error {
	method, ok := grpc.MethodFromServerStream(ss)
	if !ok {
		p.Refused.Add(1)
		return refuse(codes.Internal, "no method on stream")
	}
	row, ok := p.d.Table.Lookup(method)
	if !ok {
		p.Refused.Add(1)
		p.d.Log("refuse", map[string]any{"method": method, "why": "not in treatment table"})
		return refuse(codes.PermissionDenied, "method not in the treatment table: "+method)
	}
	switch row.Treat {
	case table.TreatDeny:
		p.Refused.Add(1)
		p.d.Log("refuse", map[string]any{"method": method, "why": "deny row"})
		return refuse(codes.PermissionDenied, "denied by the treatment table (not measurable): "+method)
	case table.TreatSession:
		return p.session(method, ss)
	case table.TreatPass:
		return p.forward(method, ss)
	case table.TreatJudge:
		return p.judge(method, row, ss)
	}
	p.Refused.Add(1)
	return refuse(codes.Internal, "treat vocabulary drift: "+string(row.Treat))
}

// session answers the requester's session RPCs locally. The robot never learns
// this session exists (G-ADP-17): its deadman is the interposer's own session,
// which lives exactly as long as a PAIL permit.
func (p *Proxy) session(method string, ss grpc.ServerStream) error {
	var req Frame
	if err := ss.RecvMsg(&req); err != nil {
		return err
	}
	var resp proto.Message
	switch method {
	case "/viam.robot.v1.RobotService/StartSession":
		id := fmt.Sprintf("pail-local-%d", time.Now().UnixNano())
		p.localSID.Store(id)
		p.LocalSessions.Add(1)
		resp = &robotpb.StartSessionResponse{Id: id, HeartbeatWindow: durationpb.New(p.d.HeartbeatWindow)}
	case "/viam.robot.v1.RobotService/SendSessionHeartbeat":
		p.LocalHeartbeats.Add(1)
		resp = &robotpb.SendSessionHeartbeatResponse{}
	default:
		p.Refused.Add(1)
		return refuse(codes.PermissionDenied, "session row for a method this interposer does not answer: "+method)
	}
	b, err := proto.Marshal(resp)
	if err != nil {
		return err
	}
	p.d.Log("session", map[string]any{"method": method})
	return ss.SendMsg(&Frame{B: b})
}

// upstreamCtx is the context of a call to the robot. Nothing of the requester's
// metadata goes with it — not its authorization, not its session id, not a
// header of its own making: the robot is told only which PAIL session the call
// belongs to. The deadline and cancellation of the requester's call still apply.
func (p *Proxy) upstreamCtx(in context.Context, sid string) context.Context {
	if sid == "" {
		return metadata.NewOutgoingContext(in, metadata.MD{})
	}
	return metadata.NewOutgoingContext(in, metadata.Pairs(SessionIDHeader, sid))
}

// linkReady reports whether the connection to the robot is up, waiting at most
// LinkWait for it. An idle connection is asked to connect.
func (p *Proxy) linkReady(ctx context.Context) (connectivity.State, bool) {
	wait, cancel := context.WithTimeout(ctx, p.d.LinkWait)
	defer cancel()
	for {
		st := p.d.Upstream.GetState()
		if st == connectivity.Ready {
			return st, true
		}
		if st == connectivity.Idle {
			p.d.Upstream.Connect()
		}
		if !p.d.Upstream.WaitForStateChange(wait, st) {
			return p.d.Upstream.GetState(), false
		}
	}
}

func (p *Proxy) currentSession() string {
	if p.d.Hold == nil {
		return ""
	}
	return p.d.Hold.Current()
}

// forward pumps a stream both ways without touching the bytes (pass rows).
func (p *Proxy) forward(method string, ss grpc.ServerStream) error {
	ctx, cancel := context.WithCancel(p.upstreamCtx(ss.Context(), p.currentSession()))
	defer cancel()
	cs, err := p.d.Upstream.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, method, grpc.ForceCodec(RawCodec{}))
	if err != nil {
		return err
	}
	p.Forwarded.Add(1)
	c2s := make(chan error, 1)
	s2c := make(chan error, 1)
	go func() {
		for {
			var f Frame
			if err := ss.RecvMsg(&f); err != nil {
				if err == io.EOF {
					_ = cs.CloseSend()
					c2s <- nil
					return
				}
				c2s <- err
				return
			}
			if err := cs.SendMsg(&f); err != nil {
				c2s <- err
				return
			}
		}
	}()
	go func() {
		for {
			var f Frame
			if err := cs.RecvMsg(&f); err != nil {
				s2c <- err
				return
			}
			p.ForwardedResponses.Add(1)
			if err := ss.SendMsg(&f); err != nil {
				s2c <- err
				return
			}
		}
	}()
	for i := 0; i < 2; i++ {
		select {
		case err := <-c2s:
			if err != nil {
				return err
			}
		case err := <-s2c:
			ss.SetTrailer(cs.Trailer())
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
	return nil
}

// judge is the unary judged path: measure → gate → forward on PERMIT. The
// forwarded bytes are the received bytes (I-3); the response bytes come back
// untouched. A `complete: response` row reports the robot's own completion
// after the upstream call returns (SK-3 robot_report).
func (p *Proxy) judge(method string, row table.Method, ss grpc.ServerStream) error {
	var req Frame
	if err := ss.RecvMsg(&req); err != nil {
		return err
	}
	descV, ok := p.descs.Load(method)
	if !ok {
		d, err := table.RequestDescriptor(method)
		if err != nil {
			p.Refused.Add(1)
			return refuse(codes.Internal, err.Error())
		}
		p.descs.Store(method, d)
		descV = d
	}
	measured, err := table.Inspect(descV.(protoreflect.MessageDescriptor), req.B, row, p.d.Component)
	if err != nil {
		// A request the table cannot account for is not judged as "0" — it is refused
		// as unmeasurable, the same word the gate uses for a name nobody measured.
		p.Refused.Add(1)
		p.d.Log("refuse", map[string]any{"method": method, "why": "unmeasurable: " + err.Error()})
		return refuse(codes.InvalidArgument, "request could not be measured: "+err.Error())
	}
	if p.d.Hold == nil {
		p.Refused.Add(1)
		return refuse(codes.Internal, "no hold on the robot is configured — refusing")
	}
	// A command is judged only when it could be sent right away: a decision must
	// not sit waiting on a link that is still connecting and go out when it is old.
	if st, ok := p.linkReady(ss.Context()); !ok {
		p.Refused.Add(1)
		p.d.Log("refuse", map[string]any{"method": method, "why": "robot link not ready: " + st.String()})
		return refuse(codes.Unavailable, "not forwarded: the robot link is not connected ("+st.String()+")")
	}
	classBit, _ := table.ClassBit(row.Class)
	cmd := gate.Command{Skill: row.Skill, RequestedClass: classBit, Measured: measured,
		LinearNorm: measured["sls.linear_mps"], AngularNorm: measured["sls.angular_rps"]}
	p.Judged.Add(1)
	var out *abi.Outcome
	var epoch uint64
	if dec, ok := p.d.Gate.(Decider); ok {
		out, epoch, err = dec.Decide(cmd)
	} else {
		out, err = p.d.Gate.Command(cmd)
		if e, ok := p.d.Hold.(interface{ Epoch() uint64 }); ok {
			epoch = e.Epoch()
		}
	}
	if err != nil {
		p.Refused.Add(1)
		p.d.Log("refuse", map[string]any{"method": method, "why": "gate error: " + err.Error()})
		return refuse(codes.Internal, "gate did not answer — refusing: "+err.Error())
	}
	forward := out.GetForward()
	if forward && out.GetEffectiveMode() != "observe" && p.d.ReportHealthy != nil && !p.d.ReportHealthy() {
		// Contract I-5: no forwarding while the ledger cannot hear the decision.
		out.Forward = false
		out.State = "BLOCK"
		out.Reason = "ERR_REPORT_UNAVAILABLE"
		forward = false
	}
	oc := Outcome{Method: method, Skill: row.Skill, Measured: measured, Out: out, Forward: forward}
	if p.d.OnOutcome != nil {
		p.d.OnOutcome(oc)
	}
	if !forward {
		p.Refused.Add(1)
		return refuse(codes.PermissionDenied, fmt.Sprintf("%s/%s %s", out.GetState(), out.GetReason(), out.GetDetail()))
	}
	// The gate permitted the command. It is forwarded only under that permit and
	// with that permit's robot session: a permit that ended since the decision, a
	// session that could not be opened, or a gate that can no longer decide, each
	// refuses it here.
	var writing bool // the command's bytes may have left: from here on a failure needs a Stop (0.2.8)
	tk, err := p.d.Hold.BeginAt(epoch)
	if err == nil {
		// The call to the robot is the interposer's own from here on: it does not
		// end when the requester cancels or its deadline passes. The robot may take a
		// command into effect after a Stop that was sent later, and the interposer
		// can only stop it again once the robot has answered — so "the call returned"
		// has to mean "the robot answered", not "the requester left".
		answerCtx := context.WithoutCancel(ss.Context())
		callCtx, cancelCall := context.WithTimeout(answerCtx, p.d.CallBound)
		defer cancelCall()
		var cs grpc.ClientStream
		err = p.d.Hold.SendWhile(tk, func(sid string, still func() bool) error {
			// Opening the stream is bounded by the link wait, not by the bound of the
			// whole call: while a send is on its way, the Stop of a permit that ends
			// has to wait for it.
			opening := time.AfterFunc(p.d.LinkWait, cancelCall)
			var serr error
			cs, serr = p.newStream(p.upstreamCtx(callCtx, sid), method)
			if !opening.Stop() {
				return errLinkSlow
			}
			if serr != nil {
				return serr
			}
			if !still() {
				// The permit ended while the stream was being opened: nothing is written.
				cancelCall()
				return hold.ErrPermitEnded
			}
			if ss.Context().Err() != nil {
				// The requester left while the gate judged: nothing is written (0.2.8, list row 36).
				cancelCall()
				return errRequesterLeft
			}
			writing = true
			if serr = cs.SendMsg(&req); serr != nil {
				return serr
			}
			return cs.CloseSend()
		})
		if err == nil {
			p.Forwarded.Add(1)
			// A requester that gives up on a call that is already at the robot gets the
			// robot stopped: nobody is waiting for that motion any more.
			var abandoned atomic.Bool
			answered := make(chan struct{})
			go func() {
				if requesterLeftFirst(ss.Context().Done(), answered) {
					abandoned.Store(true)
					p.d.Log("abandon", map[string]any{"method": method})
					p.d.Hold.Abandoned(answerCtx, "the requester's call ended before the robot answered")
				}
			}()
			var resp Frame
			callErr := cs.RecvMsg(&resp)
			close(answered)
			// The robot has answered (or the bound passed). If the permit ended while
			// the call ran, the command may have taken effect after that Stop: the hold
			// stops the robot again. The same after an abandoned call's first Stop.
			stale := p.d.Hold.Done(answerCtx, tk)
			if abandoned.Load() || ss.Context().Err() != nil {
				abandoned.Store(true)
				p.d.Hold.Abandoned(answerCtx, "the robot answered after the requester's call ended")
			} else if unanswered(callCtx, callErr) {
				// Nobody knows what the robot did with the command: it is stopped,
				// although the requester is still there to be told.
				p.d.Log("unanswered", map[string]any{"method": method, "error": callErr.Error()})
				p.d.Hold.Abandoned(answerCtx, "the call ended without the robot's answer")
			}
			if callErr != nil {
				return callErr
			}
			p.ForwardedResponses.Add(1)
			if err := ss.SendMsg(&resp); err != nil {
				return err
			}
			if row.Complete == "response" && !stale && !abandoned.Load() {
				// The blocking RPC returned under the permit it was sent under: the robot
				// says the motion is done. The gate decides whether that is this row's
				// signal (SK-3 rules); main reports it. An answer that came after its
				// permit ended, or that nobody waited for, completes nothing: the step
				// that is active then is another one.
				if co, err := p.d.Gate.CompleteStep(row.Skill); err == nil && p.d.OnComplete != nil {
					p.d.OnComplete(Outcome{Method: method, Skill: row.Skill, Out: co, Forward: false})
				}
			}
			return nil
		}
	}
	if writing {
		// The send failed after the command's bytes may have left (0.2.8, list row 36): nobody knows whether the
		// robot took it, so it is stopped.
		p.d.Log("unanswered", map[string]any{"method": method, "error": err.Error()})
		p.d.Hold.Abandoned(context.Background(), "the send failed; the robot may have the command")
	}
	p.Refused.Add(1)
	p.d.Log("refuse", map[string]any{"method": method, "why": "not forwarded: " + err.Error()})
	switch {
	case errors.Is(err, errRequesterLeft):
		return refuse(codes.Canceled, "not forwarded: "+err.Error())
	case errors.Is(err, errLinkSlow):
		return refuse(codes.Unavailable, "not forwarded: "+err.Error())
	case errors.Is(err, hold.ErrPermitEnded):
		return refuse(codes.PermissionDenied, "not forwarded: the permit ended before the command was sent")
	case errors.Is(err, hold.ErrNoSession):
		return refuse(codes.Unavailable, "not forwarded: no robot session is held")
	case errors.Is(err, hold.ErrGateFault), errors.Is(err, hold.ErrShutdown):
		return refuse(codes.Unavailable, "not forwarded: "+err.Error())
	}
	return err
}
