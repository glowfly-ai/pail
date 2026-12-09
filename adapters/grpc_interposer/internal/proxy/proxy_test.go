// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package proxy

import (
	"context"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"

	commonpb "go.viam.com/api/common/v1"
	basepb "go.viam.com/api/component/base/v1"
	robotpb "go.viam.com/api/robot/v1"

	tokenv1 "github.com/glowfly/pail/services/proto/tokenv1"

	"github.com/glowfly/pail/adapters/grpc_interposer/internal/gate"
	"github.com/glowfly/pail/adapters/grpc_interposer/internal/gate/abi"
	"github.com/glowfly/pail/adapters/grpc_interposer/internal/hold"
	"github.com/glowfly/pail/adapters/grpc_interposer/internal/table"
)

// ---- a fake robot: records what it received, byte for byte ------------------------------

type fakeRobot struct {
	lastSetVelocity atomic.Pointer[basepb.SetVelocityRequest]
	lastSID         atomic.Value
	sessions        atomic.Int64
	heartbeats      atomic.Int64
	stops           atomic.Int64
	calls           atomic.Int64
	mdMu            sync.Mutex
	md              []metadata.MD
	// For the cases of proxy_cancel_test.go: a drive call announces itself on
	// `entered` and waits on `hold` before it takes effect; `events` is the order
	// in which things took effect at the robot (shared with the hold's Stop).
	entered chan struct{}
	hold    chan struct{}
	events  *eventLog
	// moveStraight answers MoveStraight when set (the fake has no such motion otherwise).
	moveStraight bool
	// answerErr, when set, is what SetVelocity answers after it took effect (0.2.8 cases).
	answerErr error
}

type eventLog struct {
	mu   sync.Mutex
	list []string
}

func (e *eventLog) add(s string) {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.list = append(e.list, s)
}

func (e *eventLog) seen() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.list...)
}

// gate makes a drive call wait until the test lets it take effect.
func (f *fakeRobot) gate() {
	if f.entered != nil {
		f.entered <- struct{}{}
	}
	if f.hold != nil {
		<-f.hold
	}
}

func (f *fakeRobot) sid(ctx context.Context) {
	f.calls.Add(1)
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		f.mdMu.Lock()
		f.md = append(f.md, md.Copy())
		f.mdMu.Unlock()
		if v := md.Get(SessionIDHeader); len(v) > 0 {
			f.lastSID.Store(v[0])
		}
	}
}

func (f *fakeRobot) metadataSeen() []metadata.MD {
	f.mdMu.Lock()
	defer f.mdMu.Unlock()
	return append([]metadata.MD(nil), f.md...)
}

// holdRobot is the robot side of the hold in these tests: the session the
// interposer holds is "pail-upstream-1".
type holdRobot struct {
	startErr error
	stops    atomic.Int64
	events   *eventLog
}

func (h *holdRobot) StartSession(context.Context) (string, time.Duration, error) {
	if h.startErr != nil {
		return "", 0, h.startErr
	}
	return "pail-upstream-1", 2 * time.Second, nil
}
func (h *holdRobot) Heartbeat(context.Context, string) error { return nil }
func (h *holdRobot) Probe(context.Context) error             { return nil }
func (h *holdRobot) Stop(context.Context, string) error {
	h.stops.Add(1)
	h.events.add("stop")
	return nil
}

// The two services are registered through two wrappers: embedding both
// Unimplemented structs in one type makes GetStatus ambiguous.
type fakeBase struct {
	basepb.UnimplementedBaseServiceServer
	*fakeRobot
}
type fakeRobotSvc struct {
	robotpb.UnimplementedRobotServiceServer
	*fakeRobot
}

func (f fakeBase) SetVelocity(ctx context.Context, r *basepb.SetVelocityRequest) (*basepb.SetVelocityResponse, error) {
	f.sid(ctx)
	f.gate()
	f.lastSetVelocity.Store(proto.Clone(r).(*basepb.SetVelocityRequest))
	f.events.add("velocity")
	if f.answerErr != nil {
		return nil, f.answerErr
	}
	return &basepb.SetVelocityResponse{}, nil
}
func (f fakeBase) MoveStraight(ctx context.Context, r *basepb.MoveStraightRequest) (*basepb.MoveStraightResponse, error) {
	if !f.moveStraight {
		return f.UnimplementedBaseServiceServer.MoveStraight(ctx, r)
	}
	f.sid(ctx)
	f.gate()
	f.events.add("moved")
	return &basepb.MoveStraightResponse{}, nil
}
func (f fakeBase) Stop(ctx context.Context, r *basepb.StopRequest) (*basepb.StopResponse, error) {
	f.stops.Add(1)
	return &basepb.StopResponse{}, nil
}
func (f fakeBase) IsMoving(ctx context.Context, r *basepb.IsMovingRequest) (*basepb.IsMovingResponse, error) {
	f.sid(ctx)
	return &basepb.IsMovingResponse{IsMoving: true}, nil
}
func (f fakeRobotSvc) StartSession(ctx context.Context, r *robotpb.StartSessionRequest) (*robotpb.StartSessionResponse, error) {
	f.sessions.Add(1)
	return &robotpb.StartSessionResponse{Id: "robot-side"}, nil
}
func (f fakeRobotSvc) SendSessionHeartbeat(ctx context.Context, r *robotpb.SendSessionHeartbeatRequest) (*robotpb.SendSessionHeartbeatResponse, error) {
	f.heartbeats.Add(1)
	return &robotpb.SendSessionHeartbeatResponse{}, nil
}

// ---- a stub gate: PERMIT under 1.0 m/s, BLOCK ERR_CONSTRAINT above ------------------------

type stubGate struct {
	last     atomic.Pointer[gate.Command]
	complete atomic.Int64
}

func (s *stubGate) Info() *abi.Info                                      { return &abi.Info{GateMode: "enforce"} }
func (s *stubGate) SetToken(bool, *tokenv1.GetActiveTokenResponse) error { return nil }
func (s *stubGate) ObserveSafety(string, string, int64) (*abi.Outcome, error) {
	return &abi.Outcome{}, nil
}
func (s *stubGate) ObserveEvidence(string, float64, string, int64) error { return nil }
func (s *stubGate) Command(c gate.Command) (*abi.Outcome, error) {
	s.last.Store(&c)
	if c.Measured["sls.linear_mps"] > 1.0 {
		return &abi.Outcome{Path: "command", State: "BLOCK", Reason: "ERR_CONSTRAINT", Report: true, EffectiveMode: "enforce",
			Detail: "sls.linear_mps over"}, nil
	}
	return &abi.Outcome{Path: "command", State: "PERMIT", Reason: "OK", Forward: true, Report: true, EffectiveMode: "enforce", PermitActive: true}, nil
}
func (s *stubGate) Tick(int64) (*abi.TickOutcome, error) { return &abi.TickOutcome{}, nil }
func (s *stubGate) CompleteStep(string) (*abi.Outcome, error) {
	s.complete.Add(1)
	return &abi.Outcome{Path: "complete", State: "PERMIT", Reason: "OK", Report: true, StepComplete: true, Detail: "complete:robot_report"}, nil
}
func (s *stubGate) Close() {}

const tableText = `version: 1
methods:
  /viam.component.base.v1.BaseService/SetVelocity:
    treat: judge
    skill: move
    class: MOVE
    component: name
    measures:
      sls.linear_mps: {field: linear.y, scale: 0.001}
      sls.angular_rps: {field: angular.z, scale: 0.017453292519943295}
  /viam.component.base.v1.BaseService/MoveStraight:
    treat: judge
    skill: move_straight
    class: MOVE
    complete: response
    component: name
    carry: [distance_mm]
    measures:
      sls.linear_mps: {field: mm_per_sec, scale: 0.001}
  /viam.component.base.v1.BaseService/Stop:
    treat: pass
  /viam.component.base.v1.BaseService/IsMoving:
    treat: pass
  /viam.component.base.v1.BaseService/SetPower:
    treat: deny
  /viam.robot.v1.RobotService/StartSession:
    treat: session
  /viam.robot.v1.RobotService/SendSessionHeartbeat:
    treat: session
`

type rig struct {
	robot     *fakeRobot
	gate      *stubGate
	proxy     *Proxy
	client    *grpc.ClientConn
	outcomes  []Outcome
	healthy   atomic.Bool
	hold      *hold.Hold
	holdRobot *holdRobot
	onOutcome func(Outcome)
	panics    atomic.Int64
	abandons  atomic.Int64 // "abandon" lines of the proxy's log: a requester left a call that was at the robot
}

// rigOpt varies the rig for the cases of proxy_hold_test.go.
type rigOpt struct {
	startErr     error     // the robot refuses the interposer's session
	gate         gate.Gate // a gate other than the stub
	blocking     bool      // drive calls wait at the robot until the test releases them
	moveStraight bool      // the fake robot answers MoveStraight
	hangingDial  bool      // the robot link never finishes connecting
}

func newRig(t *testing.T) *rig { return newRigWith(t, rigOpt{}) }

func newRigWith(t *testing.T, opt rigOpt) *rig {
	t.Helper()
	events := &eventLog{}
	r := &rig{robot: &fakeRobot{events: events, moveStraight: opt.moveStraight}, gate: &stubGate{}, holdRobot: &holdRobot{startErr: opt.startErr, events: events}}
	if opt.blocking {
		r.robot.entered, r.robot.hold = make(chan struct{}, 8), make(chan struct{})
	}
	r.healthy.Store(true)
	r.hold = hold.New(r.holdRobot, nil)
	var g gate.Gate = r.gate
	if opt.gate != nil {
		g = opt.gate
	}
	wrapped := hold.Wrap(context.Background(), g, r.hold)
	// upstream (the robot)
	up := bufconn.Listen(1 << 20)
	us := grpc.NewServer()
	basepb.RegisterBaseServiceServer(us, fakeBase{fakeRobot: r.robot})
	robotpb.RegisterRobotServiceServer(us, fakeRobotSvc{fakeRobot: r.robot})
	go us.Serve(up)
	t.Cleanup(us.Stop)
	upConn, err := grpc.NewClient("passthrough:///robot", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			if opt.hangingDial {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return up.Dial()
		}))
	if err != nil {
		t.Fatal(err)
	}
	tb, err := table.Parse([]byte(tableText))
	if err != nil {
		t.Fatal(err)
	}
	r.proxy = New(Deps{
		Table: tb, Gate: wrapped, Hold: r.hold, Component: "base1", Upstream: upConn,
		ReportHealthy: func() bool { return r.healthy.Load() },
		OnOutcome: func(o Outcome) {
			r.outcomes = append(r.outcomes, o)
			if r.onOutcome != nil {
				r.onOutcome(o)
			}
		},
		OnComplete: func(o Outcome) { r.outcomes = append(r.outcomes, o) },
		OnPanic:    func(any) { r.panics.Add(1) },
		Log: func(kind string, _ map[string]any) {
			if kind == "abandon" {
				r.abandons.Add(1)
			}
		},
	})
	// the interposer (requester-facing)
	pl := bufconn.Listen(1 << 20)
	ps := grpc.NewServer(r.proxy.ServerOptions()...)
	go ps.Serve(pl)
	t.Cleanup(ps.Stop)
	r.client, err = grpc.NewClient("passthrough:///interposer", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return pl.Dial() }))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func ctx() context.Context {
	c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	go func() { <-c.Done(); cancel() }()
	return c
}

// PAIL-CASE: proxy_judge_forwards_bytes_on_permit
// I-2/I-3: a PERMIT forwards the request byte-identical, stamped with PAIL's
// upstream session, and the response comes back; the outcome is reported.
func TestJudgeForwardsOnPermit(t *testing.T) {
	r := newRig(t)
	bc := basepb.NewBaseServiceClient(r.client)
	req := &basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{Y: 300}, Angular: &commonpb.Vector3{Z: 10},
		Extra: nil}
	if _, err := bc.SetVelocity(metadata.AppendToOutgoingContext(ctx(), SessionIDHeader, "requester-sid"), req); err != nil {
		t.Fatal(err)
	}
	got := r.robot.lastSetVelocity.Load()
	if got == nil || !proto.Equal(got, req) {
		t.Fatalf("robot received %v, want %v", got, req)
	}
	if sid, _ := r.robot.lastSID.Load().(string); sid != "pail-upstream-1" {
		t.Fatalf("robot saw session %q — must be PAIL's, never the requester's", sid)
	}
	c := r.gate.last.Load()
	if c == nil || c.Skill != "move" || c.RequestedClass != 1 || c.Measured["sls.linear_mps"] < 0.29 || c.Measured["sls.linear_mps"] > 0.31 {
		t.Fatalf("gate command = %+v", c)
	}
	if len(r.outcomes) != 1 || !r.outcomes[0].Forward || r.outcomes[0].Out.GetState() != "PERMIT" {
		t.Fatalf("outcomes = %+v", r.outcomes)
	}
}

// PAIL-CASE: proxy_judge_refuses_on_block
// I-2: a BLOCK forwards nothing and the requester gets the gate's words.
func TestJudgeRefusesOnBlock(t *testing.T) {
	r := newRig(t)
	bc := basepb.NewBaseServiceClient(r.client)
	_, err := bc.SetVelocity(ctx(), &basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{Y: 1500}})
	st, _ := status.FromError(err)
	if st.Code() != codes.PermissionDenied || !strings.Contains(st.Message(), "ERR_CONSTRAINT") {
		t.Fatalf("err = %v", err)
	}
	if r.robot.lastSetVelocity.Load() != nil {
		t.Fatal("a blocked command reached the robot")
	}
	// I-5: reports failing → even a PERMIT is not forwarded
	r.healthy.Store(false)
	_, err = bc.SetVelocity(ctx(), &basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{Y: 300}})
	st, _ = status.FromError(err)
	if st.Code() != codes.PermissionDenied || !strings.Contains(st.Message(), "ERR_REPORT_UNAVAILABLE") || r.robot.lastSetVelocity.Load() != nil {
		t.Fatalf("issuer-first: err=%v robot=%v", err, r.robot.lastSetVelocity.Load())
	}
}

// PAIL-CASE: proxy_session_never_forwarded
// G-ADP-17 (Viam form): the requester's StartSession/SendSessionHeartbeat are
// answered locally and the robot counts zero of them — its only session is PAIL's.
func TestSessionNeverForwarded(t *testing.T) {
	r := newRig(t)
	rc := robotpb.NewRobotServiceClient(r.client)
	sr, err := rc.StartSession(ctx(), &robotpb.StartSessionRequest{})
	if err != nil || !strings.HasPrefix(sr.GetId(), "pail-local-") || sr.GetHeartbeatWindow().AsDuration() <= 0 {
		t.Fatalf("StartSession: %v %v", sr, err)
	}
	for i := 0; i < 3; i++ {
		if _, err := rc.SendSessionHeartbeat(ctx(), &robotpb.SendSessionHeartbeatRequest{Id: sr.GetId()}); err != nil {
			t.Fatal(err)
		}
	}
	if r.robot.sessions.Load() != 0 || r.robot.heartbeats.Load() != 0 {
		t.Fatalf("robot saw %d sessions / %d heartbeats from the requester", r.robot.sessions.Load(), r.robot.heartbeats.Load())
	}
	if r.proxy.LocalSessions.Load() != 1 || r.proxy.LocalHeartbeats.Load() != 3 {
		t.Fatalf("local counters %d/%d", r.proxy.LocalSessions.Load(), r.proxy.LocalHeartbeats.Load())
	}
}

// PAIL-CASE: proxy_pass_deny_unknown
// Pass rows forward untouched (Stop, IsMoving), deny rows and methods
// absent from the table are refused before the gate is asked.
func TestPassDenyUnknown(t *testing.T) {
	r := newRig(t)
	bc := basepb.NewBaseServiceClient(r.client)
	if _, err := bc.Stop(ctx(), &basepb.StopRequest{Name: "base1"}); err != nil || r.robot.stops.Load() != 1 {
		t.Fatalf("Stop pass: %v stops=%d", err, r.robot.stops.Load())
	}
	mv, err := bc.IsMoving(ctx(), &basepb.IsMovingRequest{Name: "base1"})
	if err != nil || !mv.GetIsMoving() {
		t.Fatalf("IsMoving pass: %v %v", mv, err)
	}
	_, err = bc.SetPower(ctx(), &basepb.SetPowerRequest{Name: "base1"})
	if st, _ := status.FromError(err); st.Code() != codes.PermissionDenied || !strings.Contains(st.Message(), "denied by the treatment table") {
		t.Fatalf("SetPower deny: %v", err)
	}
	_, err = bc.DoCommand(ctx(), &commonpb.DoCommandRequest{Name: "base1"})
	if st, _ := status.FromError(err); st.Code() != codes.PermissionDenied || !strings.Contains(st.Message(), "not in the treatment table") {
		t.Fatalf("DoCommand unknown: %v", err)
	}
	if r.gate.last.Load() != nil {
		t.Fatal("the gate was asked about a pass/deny/unknown method")
	}
}

// PAIL-CASE: proxy_complete_response_reports
// SK-3 on gRPC: a `complete: response` row asks the gate to complete the step
// once the blocking RPC returns.
func TestCompleteOnResponse(t *testing.T) {
	r := newRig(t)
	bc := basepb.NewBaseServiceClient(r.client)
	_, err := bc.MoveStraight(ctx(), &basepb.MoveStraightRequest{Name: "base1", DistanceMm: 100, MmPerSec: 200})
	if st, _ := status.FromError(err); st.Code() != codes.Unimplemented {
		// the fake robot does not implement MoveStraight: the upstream error is relayed as-is
		t.Fatalf("expected the robot's Unimplemented, got %v", err)
	}
	if r.gate.complete.Load() != 0 {
		t.Fatal("a failed upstream call must not complete the step")
	}
}
