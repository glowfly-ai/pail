// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package proxy

import (
	"errors"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	commonpb "go.viam.com/api/common/v1"
	basepb "go.viam.com/api/component/base/v1"

	"github.com/glowfly/pail/adapters/grpc_interposer/internal/gate"
	"github.com/glowfly/pail/adapters/grpc_interposer/internal/gate/abi"
)

// What must not reach the robot.

// The gate said PERMIT and the permit ended before the command was sent (the
// tick fired the step deadline in between). Nothing is forwarded; the hold has
// stopped the robot.
func TestAPermitThatEndsBeforeTheSendForwardsNothing(t *testing.T) {
	r := newRigWith(t, rigOpt{})
	r.onOutcome = func(Outcome) { r.hold.Outcome(ctx(), "step", false, "PERMIT/OK") }
	bc := basepb.NewBaseServiceClient(r.client)
	_, err := bc.SetVelocity(ctx(), &basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{Y: 300}})
	st, _ := status.FromError(err)
	if st.Code() != codes.PermissionDenied || !strings.Contains(st.Message(), "permit ended") {
		t.Fatalf("err = %v, want a refusal that names the ended permit", err)
	}
	if r.robot.lastSetVelocity.Load() != nil {
		t.Fatal("the command reached the robot after its permit ended")
	}
	if r.holdRobot.stops.Load() != 1 {
		t.Fatalf("%d Stops from the hold, want 1", r.holdRobot.stops.Load())
	}
}

// No robot session could be opened: a permitted command does not reach the
// robot at all.
func TestWithoutARobotSessionNothingJudgedArrives(t *testing.T) {
	r := newRigWith(t, rigOpt{startErr: errors.New("unavailable")})
	bc := basepb.NewBaseServiceClient(r.client)
	for i := 0; i < 3; i++ {
		_, err := bc.SetVelocity(ctx(), &basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{Y: 300}})
		st, _ := status.FromError(err)
		if st.Code() != codes.Unavailable || !strings.Contains(st.Message(), "no robot session") {
			t.Fatalf("err = %v, want a refusal that names the missing session", err)
		}
	}
	if r.robot.lastSetVelocity.Load() != nil || r.robot.calls.Load() != 0 {
		t.Fatalf("%d calls reached the robot without a session", r.robot.calls.Load())
	}
}

// The requester's metadata stays with the interposer: no authorization header,
// no header of the requester's own, and never the requester's session id.
func TestRequesterMetadataIsNotForwarded(t *testing.T) {
	r := newRigWith(t, rigOpt{})
	bc := basepb.NewBaseServiceClient(r.client)
	out := metadata.AppendToOutgoingContext(ctx(), "authorization", "Bearer requester-secret", "x-requester", "anything",
		SessionIDHeader, "requester-sid")
	if _, err := bc.SetVelocity(out, &basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{Y: 300}}); err != nil {
		t.Fatal(err)
	}
	if _, err := bc.IsMoving(out, &basepb.IsMovingRequest{Name: "base1"}); err != nil {
		t.Fatal(err)
	}
	seen := r.robot.metadataSeen()
	if len(seen) != 2 {
		t.Fatalf("the robot saw %d calls, want 2", len(seen))
	}
	for i, md := range seen {
		for _, key := range []string{"authorization", "x-requester"} {
			if v := md.Get(key); len(v) != 0 {
				t.Errorf("call %d: the robot received the requester's %s: %v", i, key, v)
			}
		}
		if v := md.Get(SessionIDHeader); len(v) != 1 || v[0] != "pail-upstream-1" {
			t.Errorf("call %d: session header %v, want PAIL's only", i, v)
		}
	}
}

// Content the table does not account for is refused before the gate is asked.
func TestUnaccountedContentIsRefusedBeforeTheGate(t *testing.T) {
	r := newRigWith(t, rigOpt{})
	bc := basepb.NewBaseServiceClient(r.client)
	for name, req := range map[string]*basepb.SetVelocityRequest{
		"an unmeasured axis": {Name: "base1", Linear: &commonpb.Vector3{X: 5000}},
		"another component":  {Name: "base2", Linear: &commonpb.Vector3{Y: 100}},
	} {
		_, err := bc.SetVelocity(ctx(), req)
		if st, _ := status.FromError(err); st.Code() != codes.InvalidArgument || !strings.Contains(st.Message(), "could not be measured") {
			t.Errorf("%s: err = %v, want InvalidArgument", name, err)
		}
	}
	if r.gate.last.Load() != nil {
		t.Fatal("the gate was asked about a request that was not accounted for")
	}
	if r.robot.lastSetVelocity.Load() != nil {
		t.Fatal("an unaccounted request reached the robot")
	}
}

type panicGate struct{ stubGate }

func (*panicGate) Command(gate.Command) (*abi.Outcome, error) { panic("gate binding broke") }

// A panic while a call is handled refuses that call, is reported to the owner
// of the hold, and leaves the server serving.
func TestAPanicInAHandlerIsARefusal(t *testing.T) {
	r := newRigWith(t, rigOpt{gate: &panicGate{}})
	bc := basepb.NewBaseServiceClient(r.client)
	_, err := bc.SetVelocity(ctx(), &basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{Y: 300}})
	if st, _ := status.FromError(err); st.Code() != codes.Internal || !strings.Contains(st.Message(), "PAIL") {
		t.Fatalf("err = %v, want an Internal refusal", err)
	}
	if r.panics.Load() != 1 {
		t.Fatalf("%d panics reported to the owner, want 1", r.panics.Load())
	}
	if r.robot.lastSetVelocity.Load() != nil {
		t.Fatal("a command reached the robot from a handler that panicked")
	}
	if _, err := bc.Stop(ctx(), &basepb.StopRequest{Name: "base1"}); err != nil {
		t.Fatalf("the server stopped serving after a panic: %v", err)
	}
}
