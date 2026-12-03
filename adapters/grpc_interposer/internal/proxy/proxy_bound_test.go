// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package proxy

import (
	"context"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	commonpb "go.viam.com/api/common/v1"
	basepb "go.viam.com/api/component/base/v1"
)

// When the robot's answer and the end of the requester's call are both there,
// the call was answered: it is not an abandoned one, whichever the scheduler
// shows first.
func TestAnAnswerThatIsThereWinsOverTheEndOfTheCall(t *testing.T) {
	left, answered := make(chan struct{}), make(chan struct{})
	close(left)
	close(answered)
	for i := 0; i < 2000; i++ {
		if requesterLeftFirst(left, answered) {
			t.Fatalf("round %d: an answered call was taken for an abandoned one", i)
		}
	}
	open := make(chan struct{})
	if !requesterLeftFirst(left, open) {
		t.Fatal("a call whose requester left before any answer was not taken for abandoned")
	}
	if requesterLeftFirst(open, answered) {
		t.Fatal("an answered call whose requester still waits was taken for abandoned")
	}
}

// A command's stream to the robot can take a while to open. If the permit ends
// in that while, the command is not written: the Stop of that end has to be the
// last thing the robot gets from that permit.
func TestACommandWhosePermitEndedWhileItsStreamOpenedIsNotWritten(t *testing.T) {
	r := newRig(t)
	open := r.proxy.newStream
	ended := make(chan struct{})
	r.proxy.newStream = func(c context.Context, method string) (grpc.ClientStream, error) {
		before := r.hold.Epoch()
		go func() { r.hold.Outcome(ctx(), "step", false, "PERMIT/OK"); close(ended) }()
		for deadline := time.Now().Add(3 * time.Second); r.hold.Epoch() == before && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
		return open(c, method)
	}
	bc := basepb.NewBaseServiceClient(r.client)
	_, err := bc.SetVelocity(ctx(), &basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{Y: 300}})
	if st, _ := status.FromError(err); st.Code() != codes.PermissionDenied || !strings.Contains(st.Message(), "permit ended") {
		t.Fatalf("the requester's call: %v, want PermissionDenied (the permit ended)", err)
	}
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		t.Fatal("the permit's end did not finish")
	}
	if ev := strings.Join(r.robot.events.seen(), ","); ev != "stop" {
		t.Fatalf("robot events %q, want the Stop only", ev)
	}
}

// A stream that does not open is given up after the link wait, not after the
// bound of a whole call: while it is being opened, a permit that ends cannot
// stop the robot.
func TestAStreamThatDoesNotOpenIsGivenUpWithinTheLinkWait(t *testing.T) {
	r := newRig(t)
	r.proxy.newStream = func(c context.Context, _ string) (grpc.ClientStream, error) {
		<-c.Done()
		return nil, status.FromContextError(c.Err()).Err()
	}
	bc := basepb.NewBaseServiceClient(r.client)
	began := time.Now()
	_, err := bc.SetVelocity(ctx(), &basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{Y: 300}})
	took := time.Since(began)
	if st, _ := status.FromError(err); st.Code() != codes.Unavailable || !strings.Contains(st.Message(), "robot link") {
		t.Fatalf("the requester's call: %v, want Unavailable (robot link)", err)
	}
	if took > 1500*time.Millisecond {
		t.Fatalf("the call was held %v, want about the link wait (300 ms)", took)
	}
	stopped := make(chan struct{})
	go func() { r.hold.Outcome(ctx(), "step", false, "PERMIT/OK"); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("a permit's end still waits on the stream that did not open")
	}
	if ev := strings.Join(r.robot.events.seen(), ","); ev != "stop" {
		t.Fatalf("robot events %q, want the Stop only", ev)
	}
}

// A judged call that ends without the robot's own answer — the interposer's
// bound passed, or the link broke — leaves nobody who knows what the robot is
// doing: the robot is stopped, also when the requester is still waiting.
func TestACallCutByTheInterposersOwnBoundIsFollowedByAStop(t *testing.T) {
	r := newRigWith(t, rigOpt{blocking: true})
	t.Cleanup(func() { close(r.robot.hold) })
	r.proxy.d.CallBound = 200 * time.Millisecond
	bc := basepb.NewBaseServiceClient(r.client)
	began := time.Now()
	_, err := bc.SetVelocity(ctx(), &basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{Y: 300}})
	if st, _ := status.FromError(err); st.Code() != codes.DeadlineExceeded {
		t.Fatalf("the requester's call: %v, want DeadlineExceeded", err)
	}
	if took := time.Since(began); took > 2*time.Second {
		t.Fatalf("the call was held %v, want about the bound (200 ms)", took)
	}
	if n := r.holdRobot.stops.Load(); n < 1 {
		t.Fatal("no Stop after a call that ended without the robot's answer")
	}
	if r.hold.Current() == "" {
		t.Fatal("one unanswered call ended the permit's session")
	}
}

// The robot's own refusal is an answer: it is passed on and the robot is not stopped.
func TestTheRobotsOwnErrorIsAnAnswer(t *testing.T) {
	r := newRig(t) // the fake robot does not answer MoveStraight here
	bc := basepb.NewBaseServiceClient(r.client)
	_, err := bc.MoveStraight(ctx(), &basepb.MoveStraightRequest{Name: "base1", DistanceMm: 100, MmPerSec: 200})
	if st, _ := status.FromError(err); st.Code() != codes.Unimplemented {
		t.Fatalf("the requester's call: %v, want the robot's Unimplemented", err)
	}
	if n := r.holdRobot.stops.Load(); n != 0 {
		t.Fatalf("%d Stops after a call the robot answered with an error", n)
	}
}
