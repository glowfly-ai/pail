// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package proxy

import (
	"context"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	commonpb "go.viam.com/api/common/v1"
	basepb "go.viam.com/api/component/base/v1"
)

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("not within 3 s: %s", what)
}

// A robot handles two calls in whatever order it likes, even when they were
// sent in order. A drive command that was sent under a permit can therefore
// take effect after the Stop of that permit's end; the interposer then stops
// the robot again when the command's call returns. That return must be the
// robot's own answer: a requester that cancels its call, or whose deadline is
// short, must not make the interposer believe the command is over.
func TestARequesterThatCancelsDoesNotCostTheRobotItsStop(t *testing.T) {
	r := newRigWith(t, rigOpt{blocking: true})
	bc := basepb.NewBaseServiceClient(r.client)
	call, cancel := context.WithCancel(ctx())
	done := make(chan error, 1)
	go func() {
		_, err := bc.SetVelocity(call, &basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{Y: 300}})
		done <- err
	}()
	<-r.robot.entered // the command is at the robot and has not taken effect yet
	cancel()          // the requester gives up on its call
	if st, _ := status.FromError(<-done); st.Code() != codes.Canceled {
		t.Fatalf("the requester's call: %v, want Canceled", st)
	}
	// The cancellation reaches the interposer a moment after the requester's call
	// returned; the scene is "the interposer knows the requester is gone, and then
	// the permit ends".
	waitFor(t, "the interposer noticing that the requester left (precondition of the scene)", func() bool { return r.abandons.Load() >= 1 })
	r.hold.Outcome(ctx(), "step", false, "PERMIT/OK") // the permit ends: Stop
	close(r.robot.hold)                               // only now does the robot apply the velocity
	waitFor(t, "a Stop after the velocity took effect", func() bool {
		ev := r.robot.events.seen()
		return len(ev) > 0 && ev[len(ev)-1] == "stop" && strings.Contains(strings.Join(ev, ","), "velocity,stop")
	})
}

// A requester that abandons a call that is still permitted gets the robot
// stopped: nobody is waiting for that motion.
func TestAnAbandonedCallUnderAHeldPermitIsFollowedByAStop(t *testing.T) {
	r := newRigWith(t, rigOpt{blocking: true})
	bc := basepb.NewBaseServiceClient(r.client)
	call, cancel := context.WithCancel(ctx())
	done := make(chan error, 1)
	go func() {
		_, err := bc.SetVelocity(call, &basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{Y: 300}})
		done <- err
	}()
	<-r.robot.entered
	cancel()
	<-done
	// the scene: the interposer knows the requester is gone, and then the robot applies the command
	waitFor(t, "the interposer noticing that the requester left (precondition of the scene)", func() bool { return r.abandons.Load() >= 1 })
	close(r.robot.hold)
	waitFor(t, "a Stop after the abandoned command took effect", func() bool {
		ev := r.robot.events.seen()
		return len(ev) >= 2 && ev[len(ev)-1] == "stop" && strings.Contains(strings.Join(ev, ","), "velocity,stop")
	})
	if r.hold.Current() == "" {
		t.Fatal("abandoning one call ended the permit's session")
	}
}

// The other order is an ordinary call: the robot answered, the answer went back,
// and only then does the requester's context end. Nothing was abandoned and the
// robot is not stopped.
func TestACallTheRobotAnsweredIsNotFollowedByAStop(t *testing.T) {
	r := newRigWith(t, rigOpt{})
	bc := basepb.NewBaseServiceClient(r.client)
	call, cancel := context.WithCancel(ctx())
	if _, err := bc.SetVelocity(call, &basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{Y: 300}}); err != nil {
		t.Fatal(err)
	}
	cancel()
	time.Sleep(200 * time.Millisecond)
	if n := r.holdRobot.stops.Load(); n != 0 {
		t.Fatalf("%d Stops after a call the robot had answered", n)
	}
	if n := r.abandons.Load(); n != 0 {
		t.Fatalf("an answered call was logged as abandoned %d times", n)
	}
	if ev := r.robot.events.seen(); len(ev) != 1 || ev[0] != "velocity" {
		t.Fatalf("robot events %v, want the velocity only", ev)
	}
}

// The answer of a blocking motion that returns after its permit ended does not
// complete a step: whatever step is active then belongs to another permit.
func TestALateAnswerDoesNotCompleteAStep(t *testing.T) {
	r := newRigWith(t, rigOpt{blocking: true, moveStraight: true})
	bc := basepb.NewBaseServiceClient(r.client)
	done := make(chan error, 1)
	go func() {
		_, err := bc.MoveStraight(ctx(), &basepb.MoveStraightRequest{Name: "base1", DistanceMm: 100, MmPerSec: 200})
		done <- err
	}()
	<-r.robot.entered
	r.hold.Outcome(ctx(), "step", false, "PERMIT/OK") // the permit ends while the motion runs
	close(r.robot.hold)
	if err := <-done; err != nil {
		t.Fatalf("MoveStraight: %v", err)
	}
	if n := r.gate.complete.Load(); n != 0 {
		t.Fatalf("the gate was asked %d times to complete a step for an answer that came after the permit ended", n)
	}
	// and the ordinary case still completes
	r2 := newRigWith(t, rigOpt{moveStraight: true})
	if _, err := basepb.NewBaseServiceClient(r2.client).MoveStraight(ctx(), &basepb.MoveStraightRequest{Name: "base1", DistanceMm: 100, MmPerSec: 200}); err != nil {
		t.Fatal(err)
	}
	if n := r2.gate.complete.Load(); n != 1 {
		t.Fatalf("an answer under the held permit completed %d steps, want 1", n)
	}
}

// While the robot link is not connected a permitted command is refused at once.
// It is not left waiting on the link with the gate's decision growing old.
func TestAPermittedCommandIsRefusedAtOnceWhileTheRobotLinkIsDown(t *testing.T) {
	r := newRigWith(t, rigOpt{hangingDial: true})
	bc := basepb.NewBaseServiceClient(r.client)
	started := time.Now()
	_, err := bc.SetVelocity(ctx(), &basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{Y: 300}})
	took := time.Since(started)
	st, _ := status.FromError(err)
	if st.Code() != codes.Unavailable || !strings.Contains(st.Message(), "robot link") {
		t.Fatalf("err = %v, want Unavailable naming the robot link", err)
	}
	if took > time.Second {
		t.Fatalf("the refusal took %v", took)
	}
}
