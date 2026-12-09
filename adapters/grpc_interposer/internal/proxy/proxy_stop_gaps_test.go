// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package proxy

// 0.2.8 list row 36 (the 0.2.8 batch 2 design, R36-1..4 / S36-1..4): every end of a judged call after which
// nobody knows whether the robot took the command gets a Stop; a command whose requester left before it was sent
// is not sent; and the interposer sends a last Stop after its in-flight calls at shutdown.

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	commonpb "go.viam.com/api/common/v1"
	basepb "go.viam.com/api/component/base/v1"

	"github.com/glowfly/pail/adapters/grpc_interposer/internal/gate"
	"github.com/glowfly/pail/adapters/grpc_interposer/internal/gate/abi"
)

func velocity(c context.Context, r *rig) error {
	_, err := basepb.NewBaseServiceClient(r.client).SetVelocity(c, &basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{Y: 300}})
	return err
}

// S36-1: a call that ends with INTERNAL (what a link that broke under the call can give) is not taken as the
// robot's answer: Stop.
func TestStopGaps_ACallThatEndsWithInternalIsFollowedByAStop(t *testing.T) {
	r := newRig(t)
	r.robot.answerErr = status.Error(codes.Internal, "stream terminated by RST_STREAM")
	if err := velocity(ctx(), r); status.Code(err) != codes.Internal {
		t.Fatalf("call: %v, want the robot's INTERNAL passed back", err)
	}
	waitFor(t, "a Stop after a call that ended with INTERNAL", func() bool { return r.holdRobot.stops.Load() >= 1 })
}

// failingSend is a stream whose send reports a failure after the bytes went out: the robot may have the command.
type failingSend struct{ grpc.ClientStream }

func (f failingSend) SendMsg(m any) error {
	_ = f.ClientStream.SendMsg(m)
	return status.Error(codes.Unavailable, "connection reset while sending")
}

// S36-2: a command whose send failed may still have reached the robot: Stop.
func TestStopGaps_ACommandWhoseSendFailedIsFollowedByAStop(t *testing.T) {
	r := newRig(t)
	open := r.proxy.newStream
	r.proxy.newStream = func(c context.Context, m string) (grpc.ClientStream, error) {
		cs, err := open(c, m)
		if err != nil {
			return nil, err
		}
		return failingSend{cs}, nil
	}
	if err := velocity(ctx(), r); err == nil {
		t.Fatal("a failed send was reported as success")
	}
	waitFor(t, "a Stop after a send that failed", func() bool { return r.holdRobot.stops.Load() >= 1 })
}

// slowGate holds its decision until the test releases it.
type slowGate struct {
	*stubGate
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (s *slowGate) Command(c gate.Command) (*abi.Outcome, error) {
	s.once.Do(func() { close(s.entered) })
	<-s.release
	return s.stubGate.Command(c)
}

// S36-3: the requester leaves while the gate is still judging; the permit then comes. Nothing is sent to the
// robot (before 0.2.8 the command went out once and a Stop followed).
func TestStopGaps_ACommandWhoseRequesterLeftIsNotSent(t *testing.T) {
	sg := &slowGate{stubGate: &stubGate{}, entered: make(chan struct{}), release: make(chan struct{})}
	r := newRigWith(t, rigOpt{gate: sg})
	call, cancel := context.WithCancel(ctx())
	done := make(chan error, 1)
	go func() { done <- velocity(call, r) }()
	<-sg.entered
	cancel()
	<-done
	time.Sleep(100 * time.Millisecond) // the cancellation reaches the interposer
	close(sg.release)
	time.Sleep(300 * time.Millisecond)
	if ev := r.robot.events.seen(); strings.Contains(strings.Join(ev, ","), "velocity") {
		t.Fatalf("robot events %v: a command whose requester had left was sent", ev)
	}
}

// S36-4: at shutdown the hold stops the robot, calls in flight get their bounded time, and then one more Stop
// goes out: a command still in flight may have taken effect after the first one.
func TestStopGaps_ALastStopAfterShutdown(t *testing.T) {
	r := newRig(t)
	if err := velocity(ctx(), r); err != nil {
		t.Fatal(err)
	}
	r.hold.Shutdown(context.Background())
	before := r.holdRobot.stops.Load()
	r.hold.StopAfterShutdown(context.Background())
	if got := r.holdRobot.stops.Load(); got != before+1 {
		t.Fatalf("Stops %d -> %d, want one more after the in-flight calls", before, got)
	}
}
