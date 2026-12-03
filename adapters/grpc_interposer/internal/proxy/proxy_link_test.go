// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package proxy

import (
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	commonpb "go.viam.com/api/common/v1"
	basepb "go.viam.com/api/component/base/v1"
)

// A command that could not be sent right away is not judged at all: the gate is
// not asked, nothing is counted as judged and no decision is reported. A
// decision taken for a command that then waits on the link would be old by the
// time the link is there.
func TestACommandIsNotJudgedWhileTheRobotLinkIsDown(t *testing.T) {
	r := newRigWith(t, rigOpt{hangingDial: true})
	bc := basepb.NewBaseServiceClient(r.client)
	_, err := bc.SetVelocity(ctx(), &basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{Y: 300}})
	st, _ := status.FromError(err)
	if st.Code() != codes.Unavailable || !strings.Contains(st.Message(), "the robot link is not connected") {
		t.Fatalf("err = %v, want Unavailable (the robot link is not connected)", err)
	}
	if n := r.proxy.Judged.Load(); n != 0 {
		t.Fatalf("%d commands were judged while the robot link was down", n)
	}
	if r.gate.last.Load() != nil {
		t.Fatal("the gate was asked about a command that could not be sent")
	}
	if n := len(r.outcomes); n != 0 {
		t.Fatalf("%d decisions were reported for a command that was not judged", n)
	}
}
