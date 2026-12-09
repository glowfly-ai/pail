// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package proxy

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Which ends of a judged call count as "the robot did not answer". The call's
// bound is enforced on both ends of the link, and the far end's status can
// arrive a moment before the near end's own context says so: the status code
// decides, not only the context.
func TestWhichEndsOfACallCountAsUnanswered(t *testing.T) {
	live := context.Background()
	for _, c := range []struct {
		code codes.Code
		want bool
	}{
		{codes.Unavailable, true},
		{codes.DeadlineExceeded, true},
		{codes.Canceled, true},
		{codes.Unimplemented, false},
		{codes.InvalidArgument, false},
		{codes.FailedPrecondition, false},
		{codes.Internal, true}, // 0.2.8 (list row 36): what a link that broke under the call gives
		{codes.Unknown, true},
		{codes.DataLoss, true},
	} {
		if got := unanswered(live, status.Error(c.code, "x")); got != c.want {
			t.Errorf("a call that ends with %s: unanswered = %v, want %v", c.code, got, c.want)
		}
	}
	if unanswered(live, nil) {
		t.Error("an answered call counts as unanswered")
	}
	done, cancel := context.WithCancel(live)
	cancel()
	if !unanswered(done, status.Error(codes.Internal, "x")) {
		t.Error("a call whose own bound has passed counts as answered")
	}
}
