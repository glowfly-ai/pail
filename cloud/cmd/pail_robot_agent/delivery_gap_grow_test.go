// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-U12 (0.2.11 delivery queues, slices S2 and S3; sections 3.1 and 3.2 of the detailed functional design of the
// delivery queues). While a gap summary is on its way the queue may drop more reports. The summary has then changed:
// whatever the Issuer answers to the request that went out, the larger summary stays and goes out next as a new
// request with a new report id. Clearing it would lose the count of the reports dropped meanwhile.

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
	"google.golang.org/grpc"
)

type dqGrowIssuer struct {
	tokenpb.TokenServiceClient
	mu      sync.Mutex
	down    bool
	refuse  bool // the answer to the first gap summary
	grow    func()
	gapReqs []*tokenpb.ReportDecisionRequest
}

func (f *dqGrowIssuer) ReportDecision(_ context.Context, in *tokenpb.ReportDecisionRequest, _ ...grpc.CallOption) (*tokenpb.ReportDecisionResponse, error) {
	f.mu.Lock()
	if f.down {
		f.mu.Unlock()
		return nil, errDQDown
	}
	first := false
	if in.GetReasonCode() == reportGapReason {
		f.gapReqs = append(f.gapReqs, in)
		first = len(f.gapReqs) == 1
	}
	grow := f.grow
	f.mu.Unlock()
	if first {
		grow() // more reports dropped while this request is on its way
		if f.refuse {
			return dqReceipt(in, false, tokenpb.StorageLevel_ISSUER_DURABLE, tokenpb.EffectStatus_REJECTED, tokenpb.ReceiptDisposition_TERMINAL_REJECTED), nil
		}
	}
	return dqRecorded(in), nil
}

func TestDQU12_GapSummaryThatGrewOnItsWayGoesOutAgain(t *testing.T) {
	for _, refuse := range []bool{false, true} {
		t.Run(fmt.Sprintf("refused=%v", refuse), func(t *testing.T) {
			f := &dqGrowIssuer{down: true, refuse: refuse}
			q, err := newReportQueue(f, reportQueueOptions{ReceiptVersion: 1, RobotID: "robot-1", Dir: t.TempDir(), MaxBytes: 2048,
				RetryMax: 100 * time.Millisecond, NoJitter: true})
			if err != nil {
				t.Fatal(err)
			}
			defer q.close()
			for i := 1; i <= 60; i++ {
				q.push(dqReport(i))
			}
			before := q.dropped.Load()
			f.grow = func() {
				for i := 1000; i < 1040; i++ {
					q.push(dqReport(i))
				}
			}
			f.mu.Lock()
			f.down = false
			f.mu.Unlock()
			q.kickNow()
			if !jointWait(5*time.Second, func() bool { return q.pending() == 0 }) {
				t.Fatalf("pending %d", q.pending())
			}
			if q.dropped.Load() <= before {
				t.Fatal("no report was dropped while the summary was on its way; the test did not set up its case")
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.gapReqs) < 2 {
				t.Fatalf("gap summaries sent: %d; the summary that grew on its way was not sent", len(f.gapReqs))
			}
			a, b := f.gapReqs[0], f.gapReqs[len(f.gapReqs)-1]
			var d1, d2 uint64
			fmt.Sscanf(a.GetDetail(), "gap:dropped=%d;", &d1)
			fmt.Sscanf(b.GetDetail(), "gap:dropped=%d;", &d2)
			if a.GetReportId() == b.GetReportId() || d2 <= d1 || d2 != q.dropped.Load() {
				t.Fatalf("first %q dropped=%d, last %q dropped=%d, the queue dropped %d", a.GetReportId(), d1, b.GetReportId(), d2, q.dropped.Load())
			}
		})
	}
}
