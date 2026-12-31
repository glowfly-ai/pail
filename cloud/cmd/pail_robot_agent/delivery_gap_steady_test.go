// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-U15, U16 (0.2.11 delivery queues, design revision 6 of section 3.1 of the detailed functional design; the
// independent review of slices S2 and S3, finding BLOCK-1 and a FIX; the review of revisions 6 to 8, finding B-2).
//
// U15: after the link returns, reports may keep coming faster than one Issuer round trip. Each trip the queue drops
// one more report and the gap summary grows. A summary that grew while on its way stays (its count is cumulative), and
// goes out again after one queued report: reports keep flowing, the summary is not pushed aside, and the summaries
// hold every dropped report, stretch by stretch. No report is both delivered and dropped, and none is neither.
// Revision 3 sent the grown summary first every time and delivered no report.
//
// U16: two gaps of one run that look the same (one unreadable record each, gap:dropped=1;first_seq=0;last_seq=0)
// get two report ids and two digests, and both are recorded.

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/glowfly/pail/services/internal/corecomm"
	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
	"google.golang.org/grpc"
)

// dqSlowIssuer answers after a delay as the Issuer records, and keeps the order of what it recorded.
type dqSlowIssuer struct {
	tokenpb.TokenServiceClient
	mu    sync.Mutex
	down  bool
	lat   time.Duration
	order []*tokenpb.ReportDecisionRequest
}

func (f *dqSlowIssuer) ReportDecision(_ context.Context, in *tokenpb.ReportDecisionRequest, _ ...grpc.CallOption) (*tokenpb.ReportDecisionResponse, error) {
	f.mu.Lock()
	down, lat := f.down, f.lat
	f.mu.Unlock()
	if down {
		return nil, errDQDown
	}
	time.Sleep(lat)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.order = append(f.order, in)
	return dqRecorded(in), nil
}

func (f *dqSlowIssuer) sent() []*tokenpb.ReportDecisionRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*tokenpb.ReportDecisionRequest(nil), f.order...)
}

func dqDropped(r *tokenpb.ReportDecisionRequest) uint64 {
	var d uint64
	fmt.Sscanf(r.GetDetail(), "gap:dropped=%d;", &d)
	return d
}

func TestDQU15_SteadyOverflowKeepsReportsAndSummariesFlowing(t *testing.T) {
	f := &dqSlowIssuer{down: true, lat: 20 * time.Millisecond}
	q, err := newReportQueue(f, reportQueueOptions{ReceiptVersion: 1, RobotID: "robot-1", Dir: t.TempDir(), MaxBytes: 2048,
		RetryMax: 100 * time.Millisecond, NoJitter: true})
	if err != nil {
		t.Fatal(err)
	}
	defer q.close()
	n := 0
	ids := map[string]bool{}
	var gone sync.Mutex
	droppedIDs := map[string]bool{} // the reports the queue says it dropped, one by one
	push := func() {
		n++
		r := dqReport(n)
		r.TokenId = fmt.Sprintf("token-%d", n) // the queue tells the fate of a report by robot, chain, token and reason
		r.ReportDigest, _ = corecomm.ReportDigest(r)
		id := r.ReportId
		ids[id] = true
		q.pushWithAck(r, func(delivered bool) {
			if !delivered {
				gone.Lock()
				droppedIDs[id] = true
				gone.Unlock()
			}
		})
	}
	for i := 0; i < 60; i++ {
		push()
	}
	f.mu.Lock()
	f.down = false
	f.mu.Unlock()
	q.kickNow()
	for stop := time.Now().Add(3 * time.Second); time.Now().Before(stop); time.Sleep(10 * time.Millisecond) {
		push()
	}
	during := 0
	for _, r := range f.sent() {
		if r.GetReasonCode() != reportGapReason {
			during++
		}
	}
	if !jointWait(10*time.Second, func() bool { return q.pending() == 0 }) {
		t.Fatalf("after the pushes stopped %d still wait", q.pending())
	}
	sent := f.sent()
	if during < 50 {
		t.Errorf("reports delivered while reports kept coming: %d, want at least 50 (they must keep flowing)", during)
	}
	// while a grown summary waits, at most one report goes before it
	var last *tokenpb.ReportDecisionRequest
	run := 0
	for i, r := range sent {
		if r.GetReasonCode() == reportGapReason {
			if last != nil && dqDropped(r) > dqDropped(last) && run > 1 {
				t.Errorf("request %d: %d reports went between a summary of %d and its grown successor of %d", i, run, dqDropped(last), dqDropped(r))
			}
			last, run = r, 0
			continue
		}
		run++
	}
	// (a) the summaries hold every dropped report: grouped by stretch (robot, first_ms: the decision time of the
	// report dropped first), the largest number of each stretch, added, is the number the queue dropped. A summary
	// recorded unchanged is cleared and later drops start a new stretch.
	stretch := map[uint64]uint64{}
	for _, r := range sent {
		if r.GetReasonCode() != reportGapReason {
			continue
		}
		var d, f, l, fm uint64
		if _, err := fmt.Sscanf(r.GetDetail(), "gap:dropped=%d;first_seq=%d;last_seq=%d;first_ms=%d;", &d, &f, &l, &fm); err != nil {
			t.Fatalf("detail %q: %v", r.GetDetail(), err)
		}
		if d > stretch[fm] {
			stretch[fm] = d
		}
	}
	sum := uint64(0)
	for _, d := range stretch {
		sum += d
	}
	if last == nil || sum != q.dropped.Load() {
		t.Fatalf("(a) the largest number of each of %d stretches adds up to %d; the queue dropped %d", len(stretch), sum, q.dropped.Load())
	}
	got := map[string]int{}
	for _, r := range sent {
		if r.GetReasonCode() != reportGapReason {
			got[r.GetReportId()]++
		}
	}
	// (b) report by report: a report counted as dropped that arrived, and one lost without a count, would cancel out in a sum
	gone.Lock()
	defer gone.Unlock()
	both, neither := 0, 0
	for id := range ids {
		switch arrived := got[id] > 0; {
		case arrived && droppedIDs[id]:
			both++
		case !arrived && !droppedIDs[id]:
			neither++
		}
	}
	if both > 0 || neither > 0 || len(droppedIDs) != int(q.dropped.Load()) {
		t.Errorf("(b) of %d reports %d arrived and were dropped, %d did neither; %d named as dropped, %d counted", n, both, neither, len(droppedIDs), q.dropped.Load())
	}
	t.Logf("stretches %d, dropped %d, delivered %d of %d", len(stretch), sum, len(got), n)
	if uint64(len(got))+q.dropped.Load() != uint64(n) {
		t.Errorf("delivered %d + dropped %d != pushed %d", len(got), q.dropped.Load(), n)
	}
	for id, c := range got {
		if c != 1 || !ids[id] {
			t.Errorf("%s delivered %d times", id, c)
		}
	}
}

func TestDQU16_TwoLookAlikeGapsOfOneRunGetTwoIDs(t *testing.T) {
	f := &dqSlowIssuer{}
	q, err := newReportQueue(f, reportQueueOptions{ReceiptVersion: 1, RobotID: "robot-1", Dir: t.TempDir(), MaxBytes: 1 << 20,
		RetryMax: 100 * time.Millisecond, NoJitter: true})
	if err != nil {
		t.Fatal(err)
	}
	defer q.close()
	corrupt := func() {
		q.mu.Lock()
		q.recordDropLocked(&tokenpb.ReportDecisionRequest{ReasonCode: "?corrupt"}) // what next() records for an unreadable head
		q.mu.Unlock()
		q.cond.Signal()
		q.kickNow()
	}
	corrupt()
	if !jointWait(5*time.Second, func() bool { return q.pending() == 0 }) {
		t.Fatal("the first gap was not recorded")
	}
	corrupt()
	if !jointWait(5*time.Second, func() bool { return q.pending() == 0 }) {
		t.Fatal("the second gap was not recorded")
	}
	var gaps []*tokenpb.ReportDecisionRequest
	for _, r := range f.sent() {
		if r.GetReasonCode() == reportGapReason {
			gaps = append(gaps, r)
		}
	}
	if len(gaps) != 2 {
		t.Fatalf("gap summaries recorded: %d, want 2", len(gaps))
	}
	if gaps[0].GetDetail() != gaps[1].GetDetail() {
		t.Fatalf("the test needs two look-alike gaps: %q / %q", gaps[0].GetDetail(), gaps[1].GetDetail())
	}
	if gaps[0].GetReportId() == gaps[1].GetReportId() || string(gaps[0].GetReportDigest()) == string(gaps[1].GetReportDigest()) {
		t.Fatalf("two gaps share the report id %q or the digest", gaps[0].GetReportId())
	}
	for _, g := range gaps {
		if want := fmt.Sprintf("gap-%s-%d-0-0-1", q.RunID(), g.GetAgentSeq()); g.GetReportId() != want {
			t.Errorf("report id %q, want %q", g.GetReportId(), want)
		}
	}
}
