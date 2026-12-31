// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-U1..U3 (0.2.11 delivery queues, slice S2; section 3.1 of the detailed functional design of the delivery
// queues, revision 6). The gap summary goes on contract 1: report id "gap-<run>-<agent_seq>-<first_seq>-<last_seq>-<dropped>", the digest
// corecomm.ReportDigest computes, and the same request every time it is sent again, also after the agent restarts.
// When the queue drops more reports the summary changes and gets a new report id.
//
// The fake Issuer answers as the Issuer's code answers this request; a test on the Issuer's side holds that answer.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glowfly/pail/services/internal/corecomm"
	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

// dqFakeIssuer answers ReportDecision only. down: every call fails as a transport error would.
type dqFakeIssuer struct {
	tokenpb.TokenServiceClient
	mu   sync.Mutex
	down bool
	reqs []*tokenpb.ReportDecisionRequest
}

var errDQDown = errors.New("connection refused (fake issuer down)")

func (f *dqFakeIssuer) ReportDecision(_ context.Context, in *tokenpb.ReportDecisionRequest, _ ...grpc.CallOption) (*tokenpb.ReportDecisionResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, proto.Clone(in).(*tokenpb.ReportDecisionRequest))
	if f.down {
		return nil, errDQDown
	}
	return dqRecorded(in), nil
}

// dqRecorded is the Issuer's answer to a contract-1 observation it journaled (TestDQUI1_).
func dqRecorded(in *tokenpb.ReportDecisionRequest) *tokenpb.ReportDecisionResponse {
	if in.GetReceiptContractVersion() == 0 {
		return &tokenpb.ReportDecisionResponse{Accepted: in.GetReasonCode() != reportGapReason} // the old wire: a gap is refused before 0.2.11
	}
	return &tokenpb.ReportDecisionResponse{Accepted: true, Receipt: &tokenpb.ReportReceipt{ContractVersion: 1, ReportId: in.ReportId,
		ReportDigest: in.ReportDigest, RobotId: in.RobotId, ReceiverInstanceId: "fake-issuer", Storage: tokenpb.StorageLevel_ISSUER_DURABLE,
		Effect: tokenpb.EffectStatus_NOT_APPLICABLE, EffectScope: tokenpb.EffectScope_SCOPE_NONE, Disposition: tokenpb.ReceiptDisposition_NEW,
		Reason: "recorded; no chain attributed; no authority effect", JournalRecordRef: "core-observation:fake/" + in.ReportId}}
}

func (f *dqFakeIssuer) setDown(down bool) { f.mu.Lock(); f.down = down; f.mu.Unlock() }

// gaps are the gap summaries sent so far.
func (f *dqFakeIssuer) gaps() []*tokenpb.ReportDecisionRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*tokenpb.ReportDecisionRequest
	for _, r := range f.reqs {
		if r.GetReasonCode() == reportGapReason {
			out = append(out, r)
		}
	}
	return out
}

func dqQueue(t *testing.T, f *dqFakeIssuer, dir string) *reportQueue {
	t.Helper()
	q, err := newReportQueue(f, reportQueueOptions{ReceiptVersion: 1, RobotID: "robot-1", Dir: dir, MaxBytes: 2048,
		RetryMax: 100 * time.Millisecond, NoJitter: true})
	if err != nil {
		t.Fatal(err)
	}
	return q
}

// dqOverflow pushes reports while the fake is down until the queue has dropped some. It then waits for attempts
// requests of the final summary — the one that counts every report dropped by these pushes — and returns them.
// Requests that went out while the reports were still being pushed carry an earlier, smaller summary; design 3.1 makes
// those a different request, so a test that compares requests must take them from the final summary (an event: the
// request's dropped count equals the queue's, not a wait of some time).
func dqOverflow(t *testing.T, q *reportQueue, f *dqFakeIssuer, from, k int, attempts int) []*tokenpb.ReportDecisionRequest {
	t.Helper()
	for i := 0; i < k; i++ {
		q.push(dqReport(from + i))
	}
	dqSettled(t, q)
	dropped := q.dropped.Load()
	if dropped == 0 {
		t.Fatalf("pushing %d reports into 2 KiB dropped none", k)
	}
	final := func() []*tokenpb.ReportDecisionRequest {
		var out []*tokenpb.ReportDecisionRequest
		for _, g := range f.gaps() {
			var d uint64
			if _, err := fmt.Sscanf(g.GetDetail(), "gap:dropped=%d;", &d); err == nil && d == dropped {
				out = append(out, g)
			}
		}
		return out
	}
	if !jointWait(5*time.Second, func() bool { return len(final()) >= attempts }) {
		t.Fatalf("the queue sent %d requests of the final summary (dropped=%d), want at least %d", len(final()), dropped, attempts)
	}
	return final()
}

// dqSettled waits until what the pushes made drop is dropped and counted: no report on its way holds drops back (design 3.4
// item 8), and there is a summary.
func dqSettled(t *testing.T, q *reportQueue) {
	t.Helper()
	settled := func() bool { q.mu.Lock(); defer q.mu.Unlock(); return !q.headSent && !q.trimDue && q.gap != nil }
	for end := time.Now().Add(5 * time.Second); !settled(); time.Sleep(200 * time.Microsecond) {
		if time.Now().After(end) {
			t.Fatal("after 5 s drops are held back, or there is no summary")
		}
	}
}

func TestDQU1_GapSummaryGoesOnContract1(t *testing.T) {
	f := &dqFakeIssuer{down: true}
	dir := t.TempDir()
	q := dqQueue(t, f, dir)
	defer q.close()
	g := dqOverflow(t, q, f, 1, 60, 1)[0]
	if g.GetReceiptContractVersion() != 1 {
		t.Fatalf("receipt_contract_version %d, want 1", g.GetReceiptContractVersion())
	}
	var dropped, first, last uint64
	if _, err := fmt.Sscanf(g.GetDetail(), "gap:dropped=%d;first_seq=%d;last_seq=%d;", &dropped, &first, &last); err != nil {
		t.Fatalf("detail %q: %v", g.GetDetail(), err)
	}
	want := fmt.Sprintf("gap-%s-%d-%d-%d-%d", q.RunID(), g.GetAgentSeq(), first, last, dropped)
	if g.GetReportId() != want || !corecomm.ValidID(g.GetReportId()) {
		t.Fatalf("report_id %q, want %q (and a valid id)", g.GetReportId(), want)
	}
	if d, err := corecomm.ReportDigest(g); err != nil || string(d) != string(g.GetReportDigest()) {
		t.Fatalf("report_digest is not corecomm.ReportDigest of the request (%v)", err)
	}
	if g.GetRobotId() != "robot-1" || g.GetDecision() != tokenpb.Decision_BLOCK || g.GetDelivery() != reportDeliveryReplayed ||
		g.GetAgentRunId() != q.RunID() || g.GetAgentSeq() == 0 || g.GetDecidedUnixMs() == 0 {
		t.Fatalf("gap summary fields: %v", g)
	}
	f.setDown(false)
	q.kickNow()
	if !jointWait(5*time.Second, func() bool { return q.pending() == 0 }) {
		t.Fatalf("after the fake Issuer answered, %d still wait", q.pending())
	}
	if _, err := os.Stat(filepath.Join(dir, reportGapFile)); !os.IsNotExist(err) {
		t.Fatalf("%s still there after the summary was recorded (%v)", reportGapFile, err)
	}
}

func TestDQU2_GapSummaryIsSentAgainUnchanged(t *testing.T) {
	f := &dqFakeIssuer{down: true}
	q := dqQueue(t, f, t.TempDir())
	defer q.close()
	gs := dqOverflow(t, q, f, 1, 60, 3)
	for i := 1; i < 3; i++ {
		if !proto.Equal(gs[0], gs[i]) {
			t.Fatalf("attempt %d of the same summary differs from the first:\n%v\n%v", i+1, gs[0], gs[i])
		}
	}
	// more reports dropped: the summary changes, and so does its report id
	after := dqOverflow(t, q, f, 1000, 20, 1)[0]
	if after.GetReportId() == gs[0].GetReportId() || after.GetDetail() == gs[0].GetDetail() {
		t.Fatalf("after more drops the summary kept report id %q and detail %q", after.GetReportId(), after.GetDetail())
	}
	if !strings.HasPrefix(after.GetReportId(), "gap-"+q.RunID()+"-") {
		t.Fatalf("report id %q", after.GetReportId())
	}
}

func TestDQU3_GapSummarySurvivesARestartUnchanged(t *testing.T) {
	f := &dqFakeIssuer{down: true}
	dir := t.TempDir()
	q := dqQueue(t, f, dir)
	before := dqOverflow(t, q, f, 1, 60, 1)[0]
	q.close()
	time.Sleep(300 * time.Millisecond) // the closed sender's last attempt ends

	f2 := &dqFakeIssuer{down: true}
	q2 := dqQueue(t, f2, dir)
	defer q2.close()
	if !jointWait(5*time.Second, func() bool { return len(f2.gaps()) >= 1 }) {
		t.Fatal("the reopened queue sent no gap summary")
	}
	if q2.RunID() == q.RunID() {
		t.Fatal("the reopened queue has the same run id; the test cannot tell a pinned request from a rebuilt one")
	}
	if got := f2.gaps()[0]; !proto.Equal(before, got) {
		t.Fatalf("after the restart the summary is not the request sent before:\nbefore %v\nafter  %v", before, got)
	}
}
