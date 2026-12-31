// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// Step completions that waited for the Issuer leave in the order the steps ended (0.2.11, list row 147; T-SC-1 to
// T-SC-7 of the design). The Issuer refuses a step behind the last one it accepted, so a completion sent too early
// costs the records of the steps before it. The outbox used to send in the order of its file names, which are hashes.
//
// Expected values: the step numbers this file gives out, and requirements SC-R1 to SC-R5 of the design. Every test
// that is about order uses report ids whose file names sort against the step order (scRun), so an outbox that sends
// by file name cannot pass by luck.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/glowfly/pail/services/internal/corecomm"
	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// scIssuer answers contract-1 reports. arrived holds the token ids it answered, first answers only.
type scIssuer struct {
	leaseClient
	smu     sync.Mutex
	away    bool             // nothing gets through
	errs    map[string]error // token id -> the error it is answered with
	refuse  map[string]bool  // token id -> refused for good
	arrived []string
	tried   map[string]int // token id -> attempts answered with errs
}

func (s *scIssuer) ReportDecision(ctx context.Context, in *tokenpb.ReportDecisionRequest, _ ...grpc.CallOption) (*tokenpb.ReportDecisionResponse, error) {
	s.smu.Lock()
	defer s.smu.Unlock()
	if s.away {
		return nil, status.Error(codes.Unavailable, "issuer away")
	}
	if e := s.errs[in.TokenId]; e != nil {
		if s.tried == nil {
			s.tried = map[string]int{}
		}
		s.tried[in.TokenId]++
		return nil, e
	}
	seen := false
	for _, x := range s.arrived {
		seen = seen || x == in.TokenId
	}
	if !seen {
		s.arrived = append(s.arrived, in.TokenId)
	}
	r := &tokenpb.ReportDecisionResponse{Accepted: true, Receipt: &tokenpb.ReportReceipt{ContractVersion: 1, ReportId: in.ReportId,
		ReportDigest: in.ReportDigest, RobotId: in.RobotId, ReceiverInstanceId: "issuer", Storage: tokenpb.StorageLevel_ISSUER_DURABLE,
		Effect: tokenpb.EffectStatus_APPLIED, EffectScope: tokenpb.EffectScope_ISSUER_CHAIN, Disposition: tokenpb.ReceiptDisposition_NEW, JournalRecordRef: "journal"}}
	if s.refuse[in.TokenId] {
		r.Accepted, r.Receipt.Effect, r.Receipt.Disposition = false, tokenpb.EffectStatus_REJECTED, tokenpb.ReceiptDisposition_TERMINAL_REJECTED
	}
	return r, nil
}

func (s *scIssuer) set(f func()) { s.smu.Lock(); f(); s.smu.Unlock() }
func (s *scIssuer) got() []string {
	s.smu.Lock()
	defer s.smu.Unlock()
	return append([]string{}, s.arrived...)
}

func scStep(run string, n int) *tokenpb.ReportDecisionRequest {
	r := &tokenpb.ReportDecisionRequest{RobotId: "robot-1", ChainId: "chain-1", TokenId: fmt.Sprintf("t%d", n), Decision: tokenpb.Decision_PERMIT,
		ReasonCode: "OK", StepComplete: true, Detail: "complete:timeout", ReportId: fmt.Sprintf("%s-%d", run, n), ReceiptContractVersion: 1}
	r.ReportDigest, _ = corecomm.ReportDigest(r)
	return r
}

// scStamped is a completion as the agent saves it: with its run and the number it got when it arrived.
func scStamped(run string, n int, agentRun string, seq uint64, decided int64) *tokenpb.ReportDecisionRequest {
	r := scStep(run, n)
	r.AgentRunId, r.AgentSeq, r.DecidedUnixMs = agentRun, seq, decided
	r.ReportDigest, _ = corecomm.ReportDigest(r)
	return r
}

// scRun returns a report id prefix for which the file names of steps 1..n sort exactly backwards.
func scRun(t *testing.T, n int) string {
	t.Helper()
	o := &coreOutbox{}
	for k := 0; k < 100000; k++ {
		run, back := fmt.Sprintf("run%d", k), true
		for i := 1; i < n && back; i++ {
			back = o.path(scStep(run, i)) > o.path(scStep(run, i+1))
		}
		if back {
			return run
		}
	}
	t.Fatal("no report ids whose file names sort backwards")
	return ""
}

// scOutbox writes the reports into a fresh outbox folder, as a stopped agent leaves them, and opens it on s.
func scOutbox(t *testing.T, s *scIssuer, reports ...*tokenpb.ReportDecisionRequest) *coreOutbox {
	t.Helper()
	dir := t.TempDir()
	off := &scIssuer{away: true}
	o, err := newCoreOutbox(dir, "robot-1", off)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range reports {
		if err := o.save(r); err != nil {
			t.Fatal(err)
		}
	}
	o.close()
	if o, err = newCoreOutbox(dir, "robot-1", s); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(o.close)
	return o
}

func scWaitEmpty(t *testing.T, o *coreOutbox) {
	t.Helper()
	if !jointWait(10*time.Second, func() bool { return o.pendingCount() == 0 }) {
		t.Fatalf("%d reports still wait", o.pendingCount())
	}
}

func scWant(t *testing.T, got []string, want ...string) {
	t.Helper()
	if len(got) != len(want) || (len(want) > 0 && !reflect.DeepEqual(got, want)) {
		t.Fatalf("arrived %v, want %v", got, want)
	}
}

// T-SC-1
func TestSC1_WaitingCompletionsLeaveInStepOrder(t *testing.T) {
	run, s := scRun(t, 4), &scIssuer{}
	var rs []*tokenpb.ReportDecisionRequest
	for n := 1; n <= 4; n++ {
		rs = append(rs, scStamped(run, n, "agent-a", uint64(100*n), int64(1000*n)))
	}
	scWaitEmpty(t, scOutbox(t, s, rs...))
	scWant(t, s.got(), "t1", "t2", "t3", "t4")
}

// T-SC-2
func TestSC2_AnUnansweredCompletionHoldsOnlyItsOwnChain(t *testing.T) {
	run := scRun(t, 3)
	s := &scIssuer{errs: map[string]error{"t1": status.Error(codes.Unavailable, "not now")}}
	other := scStamped("other", 9, "agent-a", 5, 5000)
	other.ChainId = "chain-2"
	other.ReportDigest, _ = corecomm.ReportDigest(other)
	stop := &tokenpb.ReportDecisionRequest{RobotId: "robot-1", ChainId: "chain-1", TokenId: "stop", Decision: tokenpb.Decision_ESTOP,
		ReasonCode: "ERR_SAFETY", Fatal: true, ReportId: "stop-1", ReceiptContractVersion: 1, AgentRunId: "agent-a", AgentSeq: 9, DecidedUnixMs: 9000}
	stop.ReportDigest, _ = corecomm.ReportDigest(stop)
	o := scOutbox(t, s, scStamped(run, 1, "agent-a", 1, 1000), scStamped(run, 2, "agent-a", 2, 2000), scStamped(run, 3, "agent-a", 3, 3000), other, stop)
	jointWait(5*time.Second, func() bool { return len(s.got()) >= 2 })
	time.Sleep(700 * time.Millisecond) // more than two further passes
	scWant(t, s.got(), "stop", "t9")
	s.set(func() { s.errs = nil })
	scWaitEmpty(t, o)
	scWant(t, s.got(), "stop", "t9", "t1", "t2", "t3")
}

// T-SC-3
func TestSC3_AnAnswerThatCannotChangeHoldsNobody(t *testing.T) {
	for _, c := range []codes.Code{codes.InvalidArgument, codes.AlreadyExists} {
		t.Run(c.String(), func(t *testing.T) {
			run := scRun(t, 3)
			s := &scIssuer{errs: map[string]error{"t1": status.Error(c, "never")}}
			o := scOutbox(t, s, scStamped(run, 1, "agent-a", 1, 1000), scStamped(run, 2, "agent-a", 2, 2000), scStamped(run, 3, "agent-a", 3, 3000))
			if !jointWait(5*time.Second, func() bool { return o.pendingCount() == 1 }) {
				t.Fatalf("%d reports wait, want only the first", o.pendingCount())
			}
			scWant(t, s.got(), "t2", "t3")
		})
	}
}

// scProxy is the agent's report path as main builds it: mirror with a delegated window of the tokens, contract 1.
func scProxy(t *testing.T, s *scIssuer, tokens ...string) (*tokenProxy, *tokenMirror, *coreOutbox) {
	t.Helper()
	s.first, s.tokenIDs = 1, tokens
	q, err := newReportQueue(s, reportQueueOptions{ReceiptVersion: 1, RobotID: "robot-1", Dir: t.TempDir(), RetryMax: 200 * time.Millisecond, NoJitter: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { q.close() })
	m := newTokenMirror(s, "robot-1", time.Hour)
	m.setStream(true)
	p := &tokenProxy{c: s, m: m, f: q}
	serve(t, p)
	return p, m, q.core
}

func scReport(t *testing.T, p *tokenProxy, r *tokenpb.ReportDecisionRequest) *tokenpb.ReportDecisionResponse {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := p.ReportDecision(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// T-SC-4
func TestSC4_AStepThatJustEndedGoesBehindTheWaitingOnes(t *testing.T) {
	setup := func(t *testing.T) (*tokenProxy, *coreOutbox, *scIssuer, string) {
		run, s := scRun(t, 4), &scIssuer{}
		p, _, o := scProxy(t, s, "t1", "t2", "t3", "t4")
		s.set(func() { s.away = true })
		for n := 1; n <= 3; n++ {
			scReport(t, p, scStep(run, n))
		}
		return p, o, s, run
	}
	t.Run("link back", func(t *testing.T) {
		p, o, s, run := setup(t)
		s.set(func() { s.away = false })
		out := scReport(t, p, scStep(run, 4))
		if !out.Accepted || out.GetReceipt().GetStorage() != tokenpb.StorageLevel_ISSUER_DURABLE {
			t.Fatalf("the gate's answer is not the Issuer's: %v", out)
		}
		scWaitEmpty(t, o)
		scWant(t, s.got(), "t1", "t2", "t3", "t4")
	})
	t.Run("the first still unanswered", func(t *testing.T) {
		p, o, s, run := setup(t)
		s.set(func() { s.away, s.errs = false, map[string]error{"t1": errors.New("no answer")} })
		out := scReport(t, p, scStep(run, 4))
		time.Sleep(700 * time.Millisecond) // more than two passes of the replay loop
		scWant(t, s.got())
		tried := 0
		s.set(func() { tried = s.tried["t1"] })
		if tried == 0 {
			t.Fatal("the first completion was never tried after the link came back")
		}
		if x := out.GetReceipt(); x.GetDisposition() != tokenpb.ReceiptDisposition_RETRYABLE || x.GetStorage() != tokenpb.StorageLevel_LOCAL_DURABLE {
			t.Fatalf("the gate's answer: %v, want the one of an unreachable Issuer", out)
		}
		if n := o.pendingCount(); n != 4 {
			t.Fatalf("%d reports kept, want 4", n)
		}
	})
}

// T-SC-5
func TestSC5_ReconcileGoesPastARefusedReport(t *testing.T) {
	s := &scIssuer{refuse: map[string]bool{"t1": true}}
	m := newTokenMirror(s, "robot-1", time.Hour)
	m.pendingRep = []*tokenpb.ReportDecisionRequest{scStep("r", 1), scStep("r", 2), scStep("r", 3)}
	s.first, s.tokenIDs = 4, []string{"t4"}
	m.reconcile()
	scWant(t, s.got(), "t1", "t2", "t3")
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.pendingRep) != 0 {
		t.Fatalf("%d reports still on the list", len(m.pendingRep))
	}
}

// T-SC-6
func TestSC6_ARefusalInTheOutboxLeavesTheListAndKeepsTheWindow(t *testing.T) {
	s := &scIssuer{refuse: map[string]bool{"t1": true}}
	p, m, o := scProxy(t, s, "t1", "t2", "t3")
	s.set(func() { s.away = true })
	scReport(t, p, scStep("r", 1))
	m.mu.Lock()
	n := len(m.pendingRep)
	m.mu.Unlock()
	if n != 1 {
		t.Fatalf("precondition: %d reports on the list, want 1", n)
	}
	s.set(func() { s.away = false })
	scWaitEmpty(t, o)
	if !jointWait(2*time.Second, func() bool { m.mu.Lock(); defer m.mu.Unlock(); return len(m.pendingRep) == 0 }) {
		t.Fatal("the refused report is still on the list")
	}
	if files, _ := filepath.Glob(filepath.Join(o.dir, "*.rejected")); len(files) != 1 {
		t.Fatalf("refused evidence files %v, want one", files)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.leaseUsableLocked() || m.servingIdx != 2 {
		t.Fatalf("the window changed: usable=%v position=%d", m.leaseUsableLocked(), m.servingIdx)
	}
}

// T-SC-7
func TestSC7_AnEarlierRunOfTheAgentGoesFirst(t *testing.T) {
	run, s := scRun(t, 3), &scIssuer{}
	o := scOutbox(t, s, scStamped(run, 3, "agent-b", 2, 3000), scStamped(run, 2, "agent-b", 1, 2000), scStamped(run, 1, "agent-a", 111, 1000))
	scWaitEmpty(t, o)
	scWant(t, s.got(), "t1", "t2", "t3")
	if left, _ := os.ReadDir(o.dir); len(left) != 1 { // owner.lock
		t.Fatalf("files left in the outbox: %v", left)
	}
}
