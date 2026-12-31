// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-U4, U5 (0.2.11 delivery queues, slice S3; section 3.2 of the detailed functional design of the delivery
// queues). A gap summary the Issuer refuses is kept as rejected evidence and the queue goes on: oss/spec/CORE_COMM.md,
// "A durably rejected event is quarantined so it cannot block unrelated later reports." A failure that may pass —
// no connection, a timeout, a receipt that is not final — is not a refusal: the summary stays and is sent again.

import (
	"bytes"
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
	"google.golang.org/grpc"
)

// dqAnswerIssuer answers a gap summary with gapAnswer and every other report as the Issuer records it.
type dqAnswerIssuer struct {
	tokenpb.TokenServiceClient
	mu        sync.Mutex
	gapAnswer func(*tokenpb.ReportDecisionRequest) (*tokenpb.ReportDecisionResponse, error)
	gapCalls  int
	others    []string
	down      bool
}

func (f *dqAnswerIssuer) ReportDecision(_ context.Context, in *tokenpb.ReportDecisionRequest, _ ...grpc.CallOption) (*tokenpb.ReportDecisionResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return nil, errDQDown
	}
	if in.GetReasonCode() == reportGapReason {
		f.gapCalls++
		return f.gapAnswer(in)
	}
	f.others = append(f.others, in.GetReportId())
	return dqRecorded(in), nil
}

func (f *dqAnswerIssuer) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gapCalls, len(f.others)
}

// dqReceipt is a contract-1 receipt of the Issuer for in, with the given acceptance, effect and disposition.
func dqReceipt(in *tokenpb.ReportDecisionRequest, accepted bool, storage tokenpb.StorageLevel, effect tokenpb.EffectStatus, disp tokenpb.ReceiptDisposition) *tokenpb.ReportDecisionResponse {
	return &tokenpb.ReportDecisionResponse{Accepted: accepted, Receipt: &tokenpb.ReportReceipt{ContractVersion: 1, ReportId: in.ReportId,
		ReportDigest: in.ReportDigest, RobotId: in.RobotId, ReceiverInstanceId: "fake-issuer", Storage: storage, Effect: effect,
		EffectScope: tokenpb.EffectScope_SCOPE_NONE, Disposition: disp, JournalRecordRef: "fake/" + in.ReportId}}
}

// dqGapScenario overflows a queue while the Issuer is down, brings it back answering the gap with answer, and pushes
// one report after. It returns the queue folder and the log the queue wrote.
func dqGapScenario(t *testing.T, answer func(*tokenpb.ReportDecisionRequest) (*tokenpb.ReportDecisionResponse, error), wait time.Duration) (*dqAnswerIssuer, *reportQueue, string, *bytes.Buffer) {
	t.Helper()
	var logs bytes.Buffer
	var lmu sync.Mutex
	log.SetOutput(writerFunc(func(p []byte) (int, error) { lmu.Lock(); defer lmu.Unlock(); return logs.Write(p) }))
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	f := &dqAnswerIssuer{gapAnswer: answer, down: true}
	dir := t.TempDir()
	q, err := newReportQueue(f, reportQueueOptions{ReceiptVersion: 1, RobotID: "robot-1", Dir: dir, MaxBytes: 2048,
		RetryMax: 100 * time.Millisecond, NoJitter: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(q.close)
	for i := 1; i <= 60; i++ {
		q.push(dqReport(i))
	}
	dqSettled(t, q)
	if q.dropped.Load() == 0 {
		t.Fatal("no report was dropped; the test has no gap summary")
	}
	f.mu.Lock()
	f.down = false
	f.mu.Unlock()
	q.kickNow()
	// report 61 comes after the first answer to the summary (an event, not a wait): pushed while the summary is on its
	// way it would drop one more report, and a summary that grew is rightly sent again (design 3.1). It also waits until two of
	// the waiting reports have gone: pushed into a full queue it would drop one, and a new summary would go out
	jointWait(5*time.Second, func() bool {
		q.mu.Lock()
		cleared := q.gap == nil
		q.mu.Unlock()
		gaps, others := f.counts()
		return cleared && others >= 2 || gaps >= 2
	})
	q.mu.Lock()
	cleared, before := q.gap == nil, q.dropped.Load()
	q.mu.Unlock()
	q.push(dqReport(61))
	if after := q.dropped.Load(); cleared && after != before {
		t.Fatalf("report 61 made the queue drop %d; the test needs room for it", after-before)
	}
	time.Sleep(wait)
	return f, q, dir, &logs
}

type writerFunc func([]byte) (int, error)

func (w writerFunc) Write(p []byte) (int, error) { return w(p) }

func TestDQU4_RefusedGapSummaryIsKeptAndTheQueueGoesOn(t *testing.T) {
	cases := map[string]func(*tokenpb.ReportDecisionRequest) (*tokenpb.ReportDecisionResponse, error){
		"terminal rejected": func(in *tokenpb.ReportDecisionRequest) (*tokenpb.ReportDecisionResponse, error) {
			return dqReceipt(in, false, tokenpb.StorageLevel_ISSUER_DURABLE, tokenpb.EffectStatus_REJECTED, tokenpb.ReceiptDisposition_TERMINAL_REJECTED), nil
		},
		"not accepted": func(in *tokenpb.ReportDecisionRequest) (*tokenpb.ReportDecisionResponse, error) {
			return dqReceipt(in, false, tokenpb.StorageLevel_ISSUER_DURABLE, tokenpb.EffectStatus_NOT_APPLICABLE, tokenpb.ReceiptDisposition_NEW), nil
		},
	}
	for name, answer := range cases {
		t.Run(name, func(t *testing.T) {
			f, q, dir, logs := dqGapScenario(t, answer, 0)
			if !jointWait(5*time.Second, func() bool { return q.pending() == 0 }) {
				gaps, others := f.counts()
				t.Fatalf("the queue did not go on: pending %d, gap attempts %d, reports delivered %d", q.pending(), gaps, others)
			}
			if gaps, _ := f.counts(); gaps != 1 {
				t.Errorf("the refused summary was sent %d times, want once", gaps)
			}
			rej, _ := filepath.Glob(filepath.Join(dir, "rejected-*.json"))
			if len(rej) != 1 {
				t.Fatalf("rejected files: %d, want 1", len(rej))
			}
			b, _ := os.ReadFile(rej[0])
			if !bytes.Contains(b, []byte(reportGapReason)) {
				t.Errorf("the rejected file does not hold the gap summary: %s", b)
			}
			if _, err := os.Stat(filepath.Join(dir, reportGapFile)); !os.IsNotExist(err) {
				t.Errorf("%s is still there (%v)", reportGapFile, err)
			}
			if n := strings.Count(logs.String(), "report gap summary refused by the Issuer"); n != 1 {
				t.Errorf("log lines about the refused summary: %d, want 1\n%s", n, logs.String())
			}
		})
	}
}

func TestDQU5_GapSummaryWaitsThroughFailuresThatMayPass(t *testing.T) {
	cases := map[string]func(*tokenpb.ReportDecisionRequest) (*tokenpb.ReportDecisionResponse, error){
		"no connection": func(*tokenpb.ReportDecisionRequest) (*tokenpb.ReportDecisionResponse, error) { return nil, errDQDown },
		"timeout": func(*tokenpb.ReportDecisionRequest) (*tokenpb.ReportDecisionResponse, error) {
			return nil, context.DeadlineExceeded
		},
		"receipt not final": func(in *tokenpb.ReportDecisionRequest) (*tokenpb.ReportDecisionResponse, error) {
			return dqReceipt(in, true, tokenpb.StorageLevel_LOCAL_BUFFERED, tokenpb.EffectStatus_NOT_APPLICABLE, tokenpb.ReceiptDisposition_NEW), nil
		},
	}
	for name, answer := range cases {
		t.Run(name, func(t *testing.T) {
			f, q, dir, _ := dqGapScenario(t, answer, 1500*time.Millisecond)
			gaps, others := f.counts()
			if gaps < 2 {
				t.Errorf("the summary was tried %d times in 1.5 s, want it sent again", gaps)
			}
			if others != 0 {
				t.Errorf("%d reports went out while the summary at the head waits", others)
			}
			rej, _ := filepath.Glob(filepath.Join(dir, "rejected-*.json"))
			if len(rej) != 0 {
				t.Errorf("rejected files: %d, want 0", len(rej))
			}
			if _, err := os.Stat(filepath.Join(dir, reportGapFile)); err != nil {
				t.Errorf("%s is gone: %v", reportGapFile, err)
			}
			if q.pending() == 0 {
				t.Error("the queue is empty")
			}
		})
	}
}
