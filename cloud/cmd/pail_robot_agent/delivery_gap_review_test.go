// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// Cases the independent review of slices S2 and S3 found missing (0.2.11 delivery queues; section 3.2 of the detailed
// functional design of the delivery queues).
//
// T-DQ-U5b: a receipt that does not fit the request (ErrReceipt) and a cohort mismatch of the Issuer are not
// refusals: the gap summary stays, nothing is set aside.
// T-DQ-U13: a refused gap summary beyond the bound of the rejection quarantine (4096 files, 16 MiB) is counted, not
// kept, and the queue goes on all the same.
// T-DQ-U14: the log line of a refused summary names its span as the design writes it:
// "report gap summary refused by the Issuer (dropped=N first_seq=A last_seq=B)".

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestDQU5b_ReceiptMismatchAndCohortMismatchAreNotRefusals(t *testing.T) {
	cases := map[string]func(*tokenpb.ReportDecisionRequest) (*tokenpb.ReportDecisionResponse, error){
		"receipt of another report": func(in *tokenpb.ReportDecisionRequest) (*tokenpb.ReportDecisionResponse, error) {
			r := dqReceipt(in, false, tokenpb.StorageLevel_ISSUER_DURABLE, tokenpb.EffectStatus_REJECTED, tokenpb.ReceiptDisposition_TERMINAL_REJECTED)
			r.Receipt.ReportId = "another-report"
			return r, nil
		},
		"cohort mismatch": func(*tokenpb.ReportDecisionRequest) (*tokenpb.ReportDecisionResponse, error) {
			return nil, status.Error(codes.FailedPrecondition, cohortMismatchMsg)
		},
	}
	for name, answer := range cases {
		t.Run(name, func(t *testing.T) {
			f, q, dir, _ := dqGapScenario(t, answer, 1500*time.Millisecond)
			if gaps, _ := f.counts(); gaps < 1 {
				t.Fatal("the summary was never sent")
			}
			rej, _ := filepath.Glob(filepath.Join(dir, "rejected-*.json"))
			if len(rej) != 0 {
				t.Errorf("rejected files: %d, want 0", len(rej))
			}
			if _, err := os.Stat(filepath.Join(dir, reportGapFile)); err != nil {
				t.Errorf("%s is gone: %v", reportGapFile, err)
			}
			if q.pending() == 0 {
				t.Error("the queue is empty: the summary was given up")
			}
		})
	}
}

func TestDQU13_RefusedGapSummaryBeyondTheQuarantineBound(t *testing.T) {
	refuse := func(in *tokenpb.ReportDecisionRequest) (*tokenpb.ReportDecisionResponse, error) {
		return dqReceipt(in, false, tokenpb.StorageLevel_ISSUER_DURABLE, tokenpb.EffectStatus_REJECTED, tokenpb.ReceiptDisposition_TERMINAL_REJECTED), nil
	}
	f, q, dir, logs := dqGapScenarioFull(t, refuse, func(dir string) {
		for i := 0; i < 4096; i++ { // the quarantine is full: 4096 files
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("rejected-full-%04d.json", i)), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	})
	if !jointWait(5*time.Second, func() bool { return q.pending() == 0 }) {
		gaps, others := f.counts()
		t.Fatalf("the queue did not go on: pending %d, gap attempts %d, reports %d", q.pending(), gaps, others)
	}
	rej, _ := filepath.Glob(filepath.Join(dir, "rejected-*.json"))
	if len(rej) != 4096 {
		t.Errorf("rejected files: %d, want the 4096 that were there (beyond the bound nothing is kept)", len(rej))
	}
	if q.refusedNotRetained.Load() != 1 {
		t.Errorf("refused and not kept: %d, want 1", q.refusedNotRetained.Load())
	}
	if !strings.Contains(logs.String(), "report gap summary refused by the Issuer") {
		t.Errorf("no log line:\n%s", logs.String())
	}
}

func TestDQU14_RefusedGapSummaryLogLine(t *testing.T) {
	refuse := func(in *tokenpb.ReportDecisionRequest) (*tokenpb.ReportDecisionResponse, error) {
		return dqReceipt(in, false, tokenpb.StorageLevel_ISSUER_DURABLE, tokenpb.EffectStatus_REJECTED, tokenpb.ReceiptDisposition_TERMINAL_REJECTED), nil
	}
	_, q, _, logs := dqGapScenario(t, refuse, 0)
	jointWait(5*time.Second, func() bool { return q.pending() == 0 })
	want := regexp.MustCompile(`report gap summary refused by the Issuer \(dropped=\d+ first_seq=\d+ last_seq=\d+\)`)
	if !want.MatchString(logs.String()) {
		t.Fatalf("the log line does not name the span as the design writes it:\n%s", logs.String())
	}
}

// dqGapScenarioFull is dqGapScenario with prepare(dir) run on the queue folder before the Issuer answers.
func dqGapScenarioFull(t *testing.T, answer func(*tokenpb.ReportDecisionRequest) (*tokenpb.ReportDecisionResponse, error), prepare func(string)) (*dqAnswerIssuer, *reportQueue, string, *strings.Builder) {
	t.Helper()
	var logs strings.Builder
	var mu sync.Mutex
	log.SetOutput(writerFunc(func(p []byte) (int, error) { mu.Lock(); defer mu.Unlock(); return logs.Write(p) }))
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	f := &dqAnswerIssuer{gapAnswer: answer, down: true}
	dir := t.TempDir()
	prepare(dir)
	q, err := newReportQueue(f, reportQueueOptions{ReceiptVersion: 1, RobotID: "robot-1", Dir: dir, MaxBytes: 2048,
		RetryMax: 100 * time.Millisecond, NoJitter: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(q.close)
	for i := 1; i <= 60; i++ {
		q.push(dqReport(i))
	}
	f.mu.Lock()
	f.down = false
	f.mu.Unlock()
	q.kickNow()
	return f, q, dir, &logs
}
