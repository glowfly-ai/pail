// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-SC-8 (0.2.11, list row 147): the agent's real report path against the Issuer's real handlers. Three steps of a
// plan end while the Issuer is away and the fourth right after it is back. Every completion must be recorded as
// accepted, in step order. Expected values: the four steps of the plan; requirement SC-R1 of the design. Named
// TestDQJ so that the contract test T-DQ-C1 runs it and refuses a skip.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/glowfly/pail/services/internal/blackbox"
	"github.com/glowfly/pail/services/internal/corecomm"
)

func TestDQJ7_CompletionsOfAnOutageAreAllAccepted(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "journal")
	t.Setenv("JOINT_ISSUER_PLAN_STEPS", "4")
	issuer := startJointIssuer(t, dir)
	var plan struct {
		Chain  string   `json:"chain"`
		Tokens []string `json:"tokens"`
	}
	b, err := os.ReadFile(filepath.Join(dir, "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &plan); err != nil || len(plan.Tokens) != 4 {
		t.Fatalf("plan %s: %v", b, err)
	}
	tc := jointDial(t, issuer.addr())
	q, err := newReportQueue(tc, reportQueueOptions{ReceiptVersion: 1, RobotID: "robot-1", Dir: filepath.Join(base, "queue"), RetryMax: time.Second, NoJitter: true})
	if err != nil {
		t.Fatal(err)
	}
	defer q.close()
	m := newTokenMirror(tc, "robot-1", time.Hour)
	wireCohortGuard(q, m, func(e error) { t.Logf("cohort refusal: %v", e) })
	m.setStream(true)
	p := &tokenProxy{c: tc, m: m, f: q}
	if first := serve(t, p); first.GetChainId() != plan.Chain || !m.leaseHeld() {
		t.Fatalf("no delegated window for the plan: %v", first)
	}

	run := scRun(t, 4)
	end := func(n int) {
		r := scStep(run, n)
		r.ChainId, r.TokenId = plan.Chain, plan.Tokens[n-1]
		r.ReportDigest, _ = corecomm.ReportDigest(r)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if _, err := p.ReportDecision(ctx, r); err != nil {
			t.Fatalf("step %d: %v", n, err)
		}
	}
	for n := 1; n < 4; n++ { // an outbox that sends by file name must not pass by luck
		if q.core.path(scStep(run, n)) <= q.core.path(scStep(run, n+1)) {
			t.Fatalf("precondition: the file names of steps %d and %d sort in step order", n, n+1)
		}
	}
	issuer.stop()
	for n := 1; n <= 3; n++ {
		end(n)
	}
	if n := q.core.pendingCount(); n != 3 {
		t.Fatalf("precondition: %d completions wait, want 3", n)
	}
	issuer.start()
	done := make(chan struct{})
	go func() { m.reconcile(); close(done) }() // what the agent does when its stream is back
	end(4)
	<-done
	jointWait(15*time.Second, func() bool { return q.core.pendingCount() == 0 })
	left := q.core.pendingCount()
	issuer.stop()

	var steps []string
	refused := 0
	if _, err := blackbox.WalkDir(dir, func(r blackbox.Record) error {
		var x struct {
			StepComplete bool   `json:"step_complete"`
			Result       string `json:"completion_result"`
			Index        int32  `json:"consumed_sequence_index"`
			Phase        string `json:"phase"`
		}
		if r.Type != blackbox.RecordGateDecision && r.Type != blackbox.RecordCoreReport {
			return nil
		}
		if err := json.Unmarshal(r.Payload, &x); err != nil {
			return err
		}
		if x.Phase == "REJECTED" {
			refused++
		}
		if r.Type == blackbox.RecordGateDecision && x.StepComplete {
			steps = append(steps, fmt.Sprintf("%d %s", x.Index, x.Result))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(q.core.dir, "*.rejected"))
	if want := []string{"1 accepted", "2 accepted", "3 accepted", "4 accepted"}; !reflect.DeepEqual(steps, want) || refused != 0 || len(files) != 0 || left != 0 {
		t.Fatalf("the Issuer recorded %v (want %v); refused reports %d, refused files on the robot %d, still waiting %d", steps, want, refused, len(files), left)
	}
}
