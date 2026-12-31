// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-LK-11 (0.2.11, list row 148): the Issuer dies while it handles a stop. The robot is held until an operator
// cancels the plan; then the agent's outbox empties and the agent is served the next plan. The agent's real report
// path runs against the Issuer's real handlers. Expected values: requirements LK-R1 and LK-R2 of the design. Named
// TestDQJ so that the contract test T-DQ-C1 runs it and refuses a skip.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glowfly/pail/services/internal/corecomm"
	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
	"google.golang.org/protobuf/proto"
)

// jointHelper runs one test of the Issuer's test binary on the journal while the Issuer is stopped.
func jointHelper(t *testing.T, j *jointIssuer, test, env string) {
	t.Helper()
	cmd := exec.Command(j.bin, "-test.run", "^"+test+"$", "-test.v")
	cmd.Dir = filepath.Join(jointModuleRoot(t), "issuer", "internal", "grpcserver")
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "PAIL_") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "JOINT_ISSUER_DIR="+j.dir, env)
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "--- PASS: "+test) {
		t.Fatalf("%s: %v\n%s", test, err, out)
	}
}

func TestDQJ8_ACancelFreesTheRobotOfAnUnfinishedStop(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "journal")
	t.Setenv("JOINT_ISSUER_PLAN_STEPS", "2")
	issuer := startJointIssuer(t, dir)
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
	first := serve(t, p)

	issuer.stop()
	stop := &tokenpb.ReportDecisionRequest{RobotId: "robot-1", ChainId: first.GetChainId(), TokenId: first.GetToken().GetToken().GetTokenId(),
		Decision: tokenpb.Decision_ESTOP, ReasonCode: "ERR_SAFETY_UNSAFE", Fatal: true, ReportId: "stop-1", ReceiptContractVersion: 1}
	stop.ReportDigest, _ = corecomm.ReportDigest(stop)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, _ = p.ReportDecision(ctx, stop)
	cancel()
	if n := q.core.pendingCount(); n != 1 {
		t.Fatalf("precondition: %d reports wait, want the stop", n)
	}
	raw, _ := proto.Marshal(stop)
	jointHelper(t, issuer, "TestJointLeaveUnfinished", "JOINT_LEAVE_UNFINISHED="+base64.StdEncoding.EncodeToString(raw))

	issuer.start()
	jointWait(20*time.Second, func() bool { // the connection comes back after its own delay
		_, err = tc.ReportDecision(context.Background(), stop)
		return err == nil || strings.Contains(err.Error(), corecomm.ReportOutcomeUnknown)
	})
	if err == nil || !strings.Contains(err.Error(), corecomm.ReportOutcomeUnknown) {
		t.Fatalf("precondition: the stop is answered %v, want an unknown outcome", err)
	}
	time.Sleep(time.Second) // four passes of the outbox
	if n := q.core.pendingCount(); n != 1 {
		t.Fatalf("%d reports wait before the cancel, want the stop: nothing but a cancel releases it", n)
	}
	issuer.stop()
	jointHelper(t, issuer, "TestJointCancelThenPlan", "JOINT_CANCEL_THEN_PLAN=1")
	var next struct {
		Chain string `json:"chain"`
	}
	b, err := os.ReadFile(filepath.Join(dir, "next.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &next); err != nil || next.Chain == "" {
		t.Fatalf("next plan %s: %v", b, err)
	}
	issuer.start()
	if !jointWait(20*time.Second, func() bool { return q.core.pendingCount() == 0 }) {
		t.Fatal("the released stop is still sent")
	}
	if f, _ := filepath.Glob(filepath.Join(q.core.dir, "*.rejected")); len(f) != 1 {
		t.Fatalf("the robot keeps %v, want the refusal of the stop as evidence", f)
	}
	var got *tokenpb.GetActiveTokenResponse
	jointWait(10*time.Second, func() bool {
		got, err = p.GetActiveToken(context.Background(), &tokenpb.GetActiveTokenRequest{RobotId: "robot-1"})
		return err == nil && got.GetChainId() == next.Chain && got.GetStatus() == tokenpb.ActiveTokenStatus_OK
	})
	if err != nil || got.GetChainId() != next.Chain || got.GetStatus() != tokenpb.ActiveTokenStatus_OK {
		t.Fatalf("the agent is served %v %v, want the next plan %s", got, err, next.Chain)
	}
}
