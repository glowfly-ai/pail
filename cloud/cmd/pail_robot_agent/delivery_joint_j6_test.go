// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-J6 (0.2.11 delivery queues, slice S4; section 4.1 of the detailed functional design). An agent of 0.2.10 or
// older sends its gap summary on the old wire and sends it again until it is accepted; before 0.2.11 the Issuer never
// accepted it and the agent's queue stood still for good. From 0.2.11 the Issuer accepts it, so upgrading the Issuer
// alone frees such a robot. The request is the one the old agent builds (reportqueue.go of f25123a8, the gap summary
// in next()): robot, BLOCK, ERR_REPORT_GAP, the detail, the decided time, run id, sequence number, "replayed".

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
)

func TestDQJ6_OldWireGapSummaryIsAccepted(t *testing.T) {
	base := t.TempDir()
	issuer := startJointIssuer(t, filepath.Join(base, "journal"))
	tc := jointDial(t, issuer.addr())
	req := &tokenpb.ReportDecisionRequest{RobotId: "robot-1", Decision: tokenpb.Decision_BLOCK, ReasonCode: reportGapReason,
		Detail:        "gap:dropped=275;first_seq=4;last_seq=279;first_ms=1766800000000;last_ms=1766800001000;durable=true;reasons=ERR_NO_TOKEN:275",
		DecidedUnixMs: time.Now().UnixMilli(), AgentRunId: "0b7e2a4c-1d1f-4b0e-9c55-1a2b3c4d5e6f", AgentSeq: 316, Delivery: reportDeliveryReplayed}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a, err := tc.ReportDecision(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if !a.GetAccepted() {
		t.Errorf("the Issuer did not accept an old agent's gap summary: the old agent sends it again for ever")
	}
	issuer.stop()
	decisions, _ := jointJournal(t, issuer.dir)
	gaps := 0
	for _, d := range decisions {
		if d.Gap && d.Version == 0 && !d.Duplicate {
			gaps++
		}
	}
	if gaps != 1 {
		t.Errorf("old-wire gap records in the journal: %d, want 1", gaps)
	}
}
