// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import (
	"strings"
	"testing"

	operatorpb "github.com/glowfly/pail/services/proto/operatorv1"
)

// 0.2.8 list row 24 (R24-3 / S24-2): operator_cli -mode list-stops prints the issuer-wide state and one line per
// stopped robot (name, since in UTC, reason, report id). It needs no operator key, so it never creates one.
func TestListStops_PrintsTheStateAndOneLinePerRobot(t *testing.T) {
	out := formatSafeStops(&operatorpb.ListSafeStopsResponse{IssuerState: "NORMAL", Robots: []*operatorpb.RobotSafeStop{
		{RobotId: "robot-1", SinceUnixMs: 1796515200000, ReasonCode: "ERR_TAMPERED", ReportId: "rep-1"},
		{RobotId: "robot-2", ReasonCode: "ERR_BAD_TOKEN"},
	}})
	want := []string{
		"issuer state: NORMAL",
		"robots under a safe stop: 2",
		"robot-1\t2026-12-06T00:00:00Z\tERR_TAMPERED\trep-1",
		"robot-2\tunknown\tERR_BAD_TOKEN\t-",
	}
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Fatalf("output lacks %q:\n%s", w, out)
		}
	}
	if none := formatSafeStops(&operatorpb.ListSafeStopsResponse{IssuerState: "NORMAL"}); !strings.Contains(none, "robots under a safe stop: 0") {
		t.Fatalf("empty list output:\n%s", none)
	}
}

func TestListStops_NeedsNoOperatorKey(t *testing.T) {
	if needsOperatorKey("list-stops") || !needsOperatorKey("unlock") || !needsOperatorKey("revoke") || !needsOperatorKey("print-pubkey") {
		t.Fatal("list-stops must not load or create the operator key; the other modes do")
	}
}
