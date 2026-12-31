// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import (
	"bytes"
	"strings"
	"testing"
)

// The declared line states every declared number, decision_data_years included.
func TestRETV_DeclaredLineCarriesDecisionDataYears(t *testing.T) {
	var out bytes.Buffer
	rep := retentionReport{Policy: "sealed", Retention: "declared"}
	rep.Years.BlackboxYears, rep.Years.AnchorYears, rep.Years.LowerBoundYears, rep.Years.DecisionDataYears = 5, 7, 5, 2
	printRetention(&out, rep, 0)
	if !strings.Contains(out.String(), "RETENTION retention=declared blackbox_years=5 anchor_years=7 lower_bound_years=5 decision_data_years=2\n") {
		t.Fatalf("declared line: %s", out.String())
	}
}
