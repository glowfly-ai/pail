// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package rigjudge

import (
	"strings"
	"testing"
)

// The case is about a permit that is in force when the agent is cut. A run in
// which the gate had already ended the permit before the cut did not start the
// case, whatever came after: it is not a PASS.
func TestCA09APermitThatEndedBeforeTheCutIsInconclusive(t *testing.T) {
	s := good()
	ended := outcome(cut-500, "BLOCK", "ERR_ISSUER_UNREACHABLE")
	s.gate = append([]string{s.gate[0], ended}, s.gate[1:]...)
	v := run(s)
	if v.Status != Inconclusive {
		t.Fatalf("a run whose permit ended 500 ms before the cut is judged %s: %s", v.Status, v.Detail)
	}
	if !strings.Contains(v.Detail, "before the cut") {
		t.Errorf("the detail does not say that the permit had ended before the cut: %q", v.Detail)
	}
}

// A permit that was renewed before the cut is in force: the last outcome before
// the cut decides, not an earlier one.
func TestCA09ALaterPermitBeforeTheCutCounts(t *testing.T) {
	s := good()
	s.gate = append([]string{outcome(cut-5000, "BLOCK", "ERR_NO_TOKEN")}, s.gate...)
	if v := run(s); v.Status != Pass {
		t.Fatalf("a run with a permit in force at the cut is judged %s: %s", v.Status, v.Detail)
	}
}
