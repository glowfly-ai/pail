// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package rigjudge

import (
	"strings"
	"testing"
)

// A report lists every case of the contract whatever the run managed to do: a
// case whose phase did not produce a row is INCONCLUSIVE, not absent.
func TestEveryCaseHasARowEvenWhenItsPhaseDidNotRun(t *testing.T) {
	all := WithUnmeasured([]Row{{ID: "CA-01", Status: "PASS"}, {ID: "RIG-PLAN", Status: "FAIL"}})
	got := map[string]Row{}
	for _, r := range all {
		got[r.ID] = r
	}
	for _, id := range []string{"CA-06", "CA-07", "CA-19", "CB-1", "CB-2"} {
		r, ok := got[id]
		if !ok || r.Status != "INCONCLUSIVE" || r.Title == "" || !strings.Contains(r.Detail, "did not") {
			t.Errorf("%s: %+v, want an INCONCLUSIVE row that says its phase did not produce it", id, r)
		}
	}
	if got["CA-01"].Status != "PASS" {
		t.Errorf("a measured case was replaced: %+v", got["CA-01"])
	}
	ids := CaseIDs()
	if len(ids) != 20 {
		t.Fatalf("%d case ids, want the 20 of the adapter contract: %v", len(ids), ids)
	}
	for _, id := range ids {
		if _, ok := got[id]; !ok {
			t.Errorf("%s has no row", id)
		}
	}
}

// A rig row that could not be decided is counted, so that a run with one does
// not look like a clean run.
func TestRigRowsThatCouldNotBeDecidedAreCounted(t *testing.T) {
	c := Count([]Row{{ID: "RIG-ATTEST", Status: "INCONCLUSIVE"}, {ID: "RIG-SHUTDOWN", Status: "PASS"}, {ID: "CA-01", Status: "PASS"}})
	if c.RigChecks != 1 || c.RigInconclusive != 1 || c.Executed != 1 || c.Inconclusive != 0 {
		t.Fatalf("counts %+v", c)
	}
}
