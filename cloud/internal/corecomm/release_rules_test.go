// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
package corecomm

// More of T-LK-8 and T-LK-10 (0.2.11, list row 148), asked for by the review. Expected values: section 4, items 3, 10
// and 16 of the design.

import "testing"

func TestLK8_TheRefusedPlanMustBeTheRobotsAndTheCancelledOne(t *testing.T) {
	cancelKey, bareKey, keptKey := Key("s", "r1", "CANCEL", "c"), Key("s", "r1", "REPORT", "bare"), Key("s", "r1", "SUBMIT", "kept")
	bare := func(phase string, more raw) raw { return rawEntry("REPORT", "bare", "r1", "", "", phase, more) }
	relay := func(robot, plan string, keys ...string) raw {
		return rawEntry("SUBMIT", "relay", robot, plan, "", "OUTCOME_UNKNOWN", raw{"refused_for": keys})
	}
	cancel := rawEntry("CANCEL", "c", "r1", "p1", "", "COMMITTED", raw{"response": releaseCancel(true)})
	kept := func(more raw) raw {
		m := raw{"refused_for": []string{bareKey}}
		for k, v := range more {
			m[k] = v
		}
		return rawEntry("SUBMIT", "kept", "r1", "p0", "", "OUTCOME_UNKNOWN", m)
	}
	ended := raw{"ended_by": cancelKey}
	for _, c := range []struct {
		name string
		ok   bool
		rs   []raw
	}{
		{"its own", true, []raw{bare("IN_PROGRESS", nil), relay("r1", "p1", bareKey), cancel, bare("OUTCOME_UNKNOWN", ended)}},
		{"another robot's", false, []raw{bare("IN_PROGRESS", nil), relay("r2", "p1", bareKey), cancel, bare("OUTCOME_UNKNOWN", ended)}},
		{"another plan", false, []raw{bare("IN_PROGRESS", nil), relay("r1", "p7", bareKey), cancel, bare("OUTCOME_UNKNOWN", ended)}},
		{"an earlier kept plan, listed", true, []raw{bare("IN_PROGRESS", nil), kept(nil), relay("r1", "p1", bareKey, keptKey), cancel, kept(ended)}},
		{"an earlier kept plan, not listed", false, []raw{bare("IN_PROGRESS", nil), kept(nil), relay("r1", "p1", bareKey), cancel, kept(ended)}},
	} {
		w := releaseWriter(t)
		writeRaw(t, w, c.rs...)
		if _, err := OpenJournal(w); (err == nil) != c.ok {
			t.Errorf("%s: opens=%v (%v), want %v", c.name, err == nil, err, c.ok)
		}
	}
}

func TestLK10_AReportOfAnotherChainIsNotReleased(t *testing.T) {
	j := releaseJournal(t, releaseWriter(t))
	old := releaseBegin(t, j, "REPORT", "old", "r1", "p1", "c0")
	c, err := j.Finish(releaseBegin(t, j, "CANCEL", "cancel", "r1", "p1", "c1"), "COMMITTED", releaseCancel(true))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := j.Release(c, false); err != nil || len(got) != 0 || !j.entries[old.Key].Blocking() {
		t.Fatalf("released %v (%v)", got, err)
	}
}
