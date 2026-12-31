// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
package corecomm

// T-LK-22 (0.2.11, list row 148): whatever Release writes, the next start can read.

import "testing"

func TestLK22_AJournalAfterAReleaseOpens(t *testing.T) {
	for _, cancelled := range []bool{true, false} {
		w := releaseWriter(t)
		j := releaseJournal(t, w)
		bare := releaseBegin(t, j, "REPORT", "bare", "r1", "", "")
		if _, _, err := j.Begin(Entry{Scope: "s", Robot: "r1", Plan: "p1", Kind: "SUBMIT", ID: "kept", Digest: make([]byte, 32), RefusedFor: []string{bare.Key}}); err != nil {
			t.Fatal(err)
		}
		c, err := j.Finish(releaseBegin(t, j, "CANCEL", "c", "r1", "p1", ""), "COMMITTED", releaseCancel(cancelled))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := j.Release(c, true); err != nil || len(got) != 2 {
			t.Fatalf("cancelled=%v: released %v (%v)", cancelled, got, err)
		}
		if releaseJournal(t, w).Blocked("r1") {
			t.Fatalf("cancelled=%v: still held", cancelled)
		}
	}
}
