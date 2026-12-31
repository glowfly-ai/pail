// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-UR-ST1..4 (0.2.11 delivery queues, design revision 8; approved 2026-12-27). Dropped reports are counted per
// stretch: a stretch is (robot, first_ms), first_ms being the decision time of the oldest dropped report that the
// summary's detail states. Within a stretch the largest number counts (a summary sent again, grown, or continued
// after an agent restart under a new run id); stretches are added. A summary without first_ms, or with 0 (a stretch
// of unreadable records only), falls into one stretch per robot: those stay a floor.
//
// Before, the largest number per robot counted: under steady overflow the robot agent makes a new stretch after each
// recorded summary, and the tool read 52 to 97 of 228 to 231 dropped reports (measured 2026-12-27).

import (
	"fmt"
	"testing"
)

// stretchLost runs the tool on a journal of one permit and the gap records and returns what it counts as lost.
func stretchLost(t *testing.T, recs ...rec) (*report, uint64) {
	t.Helper()
	rep := buildOK(t, writeJournal(t, append([]rec{reportRec(900, "robot-1", "r-1", permitOn("c1"))}, recs...)))
	return rep, rep.ReportsLost
}

func gapDetailAt(dropped, firstSeq int, firstMs int64) string {
	return fmt.Sprintf("gap:dropped=%d;first_seq=%d;last_seq=%d;first_ms=%d;last_ms=%d;durable=true;reasons=ERR_NO_TOKEN:%d",
		dropped, firstSeq, firstSeq+dropped-1, firstMs, firstMs+90, dropped)
}

func TestURST1_StretchesOfOneRobotAreAdded(t *testing.T) {
	rep, n := stretchLost(t, gapRec(1000, "robot-1", "run-A", 10, gapDetailAt(7, 1, 1000)), gapRec(1100, "robot-1", "run-A", 11, gapDetailAt(9, 1, 1000)),
		gapRec(1200, "robot-1", "run-A", 30, gapDetailAt(4, 20, 2000)))
	if n != 13 || rep.GapRobots != 1 || rep.GapReports != 3 {
		t.Fatalf("lost=%d robots=%d gap reports=%d, want 13 1 3", n, rep.GapRobots, rep.GapReports)
	}
}

func TestURST2_AStretchContinuedAfterARestartIsNotAdded(t *testing.T) {
	if _, n := stretchLost(t, gapRec(1000, "robot-1", "run-A", 300, gapDetailAt(241, 1, 5000)), gapRec(1100, "robot-1", "run-B", 1, gapDetailAt(241, 1, 5000)),
		gapRec(1200, "robot-1", "run-B", 2, gapDetailAt(260, 1, 5000))); n != 260 {
		t.Fatalf("lost=%d, want 260", n)
	}
}

func TestURST3_StretchesWithoutTimeStayAFloor(t *testing.T) {
	corrupt := "gap:dropped=1;first_seq=0;last_seq=0;first_ms=0;last_ms=0;durable=true;reasons=?corrupt:1"
	rep, n := stretchLost(t, gapRec(1000, "robot-1", "run-A", 10, corrupt), gapRec(1100, "robot-1", "run-A", 12, corrupt),
		gapRec(1200, "robot-2", "run-A", 10, "gap:dropped=3;first_seq=4;last_seq=6"))
	if n != 1+3 || rep.GapRobots != 2 || rep.GapReportsUncounted != 0 {
		t.Fatalf("lost=%d robots=%d uncounted=%d, want 4 2 0", n, rep.GapRobots, rep.GapReportsUncounted)
	}
}

func TestURST4_SteadyOverflowSummaries(t *testing.T) {
	// the shape the robot agent sends under steady overflow (TestDQU15_): a stretch grows while its summary is on its
	// way, is recorded, and the next drops start a new stretch
	var recs []rec
	seq, ms := 100, uint64(1000)
	for _, s := range []struct {
		firstMs int64
		counts  []int
	}{{3000, []int{60, 61, 63}}, {3500, []int{2, 4}}, {3900, []int{1, 3, 5}}} {
		for _, c := range s.counts {
			recs = append(recs, gapRec(ms, "robot-1", "run-A", seq, gapDetailAt(c, 1, s.firstMs)))
			seq++
			ms += 10
		}
	}
	if _, n := stretchLost(t, recs...); n != 63+4+5 {
		t.Fatalf("lost=%d, want 72", n)
	}
}
