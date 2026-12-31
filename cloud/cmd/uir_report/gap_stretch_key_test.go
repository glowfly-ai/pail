// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-UR-ST5 and ST6 (0.2.11 delivery queues, design revision 10): what names a stretch is first_ms and nothing else.

import (
	"fmt"
	"testing"
)

func gapDetailSpan(dropped int, firstMs, lastMs int64) string {
	return fmt.Sprintf("gap:dropped=%d;first_seq=1;last_seq=%d;first_ms=%d;last_ms=%d;durable=true;reasons=ERR_NO_TOKEN:%d",
		dropped, dropped, firstMs, lastMs, dropped)
}

// The last dropped report moves while a stretch grows, and two stretches can end in the same millisecond.
func TestURST5_TheLastTimeDoesNotNameAStretch(t *testing.T) {
	if _, n := stretchLost(t, gapRec(1000, "robot-1", "run-A", 10, gapDetailSpan(7, 1000, 1500)),
		gapRec(1100, "robot-1", "run-A", 11, gapDetailSpan(9, 1000, 1800)),
		gapRec(1200, "robot-1", "run-A", 30, gapDetailSpan(4, 1700, 1800))); n != 9+4 {
		t.Fatalf("lost=%d, want 13", n)
	}
}

// A stretch without a time that grew is one stretch, whatever else its detail says.
func TestURST6_AStretchWithoutTimeThatGrows(t *testing.T) {
	if _, n := stretchLost(t, gapRec(1000, "robot-1", "run-A", 10, gapDetailSpan(1, 0, 0)),
		gapRec(1100, "robot-1", "run-A", 11, gapDetailSpan(2, 0, 5000)),
		gapRec(1200, "robot-1", "run-A", 12, gapDetailSpan(3, 0, 5010))); n != 3 {
		t.Fatalf("lost=%d, want 3", n)
	}
}
