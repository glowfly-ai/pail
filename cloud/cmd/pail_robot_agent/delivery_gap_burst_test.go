// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-U33 (0.2.11 delivery queues, design revision 11, section 3.5 item 1): several reports can be decided in one millisecond. A
// stretch that begins with one of them must not take the name (first_ms) of the stretch before it, or its readers take the
// larger of the two numbers instead of their sum.

import (
	"testing"
	"time"

	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
)

func TestDQU33_StretchesOfOneMillisecondHaveTheirOwnNames(t *testing.T) {
	c := newDQTally()
	q := dqStopQueue(t, &dqStopIssuer{c: c, accept: dqAll}, t.TempDir())
	defer q.close()
	drop := func(ms int64) {
		q.mu.Lock()
		q.recordDropLocked(&tokenpb.ReportDecisionRequest{ReasonCode: "ERR_NO_TOKEN", AgentSeq: q.seq.Add(1), DecidedUnixMs: ms})
		q.mu.Unlock()
		q.cond.Signal()
		if !jointWait(3*time.Second, func() bool { return q.pending() == 0 }) {
			t.Fatal("the summary was not recorded")
		}
	}
	for _, ms := range []int64{5000, 5000, 5000, 5001, 4999, 7000} { // each drop is a stretch: the one before was recorded
		drop(ms)
	}
	if _, read := c.counts(); read != 6 || len(c.gaps) != 6 {
		t.Fatalf("6 stretches of one report each read as %d reports in %d stretches: %v", read, len(c.gaps), c.gaps)
	}
	if c.gaps["5000"] != 1 || c.gaps["7000"] != 1 {
		t.Errorf("a stretch whose time is free keeps it: %v", c.gaps)
	}
	drop(0) // no time: 0 stays 0, those stretches are a floor
	if c.gaps["0"] != 1 {
		t.Errorf("a stretch without a time got one: %v", c.gaps)
	}
}
