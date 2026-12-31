// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-U18d (0.2.11 delivery queues, design revision 9, section 3.4 item 6): the log was emptied, saving head 0 failed, and
// the queue goes on. The head on disk then belongs to the longer file of before; the next report is not written until
// the head is saved, or a start after a stop would begin in the middle of the new reports.

import (
	"testing"
)

func TestDQU18d_HeadSavedBeforeTheEmptiedLogFillsAgain(t *testing.T) {
	dir, c := t.TempDir(), newDQTally()
	q := dqStopQueue(t, &dqStopIssuer{c: c, accept: dqNone}, dir)
	defer q.close()
	for n := 101; n <= 103; n++ {
		q.push(dqStopReport(n))
	}
	q.mu.Lock()
	l := q.disk
	l.head, l.records = l.size, 0 // the three went; reset() saves the end of the file, empties it, and its last step fails
	if err := l.persistHead(true); err != nil {
		t.Fatal(err)
	}
	if err := l.f.Truncate(0); err != nil {
		t.Fatal(err)
	}
	l.size, l.head, l.headStale = 0, 0, true
	q.mu.Unlock()
	for n := 1; n <= 9; n++ {
		q.push(dqStopReport(n))
	}
	if q.dropped.Load() != 0 {
		t.Fatalf("dropped %d; the test needs none", q.dropped.Load())
	}
	dqStopStart(t, dqStopCopy(t, q, dir), c)
	delete(c.reports, dqStopReport(101).GetReportId()) // on its way when the test took it out of the log
	dqStopCheck(t, c, 9)
}
