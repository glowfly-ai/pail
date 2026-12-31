// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-U17i (0.2.11 delivery queues, design revision 9, section 3.4 item 3): after the start has skipped the reports the summary
// already counts, the queue knows how many wait. drain and the pending count rely on it.

import "testing"

func TestDQU17i_TheWaitingCountAfterTheSkip(t *testing.T) {
	dir := t.TempDir()
	none := &dqStopIssuer{c: newDQTally(), accept: dqNone}
	q := dqStopQueue(t, none, dir)
	defer q.close()
	dqStopFill(t, q, 1, 40)
	stopped := dqStopCopy(t, q, dir)
	q2 := dqStopQueue(t, none, stopped)
	defer q2.close()
	q2.mu.Lock()
	defer q2.mu.Unlock()
	lie := 0
	for off := q2.disk.head; off < q2.disk.size; lie++ {
		n, err := q2.disk.recordLenAt(off)
		if err != nil {
			t.Fatal(err)
		}
		off += n
	}
	if want := 40 - int(q2.gap.Dropped); lie != want || q2.disk.records != want {
		t.Fatalf("40 pushed, %d counted as dropped: %d records lie behind the head and the queue counts %d, want %d", q2.gap.Dropped, lie, q2.disk.records, want)
	}
}
