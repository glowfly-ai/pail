// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-U18a and U18b (0.2.11 delivery queues, design revision 9, section 3.4 item 5): the process stops while the report
// log is rewritten into a fresh file. The steps are the ones compact() takes, one by one; the folder is copied between them.

import "testing"

func dqStopInCompact(t *testing.T, swapped bool) {
	dir, c := t.TempDir(), newDQTally()
	q := dqStopQueue(t, &dqStopIssuer{c: c, accept: dqNone}, dir)
	defer q.close()
	dqStopFill(t, q, 1, 18)
	q.mu.Lock()
	if q.disk.head == 0 || q.disk.head >= q.disk.size {
		t.Fatalf("head %d of %d: nothing to rewrite", q.disk.head, q.disk.size)
	}
	fresh, err := q.disk.writeTail()
	if err == nil {
		err = q.disk.saveHeadBeforeSwap(fresh)
	}
	if err == nil && swapped {
		err = q.disk.swap(fresh)
	}
	q.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	dqStopStart(t, dqStopCopy(t, q, dir), c)
	dqStopCheck(t, c, 18)
}

func TestDQU18a_StopBeforeTheFreshLogIsInPlace(t *testing.T) { dqStopInCompact(t, false) }

func TestDQU18b_StopAfterTheFreshLogIsInPlace(t *testing.T) { dqStopInCompact(t, true) }
