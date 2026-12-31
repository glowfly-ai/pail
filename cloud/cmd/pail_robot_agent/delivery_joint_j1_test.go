// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-J1 (section 2 of the detailed test design of the delivery queues; list row 143). The reproduction of 2026-12-27
// as a routine test: a queue that overflowed while the Issuer was
// away must deliver what it kept, and what comes after, once the Issuer is back.
//
// Expected values come from the specification and from what this test puts in, never from the queue:
//   - oss/spec/CORE_COMM.md: "A durably rejected event is quarantined so it cannot block unrelated later reports."
//   - requirements DQ-R2 and DQ-R3 of the high-level functional design of the delivery queues.
//   - 308 reports pushed, each with its own report id; the queue's own counters are only printed.

import (
	"fmt"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/glowfly/pail/services/internal/corecomm"
	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
)

func dqReport(n int) *tokenpb.ReportDecisionRequest {
	r := &tokenpb.ReportDecisionRequest{RobotId: "robot-1", Decision: tokenpb.Decision_BLOCK, ReasonCode: "ERR_NO_TOKEN",
		Detail: "dq-j1", ReportId: fmt.Sprintf("gate-report-%04d", n), ReceiptContractVersion: 1, EffectiveMode: "observe"}
	r.ReportDigest, _ = corecomm.ReportDigest(r)
	return r
}

func TestDQJ1_QueueDeliversAfterOverflow(t *testing.T) {
	base := t.TempDir()
	issuer := startJointIssuer(t, filepath.Join(base, "journal"))
	tc := jointDial(t, issuer.addr())
	// as main() builds it: contract 1, a durable log, the cohort guard and the mirror; the log is 4 KiB here
	q, err := newReportQueue(tc, reportQueueOptions{ReceiptVersion: 1, RobotID: "robot-1", Dir: filepath.Join(base, "queue"),
		MaxBytes: 4096, RetryMax: time.Second, NoJitter: true})
	if err != nil {
		t.Fatal(err)
	}
	defer q.close()
	m := newTokenMirror(tc, "robot-1", 200*time.Millisecond)
	wireCohortGuard(q, m, func(e error) { t.Logf("cohort refusal: %v", e) })

	seqOf := map[int]uint64{} // report number -> the agent_seq the queue stamped on it
	n := 0
	push := func(k int) {
		for i := 0; i < k; i++ {
			n++
			r := dqReport(n)
			q.push(r)
			seqOf[n] = r.GetAgentSeq()
		}
	}
	state := func(what string) {
		t.Logf("%s: sent=%d pending=%d dropped=%d refused=%d", what, q.sent.Load(), q.pending(), q.dropped.Load(), q.refused.Load())
	}

	push(3) // phase 1, link up
	if !jointWait(10*time.Second, func() bool { return q.pending() == 0 }) {
		t.Fatalf("phase 1: three reports on a working link did not leave the queue (pending %d)", q.pending())
	}
	state("phase 1")

	issuer.stop() // phase 2, the Issuer is away
	push(300)
	time.Sleep(2 * time.Second) // at least one failed attempt
	state("phase 2")

	issuer.start() // phase 3, the Issuer is back on its address
	jointWait(10*time.Second, func() bool { return q.pending() == 0 })
	state("phase 3 after the restart")
	push(5)
	jointWait(15*time.Second, func() bool { return q.pending() == 0 })
	state("phase 3 after five new reports")
	pending := q.pending()
	issuer.stop()

	// what the Issuer journaled
	decisions, _ := jointJournal(t, issuer.dir)
	delivered := map[string]int{}
	var order []uint64
	var gaps []jointDecision
	for _, d := range decisions {
		switch {
		case d.Gap:
			if !d.Duplicate && !d.Confirmation {
				gaps = append(gaps, d)
			}
		case d.Confirmation, d.Duplicate:
		default:
			delivered[d.ReportID]++
			order = append(order, d.Seq)
		}
	}

	// (b) one gap record, not marked as a repeat, naming one stretch of what was pushed
	var dropped, first, last uint64
	if len(gaps) != 1 {
		t.Errorf("(b) gap records not marked as a repeat: %d, want 1", len(gaps))
	}
	if len(gaps) > 0 {
		g := gaps[len(gaps)-1]
		if _, err := fmt.Sscanf(g.Detail, "gap:dropped=%d;first_seq=%d;last_seq=%d;", &dropped, &first, &last); err != nil {
			t.Errorf("(b) gap detail %q: %v", g.Detail, err)
		}
		// (f) the summary went on contract 1 with its own report id (functional design 3.1, revision 6)
		if want := fmt.Sprintf("gap-%s-%d-%d-%d-%d", g.RunID, g.Seq, first, last, dropped); g.Version != 1 || g.ReportID != want || g.RunID != q.RunID() {
			t.Errorf("(f) gap record: contract %d, report id %q, run %q; want contract 1, %q, run %q", g.Version, g.ReportID, g.RunID, want, q.RunID())
		}
	}
	lost := map[int]bool{}
	for k, s := range seqOf {
		if dropped > 0 && s >= first && s <= last {
			lost[k] = true
		}
	}
	if uint64(len(lost)) != dropped {
		t.Errorf("(b) the gap says %d dropped from seq %d to %d; %d of the pushed reports carry those numbers", dropped, first, last, len(lost))
	}

	// (a) every pushed report that the gap does not name is journaled exactly once
	missing, twice := 0, 0
	for k := 1; k <= n; k++ {
		id := fmt.Sprintf("gate-report-%04d", k)
		switch c := delivered[id]; {
		case lost[k] && c != 0:
			t.Errorf("(a) %s is named by the gap and journaled too", id)
		case !lost[k] && c == 0:
			missing++
		case c > 1:
			twice++
		}
	}
	if missing != 0 || twice != 0 {
		t.Errorf("(a) of %d pushed reports not named by the gap: %d not journaled, %d journaled more than once as new",
			n-len(lost), missing, twice)
	}
	if got := len(lost) + len(delivered); got != n {
		t.Errorf("(a)(b) dropped %d + journaled %d = %d, want the %d pushed", len(lost), len(delivered), got, n)
	}

	// (c) journal order follows the agent's order
	if !sort.SliceIsSorted(order, func(i, j int) bool { return order[i] < order[j] }) {
		t.Errorf("(c) reports journaled out of the agent's order: %v", order)
	}
	// (d) nothing waits, (e) nothing was set aside as rejected
	if pending != 0 {
		t.Errorf("(d) %d still waiting in the queue", pending)
	}
	rej, _ := filepath.Glob(filepath.Join(base, "queue", "rejected-*.json"))
	if len(rej) != 0 {
		t.Errorf("(e) %d rejected files", len(rej))
	}
	gapRecords := 0
	for _, d := range decisions {
		if d.Gap {
			gapRecords++
		}
	}
	t.Logf("journal: %d GATE_DECISION records, %d of them gap records; %d reports journaled as new; %d named by the gap",
		len(decisions), gapRecords, len(delivered), len(lost))
}
