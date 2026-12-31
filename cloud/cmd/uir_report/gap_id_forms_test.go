// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-UR-ID (0.2.11 delivery queues, design revision 6). A gap summary of an
// agent before 0.2.11 has no report id; one of 0.2.11 has gap-<run>-<first>-<last>-<dropped> (before revision 6) or
// gap-<run>-<agent_seq>-<first>-<last>-<dropped>. The tool reads the count from the detail and never parses the id,
// so every form is a gap report, its receipt pairs by the key, and two look-alike gaps with two ids are two reports.

import "testing"

func gapRecID(ms uint64, robot, run string, seq int, id, digest, detail string, receipt bool) rec {
	r := gapRec(ms, robot, run, seq, detail)
	p := r.payload
	p["report_id"], p["report_digest_hex"], p["receipt_contract_version"] = id, digest, 1
	if receipt {
		p["core_comm_record_confirmation"] = true
	}
	return r
}

func TestURID_GapSummaryIDForms(t *testing.T) {
	recs := []rec{
		gapRec(1000, "robot-1", "run-A", 20, gapDetailOf(7, 3)), // before 0.2.11: no id
		gapRecID(1100, "robot-2", "run-B", 30, "gap-run-B-5-11-7", "aa", gapDetailOf(7, 5), false),
		gapRecID(1101, "robot-2", "run-B", 30, "gap-run-B-5-11-7", "aa", gapDetailOf(7, 5), true),
		gapRecID(1200, "robot-3", "run-C", 40, "gap-run-C-40-0-0-1", "bb", "gap:dropped=1;first_seq=0;last_seq=0;first_ms=0;last_ms=0;durable=true;reasons=?corrupt:1", false),
		gapRecID(1201, "robot-3", "run-C", 40, "gap-run-C-40-0-0-1", "bb", "gap:dropped=1;first_seq=0;last_seq=0;first_ms=0;last_ms=0;durable=true;reasons=?corrupt:1", true),
		gapRecID(1300, "robot-3", "run-C", 41, "gap-run-C-41-0-0-1", "cc", "gap:dropped=1;first_seq=0;last_seq=0;first_ms=0;last_ms=0;durable=true;reasons=?corrupt:1", false),
		gapRecID(1301, "robot-3", "run-C", 41, "gap-run-C-41-0-0-1", "cc", "gap:dropped=1;first_seq=0;last_seq=0;first_ms=0;last_ms=0;durable=true;reasons=?corrupt:1", true),
	}
	rep := buildOK(t, writeJournal(t, recs))
	if rep.GapReports != 4 || rep.Confirmations != 3 || rep.Duplicates != 0 || rep.GapReportsUncounted != 0 || rep.GapRobots != 3 {
		t.Fatalf("gap reports=%d confirmations=%d repeats=%d uncounted=%d robots=%d, want 4 3 0 0 3",
			rep.GapReports, rep.Confirmations, rep.Duplicates, rep.GapReportsUncounted, rep.GapRobots)
	}
}
