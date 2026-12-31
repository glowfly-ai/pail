// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// List row 137. For an ordinary decision report the Issuer writes two GATE_DECISION records: the report, and
// its durable receipt marked core_comm_record_confirmation (spec/CORE_COMM.md: "the durable receipt record,
// not another authorization event"). This tool counted both, so a real journal of 843 reports read as 1,677
// decisions. It also counted a report that arrived a second time (duplicate) and the robot agent's summary of
// reports it had to drop (gap) as decisions.
//
// The rule: a confirmation record with its report before it — same robot, same report id, same report digest,
// one to one — is not a decision; one without a report stands for the report. One report is counted once: a
// record of a report that was counted already is a repeated report, marked duplicate or not (the Issuer marks
// a repeat only while it remembers the first arrival, in memory). A gap report is not a decision. The robot
// agent sends the summary of one gap again and again until it is accepted, also after its own restart under a
// new run id, so the numbers of gap reports are not added: the dropped reports of a robot are the largest
// number any of its gap reports states, a floor. Every GATE_DECISION record ends in exactly one of four
// counts: decisions, confirmations, duplicates, gap reports.
//
// The first version of these tests was reviewed against records the Issuer's own code wrote
// (research/uir-confirmation/04-review.md in the main PAIL-v2 tree): the hand-made repeat and gap records had
// shapes the Issuer does not write, and eleven planted defects passed. The shapes below are the Issuer's.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glowfly/pail/services/internal/blackbox"
)

// reportRec is a decision report as the Issuer journals it: with the robot, the report id and the report
// digest that a receipt is matched by.
func reportRec(ms uint64, robot, id string, kv map[string]any) rec {
	sum := sha256.Sum256([]byte(robot + "/" + id))
	p := map[string]any{"robot_id": robot, "report_id": id, "report_digest_hex": hex.EncodeToString(sum[:]),
		"effective_mode": "observe", "step_complete": false}
	for k, v := range kv {
		p[k] = v
	}
	return gd(ms, p)
}

// confirmationOf is the Issuer's receipt of r: the same content with the mark.
func confirmationOf(r rec, ms uint64) rec {
	p := map[string]any{}
	for k, v := range r.payload {
		p[k] = v
	}
	p["unix_ms"], p["core_comm_record_confirmation"] = ms, true
	return rec{typ: blackbox.RecordGateDecision, ms: ms, payload: p}
}

func permitOn(chain string) map[string]any {
	return map[string]any{"decision": "PERMIT", "reason_code": "OK", "chain_id": chain, "chain_attributed": true}
}

func denyOn(chain, reason string) map[string]any {
	return map[string]any{"decision": "BLOCK", "reason_code": reason, "chain_id": chain, "chain_attributed": true}
}

// counter is the Korean counter word the tool prints after a number in its summary line (U+AC74).
const counter = "\uac74"

type counts struct{ decisions, records, confirmations, only, duplicates, gaps int }

func countsOf(r *report) counts {
	return counts{r.GateDecisions, r.GateDecisionRecords, r.Confirmations, r.ConfirmationOnly, r.Duplicates, r.GapReports}
}

func TestUR1_PairedReceiptIsNotCounted(t *testing.T) {
	var recs []rec
	for i := 0; i < 5; i++ {
		r := reportRec(uint64(1000+i*100), "robot-1", fmt.Sprintf("r-%d", i), permitOn("c1"))
		recs = append(recs, r, confirmationOf(r, r.ms+1))
	}
	rep := buildOK(t, writeJournal(t, recs))
	m := observe(t, rep)
	if m.Records != 5 || m.Permits != 5 || m.Denials != 0 {
		t.Fatalf("five reports with their receipts: records=%d permits=%d denials=%d, want 5 5 0", m.Records, m.Permits, m.Denials)
	}
	if got, want := countsOf(rep), (counts{5, 10, 5, 0, 0, 0}); got != want {
		t.Fatalf("counts %+v, want %+v", got, want)
	}
	// the times of the mode are the times of the reports (1000 to 1400); a receipt, written 1 ms later, moves nothing
	if m.FirstMs != 1000 || m.LastMs != 1400 {
		t.Fatalf("first=%d last=%d, want 1000 1400", m.FirstMs, m.LastMs)
	}
}

func TestUR2_DenialsAreNotDoubled(t *testing.T) {
	var recs []rec
	for i := 0; i < 3; i++ {
		r := reportRec(uint64(1000+i*100), "robot-1", fmt.Sprintf("r-%d", i),
			map[string]any{"decision": "BLOCK", "reason_code": "ERR_NO_TOKEN", "chain_id": "", "chain_attributed": false})
		recs = append(recs, r, confirmationOf(r, r.ms+1))
	}
	m := observe(t, buildOK(t, writeJournal(t, recs)))
	if m.Denials != 3 || m.ReasonBreakdown["ERR_NO_TOKEN"] != 3 || m.AttributedFalse != 3 || m.UnattributedDenials != 3 {
		t.Fatalf("three refusals with their receipts: denials=%d by reason=%d attributed_false=%d unattributed=%d, want 3 each",
			m.Denials, m.ReasonBreakdown["ERR_NO_TOKEN"], m.AttributedFalse, m.UnattributedDenials)
	}
}

func TestUR3_EpisodesReadDecisionsOnly(t *testing.T) {
	var recs []rec
	for i, kv := range []map[string]any{denyOn("c1", "ERR_SAFETY_STALE"), denyOn("c1", "ERR_SAFETY_STALE"), permitOn("c1"), denyOn("c1", "ERR_SAFETY_STALE")} {
		r := reportRec(uint64(1000+i*100), "robot-1", fmt.Sprintf("r-%d", i), kv)
		recs = append(recs, r, confirmationOf(r, r.ms+1))
	}
	m := observe(t, buildOK(t, writeJournal(t, recs)))
	if m.Records != 4 || m.Denials != 3 || m.Permits != 1 || m.EpisodeN != 2 || m.ReasonRunN != 2 {
		t.Fatalf("records=%d denials=%d permits=%d episodes=%d reason runs=%d, want 4 3 1 2 2", m.Records, m.Denials, m.Permits, m.EpisodeN, m.ReasonRunN)
	}
}

func TestUR4_OneReceiptPerReport(t *testing.T) {
	r := reportRec(1000, "robot-1", "r-1", permitOn("c1"))
	rep := buildOK(t, writeJournal(t, []rec{r, confirmationOf(r, 1001), confirmationOf(r, 1002)}))
	// the second receipt has no report record left to pair with, and its report is counted already: the same
	// report arrived again and only the receipt of that arrival is in the journal
	if got, want := countsOf(rep), (counts{1, 3, 1, 0, 1, 0}); got != want {
		t.Fatalf("counts %+v, want %+v", got, want)
	}
}

func TestUR5_WhatIsNotAPair(t *testing.T) {
	r := reportRec(1000, "robot-1", "r-1", permitOn("c1"))
	otherDigest := confirmationOf(r, 1001)
	otherDigest.payload["report_digest_hex"] = strings.Repeat("0", 64)
	otherRobot := confirmationOf(r, 1001)
	otherRobot.payload["robot_id"] = "robot-2"
	noID := reportRec(1000, "robot-1", "", permitOn("c1"))
	for name, recs := range map[string][]rec{
		"another digest":   {r, otherDigest},
		"another robot":    {r, otherRobot},
		"no report id":     {noID, confirmationOf(noID, 1001)},
		"no id on receipt": {r, func() rec { c := confirmationOf(r, 1001); delete(c.payload, "report_id"); return c }()},
	} {
		rep := buildOK(t, writeJournal(t, recs))
		if got, want := countsOf(rep), (counts{2, 2, 0, 1, 0, 0}); got != want {
			t.Errorf("%s: counts %+v, want %+v (not a pair: both are counted)", name, got, want)
		}
	}
}

func TestUR6_ReceiptBeforeItsReport(t *testing.T) {
	r := reportRec(1100, "robot-1", "r-1", permitOn("c1"))
	rep := buildOK(t, writeJournal(t, []rec{confirmationOf(r, 1000), r}))
	// not a pair (confirmations 0): the receipt stands for the report, and the report record after it is that
	// same report once more
	if got, want := countsOf(rep), (counts{1, 2, 0, 1, 1, 0}); got != want {
		t.Fatalf("counts %+v, want %+v (a receipt is matched with a report before it only; one report is counted once)", got, want)
	}
}

func TestUR7_LoneReceiptStandsForReport(t *testing.T) {
	r := reportRec(1000, "robot-1", "r-1", denyOn("c1", "ERR_SAFETY_STALE"))
	rep := buildOK(t, writeJournal(t, []rec{confirmationOf(r, 1001)}))
	m := observe(t, rep)
	if got, want := countsOf(rep), (counts{1, 1, 0, 1, 0, 0}); got != want {
		t.Fatalf("counts %+v, want %+v", got, want)
	}
	if m.Denials != 1 || m.EpisodeN != 1 {
		t.Fatalf("denials=%d episodes=%d, want 1 1: the refusal the receipt stands for is not lost", m.Denials, m.EpisodeN)
	}
}

func TestUR8_RepeatedReportIsNotADecision(t *testing.T) {
	a := reportRec(1000, "robot-1", "r-a", denyOn("c1", "ERR_SAFETY_STALE"))
	b := reportRec(1100, "robot-1", "r-b", permitOn("c1"))
	again, receipt := repeatOf(a, 1200)
	rep := buildOK(t, writeJournal(t, []rec{a, confirmationOf(a, 1001), b, confirmationOf(b, 1101), again, receipt}))
	m := observe(t, rep)
	if got, want := countsOf(rep), (counts{2, 6, 3, 0, 1, 0}); got != want {
		t.Fatalf("counts %+v, want %+v", got, want)
	}
	// counted, the repeated refusal would open a second stop after the permit
	if m.Denials != 1 || m.Permits != 1 || m.EpisodeN != 1 {
		t.Fatalf("denials=%d permits=%d episodes=%d, want 1 1 1", m.Denials, m.Permits, m.EpisodeN)
	}
	// two arrivals of one report whose records interleave (two calls at once): report, report again, receipt, receipt
	rep = buildOK(t, writeJournal(t, []rec{a, again, confirmationOf(a, 1201), receipt}))
	if got, want := countsOf(rep), (counts{1, 4, 2, 0, 1, 0}); got != want {
		t.Fatalf("interleaved: counts %+v, want %+v", got, want)
	}
	// a journal that begins after the first arrival: only the mark says that this report was counted before
	rep = buildOK(t, writeJournal(t, []rec{again, receipt, b, confirmationOf(b, 1301)}))
	if got, want := countsOf(rep), (counts{1, 4, 2, 0, 1, 0}); got != want {
		t.Fatalf("the repeat alone: counts %+v, want %+v", got, want)
	}
}

// repeatOf is a report that arrived again while the Issuer remembered it, as the Issuer writes it: the report
// record carries duplicate, its receipt does not (the receipt is built before the mark is set).
func repeatOf(r rec, ms uint64) (rec, rec) {
	again := confirmationOf(r, ms)
	delete(again.payload, "core_comm_record_confirmation")
	receipt := confirmationOf(again, ms+1)
	again.payload["duplicate"] = true
	return again, receipt
}

func gapDetailOf(dropped, firstSeq int) string {
	return fmt.Sprintf("gap:dropped=%d;first_seq=%d;last_seq=%d;first_ms=1000;last_ms=1090;durable=false;reasons=ERR_NO_TOKEN:%d",
		dropped, firstSeq, firstSeq+dropped-1, dropped)
}

// gapRec is the robot agent's summary of reports it dropped, as the Issuer journals it: no chain, no report
// id, no mode, no receipt (the summary uses the old receipt contract), and a new agent_seq on every attempt.
func gapRec(ms uint64, robot, run string, seq int, detail string) rec {
	return gd(ms, map[string]any{"robot_id": robot, "report_id": "", "report_digest_hex": "", "decision": "BLOCK",
		"reason_code": "ERR_REPORT_GAP", "chain_id": "", "chain_attributed": false, "step_complete": false,
		"gap": true, "detail": detail, "agent_run_id": run, "agent_seq": seq, "delivery": "replayed"})
}

func noGapIsARefusal(t *testing.T, rep *report) {
	t.Helper()
	for name, m := range rep.Modes {
		if _, ok := m.ReasonBreakdown["ERR_REPORT_GAP"]; ok || m.Denials != 0 || m.EpisodeN != 0 {
			t.Fatalf("mode %s: the gap report was read as a refusal: denials=%d episodes=%d by reason=%v", name, m.Denials, m.EpisodeN, m.ReasonBreakdown)
		}
	}
}

func TestUR9_GapReportIsNotADecision(t *testing.T) {
	rep := buildOK(t, writeJournal(t, []rec{
		reportRec(1000, "robot-1", "r-1", permitOn("c1")),
		gapRec(1100, "robot-1", "run-A", 20, gapDetailOf(7, 3)),
		reportRec(1200, "robot-1", "r-2", permitOn("c1")),
	}))
	if got, want := countsOf(rep), (counts{2, 3, 0, 0, 0, 1}); got != want {
		t.Fatalf("counts %+v, want %+v", got, want)
	}
	if rep.ReportsLost != 7 || rep.GapRobots != 1 || rep.GapReportsUncounted != 0 {
		t.Fatalf("reports lost=%d robots=%d uncounted=%d, want 7 1 0", rep.ReportsLost, rep.GapRobots, rep.GapReportsUncounted)
	}
	noGapIsARefusal(t, rep)
	if m := observe(t, rep); m.Records != 2 || len(rep.Modes) != 1 {
		t.Fatalf("observe records=%d modes=%v, want 2 records in one mode: the gap report opens no mode of its own", m.Records, rep.modeOrder)
	}
}

func TestUR10_GapsAreTold(t *testing.T) {
	rep := buildOK(t, writeJournal(t, []rec{gapRec(1000, "robot-1", "run-A", 20, gapDetailOf(7, 3)),
		gapRec(1100, "robot-1", "run-A", 21, "summary unavailable"), reportRec(1200, "robot-1", "r-1", permitOn("c1"))}))
	if got, want := countsOf(rep), (counts{1, 3, 0, 0, 0, 2}); got != want {
		t.Fatalf("counts %+v, want %+v", got, want)
	}
	if rep.ReportsLost != 7 || rep.GapRobots != 1 || rep.GapReportsUncounted != 1 {
		t.Fatalf("reports lost=%d robots=%d uncounted=%d, want 7 1 1", rep.ReportsLost, rep.GapRobots, rep.GapReportsUncounted)
	}
	text := rep.text()
	for _, s := range []string{
		"WARNING: gap reports 2 (robots 1) say the robot agent dropped at least 7 decision reports before they reached the Issuer.",
		" Gap reports without a readable number: 1.",
		"the counts below are a floor, and the rate can be off either way.\n",
	} {
		if !strings.Contains(text, s) {
			t.Errorf("the text lacks %q:\n%s", s, text)
		}
	}
}

// mixedJournal holds every kind, in two modes: 4 decisions in observe, 2 in enforce.
func mixedJournal() []rec {
	enforce := func(r rec) rec { r.payload["effective_mode"] = "enforce"; return r }
	a := reportRec(1000, "robot-1", "r-a", denyOn("c1", "ERR_SAFETY_STALE"))
	b := reportRec(1100, "robot-1", "r-b", permitOn("c1"))
	again, againReceipt := repeatOf(a, 1200)
	g := gapRec(1300, "robot-1", "run-A", 20, gapDetailOf(7, 3))
	c := reportRec(1400, "robot-1", "r-c", permitOn("c1"))
	e1 := enforce(reportRec(1500, "robot-2", "r-e1", permitOn("c2")))
	e2 := enforce(reportRec(1600, "robot-2", "r-e2", denyOn("c2", "ERR_SAFETY_STALE")))
	lone := reportRec(1700, "robot-1", "r-lone", permitOn("c1"))
	return []rec{a, confirmationOf(a, 1001), b, confirmationOf(b, 1101), again, againReceipt, g,
		c, confirmationOf(c, 1401), confirmationOf(c, 1402), e1, confirmationOf(e1, 1501), e2, confirmationOf(lone, 1701)}
}

func TestUR11_EveryRecordIsCountedOnce(t *testing.T) {
	rep := buildOK(t, writeJournal(t, mixedJournal()))
	// decisions: a, b, c, the lone receipt (observe 4); e1, e2 (enforce 2)
	// confirmations: of a, b, the repeat of a, c, e1; repeated: a again, and the second receipt of c
	if got, want := countsOf(rep), (counts{6, 14, 5, 1, 2, 1}); got != want {
		t.Fatalf("counts %+v, want %+v", got, want)
	}
	if rep.GateDecisionRecords != rep.GateDecisions+rep.Confirmations+rep.Duplicates+rep.GapReports {
		t.Fatalf("records %d != decisions %d + confirmations %d + duplicates %d + gap reports %d",
			rep.GateDecisionRecords, rep.GateDecisions, rep.Confirmations, rep.Duplicates, rep.GapReports)
	}
	if o, e := rep.Modes["observe"], rep.Modes["enforce"]; o == nil || e == nil || o.Records != 4 || e.Records != 2 || o.Denials != 1 || e.Denials != 1 || len(rep.Modes) != 2 {
		t.Fatalf("modes: %+v", rep.modeOrder)
	}
}

func TestUR12_OldJournalReadsAsBefore(t *testing.T) {
	rep := buildOK(t, writeJournal(t, []rec{
		observeDeny(1000, "chain-A", "ERR_SAFETY_STALE"), observePermit(1200, "chain-A"), observeDeny(1400, "chain-A", "ERR_SAFETY_STALE"),
	}))
	if got, want := countsOf(rep), (counts{3, 3, 0, 0, 0, 0}); got != want {
		t.Fatalf("counts %+v, want %+v", got, want)
	}
	text := rep.text()
	for _, s := range []string{"Not counted as decisions", "Check:", "WARNING:", "onfirmation records"} {
		if strings.Contains(text, s) {
			t.Fatalf("a journal without receipts, repeats and gaps must read as before; the text holds %q:\n%s", s, text)
		}
	}
	// to the character: the summary line, one empty line, the first mode (the tool of before printed exactly this)
	if want := " action 0\n\n[observe]\n"; !strings.Contains(text, want) {
		t.Fatalf("the lines around the summary changed; want %q in:\n%s", want, text)
	}
}

// The records here are what the Issuer's own code wrote (its test T-UR-F1 keeps the file equal to what it
// writes, and describes the scenario): reports 0001 and 0002 with their receipts, the step end 0003 without
// one; on a chain the refusal 0004 and the permit 0005 with their receipts; 0004 again (marked) with its
// receipt (not marked); one gap summary sent twice, grown from 15 to 18 dropped reports; and after an Issuer
// restart 0004 a third time, which nothing marks, with its receipt.
func TestUR13_TheIssuersOwnRecords(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "issuer_report_pairs.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var recs []rec
	receipts := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 1<<20)
	for sc.Scan() {
		var p map[string]any
		d := json.NewDecoder(bytes.NewReader(sc.Bytes()))
		d.UseNumber()
		if err := d.Decode(&p); err != nil {
			t.Fatal(err)
		}
		ms, _ := p["unix_ms"].(json.Number).Int64()
		if p["core_comm_record_confirmation"] == true {
			receipts++
		}
		recs = append(recs, rec{typ: blackbox.RecordGateDecision, ms: uint64(ms), payload: p})
	}
	if len(recs) != 18 || receipts != 8 {
		t.Fatalf("the fixture holds %d records with %d receipts, want 18 and 8", len(recs), receipts)
	}
	rep := buildOK(t, writeJournal(t, recs))
	// decisions: 0001, 0002, 0003, 0004, 0005; receipts: all eight paired (six of reports, two of the contract-1
	// summary); repeated: 0004 twice and the contract-1 summary sent again; gap reports: the contract-1 summary of
	// robot-1 and the old-wire summary of robot-2 (0.2.11, list row 143)
	if got, want := countsOf(rep), (counts{5, 18, 8, 0, 3, 2}); got != want {
		t.Fatalf("counts %+v, want %+v", got, want)
	}
	if rep.GapRobots != 2 || rep.ReportsLost != 18+15 || rep.GapReportsUncounted != 0 {
		t.Fatalf("robots=%d reports lost=%d uncounted=%d, want 2 33 0: robot-1's gap told twice counts once, robots are added", rep.GapRobots, rep.ReportsLost, rep.GapReportsUncounted)
	}
	// permits 0001, 0003, 0005; refusals 0002 (no chain) and 0004; one stop on the chain: counted again, either
	// repeat of 0004 would open a second stop after the permit 0005
	if m := observe(t, rep); m.Records != 5 || m.Permits != 3 || m.Denials != 2 || m.EpisodeN != 1 || len(rep.Modes) != 1 {
		t.Fatalf("records=%d permits=%d denials=%d episodes=%d modes=%v, want 5 3 2 1 in one mode", m.Records, m.Permits, m.Denials, m.EpisodeN, rep.modeOrder)
	}
}

func TestUR14_TheNewCountsArePrinted(t *testing.T) {
	rep := buildOK(t, writeJournal(t, mixedJournal()))
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var j map[string]any
	if err := json.Unmarshal(b, &j); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]float64{"gate_decisions": 6, "gate_decision_records": 14, "confirmations": 5, "confirmation_only": 1,
		"duplicates": 2, "gap_reports": 1, "gap_robots": 1, "reports_lost": 7, "gap_reports_uncounted": 0} {
		if got, ok := j[k].(float64); !ok || got != want {
			t.Errorf("JSON %s = %v, want %v", k, j[k], want)
		}
	}
	text := rep.text()
	for _, s := range []string{
		"GATE_DECISION 6" + counter + " ",
		"Not counted as decisions: confirmation records 5 (the Issuer's durable receipt of a report it already journaled), repeated reports 2, gap reports 1.\n",
		"Check: GATE_DECISION records 14 = decisions 6 + confirmation records 5 + repeated reports 2 + gap reports 1.\n",
		"Confirmation records without a report record before them in this journal: 1. Each is counted as the report it confirms.\n",
		"WARNING: gap reports 1 (robots 1) say the robot agent dropped at least 7 decision reports before they reached the Issuer. Those decisions",
	} {
		if !strings.Contains(text, s) {
			t.Errorf("the text lacks %q:\n%s", s, text)
		}
	}
}

// The robot agent sends the summary of one gap again until the Issuer accepts it, and the Issuer journals
// every attempt (first review of row 137: one gap of 15 reports, sent three times, read as 45 dropped reports).
// With the durable queue the agent also loads its pending summary at start and sends it on under its new run
// id (second review: 241 dropped reports read as "at least 423"), and the saved summary can be older than the
// last one sent. The summaries of this test are all of one stretch (one first_ms: gapDetailOf writes 1000), so
// they are not added: the largest number of the stretch counts. Stretches of one robot (different first_ms) are
// added since 0.2.11 (design revision 8, approved 2026-12-27): TestURST1_StretchesOfOneRobotAreAdded and
// TestURST4_SteadyOverflowSummaries hold that (gap_stretch_test.go).
func TestUR15_GapReportsOfOneRobotAreNotAdded(t *testing.T) {
	permit := reportRec(900, "robot-1", "r-1", permitOn("c1"))
	lost := func(recs ...rec) (*report, uint64) {
		t.Helper()
		rep := buildOK(t, writeJournal(t, append([]rec{permit}, recs...)))
		if got, want := countsOf(rep), (counts{1, 1 + len(recs), 0, 0, 0, len(recs)}); got != want {
			t.Fatalf("counts %+v, want %+v", got, want)
		}
		return rep, rep.ReportsLost
	}
	// one gap sent three times, grown meanwhile
	rep, n := lost(gapRec(1000, "robot-1", "run-A", 16, gapDetailOf(12, 1)), gapRec(1100, "robot-1", "run-A", 17, gapDetailOf(15, 1)),
		gapRec(1200, "robot-1", "run-A", 18, gapDetailOf(15, 1)))
	if n != 15 || rep.GapRobots != 1 {
		t.Fatalf("reports lost=%d robots=%d, want 15 1 (not the sum 42)", n, rep.GapRobots)
	}
	if text := rep.text(); !strings.Contains(text, "WARNING: gap reports 3 (robots 1) say the robot agent dropped at least 15 decision reports") {
		t.Fatalf("the text:\n%s", text)
	}
	// the agent restarted: the same gap goes on under a new run id
	if _, n := lost(gapRec(1000, "robot-1", "run-A", 300, gapDetailOf(200, 1)), gapRec(1100, "robot-1", "run-A", 301, gapDetailOf(241, 1)),
		gapRec(1200, "robot-1", "run-B", 1, gapDetailOf(241, 1)), gapRec(1300, "robot-1", "run-B", 2, gapDetailOf(260, 1))); n != 260 {
		t.Fatalf("after an agent restart: reports lost=%d, want 260 (not 241+260)", n)
	}
	// the summary the agent saved was older than the last one it sent: the number steps back and grows again
	if _, n := lost(gapRec(1000, "robot-1", "run-A", 300, gapDetailOf(241, 1)), gapRec(1100, "robot-1", "run-B", 1, gapDetailOf(200, 1)),
		gapRec(1200, "robot-1", "run-B", 2, gapDetailOf(260, 1))); n != 260 {
		t.Fatalf("a number that steps back: reports lost=%d, want 260", n)
	}
	// the first dropped sequence number of one gap can move (it is the smallest one dropped): still one robot
	if _, n := lost(gapRec(1000, "robot-1", "run-A", 16, gapDetailOf(15, 57)), gapRec(1100, "robot-1", "run-A", 17, gapDetailOf(15, 3))); n != 15 {
		t.Fatalf("a first sequence number that moves: reports lost=%d, want 15", n)
	}
	// a later, smaller number takes nothing back
	if _, n := lost(gapRec(1000, "robot-1", "run-A", 16, gapDetailOf(15, 1)), gapRec(1100, "robot-1", "run-A", 17, gapDetailOf(9, 1))); n != 15 {
		t.Fatalf("a smaller number later: reports lost=%d, want 15", n)
	}
	// another robot dropped other reports: robots are added
	rep, n = lost(gapRec(1000, "robot-1", "run-A", 16, gapDetailOf(15, 1)), gapRec(1100, "robot-2", "run-A", 16, gapDetailOf(3, 1)),
		gapRec(1200, "robot-1", "run-A", 40, gapDetailOf(5, 30)), gapRec(1300, "robot-2", "run-B", 1, gapDetailOf(4, 1)))
	if n != 15+4 || rep.GapRobots != 2 {
		t.Fatalf("two robots: reports lost=%d robots=%d, want 19 2", n, rep.GapRobots)
	}
	if text := rep.text(); !strings.Contains(text, "WARNING: gap reports 4 (robots 2) say the robot agent dropped at least 19 decision reports") {
		t.Fatalf("the text:\n%s", text)
	}
}

// The Issuer remembers the reports it has seen in memory only. After its restart the same report sent again
// is a plain record with a plain receipt; counted, the refusal would open a second stop after the permit.
func TestUR16_TheSameReportAgainWithoutTheMark(t *testing.T) {
	a := reportRec(1000, "robot-1", "r-a", denyOn("c1", "ERR_SAFETY_STALE"))
	b := reportRec(1100, "robot-1", "r-b", permitOn("c1"))
	again := confirmationOf(a, 1200)
	delete(again.payload, "core_comm_record_confirmation")
	rep := buildOK(t, writeJournal(t, []rec{a, confirmationOf(a, 1001), b, confirmationOf(b, 1101), again, confirmationOf(again, 1201)}))
	if got, want := countsOf(rep), (counts{2, 6, 3, 0, 1, 0}); got != want {
		t.Fatalf("counts %+v, want %+v", got, want)
	}
	if m := observe(t, rep); m.Denials != 1 || m.Permits != 1 || m.EpisodeN != 1 {
		t.Fatalf("denials=%d permits=%d episodes=%d, want 1 1 1", m.Denials, m.Permits, m.EpisodeN)
	}
	// a report without a report id has nothing to be recognised by: both are counted (old agents)
	old := reportRec(1000, "robot-1", "", denyOn("c1", "ERR_SAFETY_STALE"))
	rep = buildOK(t, writeJournal(t, []rec{old, reportRec(1100, "robot-1", "", denyOn("c1", "ERR_SAFETY_STALE"))}))
	if got, want := countsOf(rep), (counts{2, 2, 0, 0, 0, 0}); got != want {
		t.Fatalf("no report id: counts %+v, want %+v", got, want)
	}
	// the same id from another robot, or with another digest, is another report
	other := reportRec(1100, "robot-2", "r-a", denyOn("c9", "ERR_SAFETY_STALE"))
	digest := reportRec(1200, "robot-1", "r-a", denyOn("c1", "ERR_SAFETY_STALE"))
	digest.payload["report_digest_hex"] = strings.Repeat("0", 64)
	rep = buildOK(t, writeJournal(t, []rec{a, other, digest}))
	if got, want := countsOf(rep), (counts{3, 3, 0, 0, 0, 0}); got != want {
		t.Fatalf("another robot, another digest: counts %+v, want %+v", got, want)
	}
}

// Two receipts of one report and no report record: the first stands for the report, the second is that report
// once more. Neither is the pair of the other.
func TestUR17_TwoLoneReceiptsOfOneReport(t *testing.T) {
	r := reportRec(1000, "robot-1", "r-1", denyOn("c1", "ERR_SAFETY_STALE"))
	rep := buildOK(t, writeJournal(t, []rec{confirmationOf(r, 1001), confirmationOf(r, 1002)}))
	if got, want := countsOf(rep), (counts{1, 2, 0, 1, 1, 0}); got != want {
		t.Fatalf("counts %+v, want %+v", got, want)
	}
	// and two lone receipts of two reports are two decisions
	r2 := reportRec(1100, "robot-1", "r-2", denyOn("c1", "ERR_SAFETY_STALE"))
	rep = buildOK(t, writeJournal(t, []rec{confirmationOf(r, 1001), confirmationOf(r2, 1101)}))
	if got, want := countsOf(rep), (counts{2, 2, 0, 2, 0, 0}); got != want {
		t.Fatalf("two reports: counts %+v, want %+v", got, want)
	}
}

// Which line is printed when (functional LLD 5).
func TestUR18_WhenEachLineIsPrinted(t *testing.T) {
	a := reportRec(1000, "robot-1", "r-a", denyOn("c1", "ERR_SAFETY_STALE"))
	d1, _ := repeatOf(a, 1100)
	d2, _ := repeatOf(a, 1200)
	// repeats alone bring the two lines, and the two counts are not interchangeable
	text := buildOK(t, writeJournal(t, []rec{a, d1, d2})).text()
	for _, s := range []string{
		"GATE_DECISION 1" + counter + " ",
		"Not counted as decisions: confirmation records 0 (the Issuer's durable receipt of a report it already journaled), repeated reports 2, gap reports 0.\n",
		"Check: GATE_DECISION records 3 = decisions 1 + confirmation records 0 + repeated reports 2 + gap reports 0.\n",
	} {
		if !strings.Contains(text, s) {
			t.Errorf("repeats only: the text lacks %q:\n%s", s, text)
		}
	}
	for _, s := range []string{"WARNING:", "without a report record"} {
		if strings.Contains(text, s) {
			t.Errorf("repeats only: the text holds %q:\n%s", s, text)
		}
	}
	// a gap report alone, with a number that does not read: the warning comes, and says what it could not read
	text = buildOK(t, writeJournal(t, []rec{gapRec(1000, "robot-1", "run-A", 20, "summary unavailable"), reportRec(1100, "robot-1", "r-1", permitOn("c1"))})).text()
	for _, s := range []string{
		"Not counted as decisions: confirmation records 0 (the Issuer's durable receipt of a report it already journaled), repeated reports 0, gap reports 1.\n",
		"WARNING: gap reports 1 (robots 1) say the robot agent dropped at least 0 decision reports before they reached the Issuer. Gap reports without a readable number: 1. Those",
	} {
		if !strings.Contains(text, s) {
			t.Errorf("unreadable gap only: the text lacks %q:\n%s", s, text)
		}
	}
	// pairs only: nothing about receipts without a report, no warning
	r := reportRec(1000, "robot-1", "r-1", permitOn("c1"))
	text = buildOK(t, writeJournal(t, []rec{r, confirmationOf(r, 1001)})).text()
	for _, s := range []string{"without a report record", "WARNING:", "readable number"} {
		if strings.Contains(text, s) {
			t.Errorf("pairs only: the text holds %q:\n%s", s, text)
		}
	}
	// a lone receipt only: every record is a decision, and the reader is still told what the record was
	text = buildOK(t, writeJournal(t, []rec{confirmationOf(r, 1001)})).text()
	for _, s := range []string{
		"Check: GATE_DECISION records 1 = decisions 1 + confirmation records 0 + repeated reports 0 + gap reports 0.\n",
		"Confirmation records without a report record before them in this journal: 1. Each is counted as the report it confirms.\n",
	} {
		if !strings.Contains(text, s) {
			t.Errorf("lone receipt only: the text lacks %q:\n%s", s, text)
		}
	}
}

func TestUR19_GapNumbers(t *testing.T) {
	// a number that does not read is told and is not taken for a number; the others of the robot still count
	rep := buildOK(t, writeJournal(t, []rec{
		gapRec(1000, "robot-1", "run-A", 20, gapDetailOf(7, 3)),
		gapRec(1100, "robot-1", "run-A", 30, gapDetailOf(5, 20)),
		gapRec(1200, "robot-1", "run-A", 40, "gap:dropped=x;first_seq=30;last_seq=31"),
		gapRec(1300, "robot-1", "run-A", 41, "dropped=9;first_seq=50"),
		gapRec(1400, "robot-2", "run-A", 20, gapDetailOf(5, 3)),
	}))
	if rep.GapReports != 5 || rep.GapRobots != 2 || rep.ReportsLost != 7+5 || rep.GapReportsUncounted != 2 {
		t.Fatalf("gap reports=%d robots=%d lost=%d uncounted=%d, want 5 2 12 2", rep.GapReports, rep.GapRobots, rep.ReportsLost, rep.GapReportsUncounted)
	}
	// the number without anything after it reads too
	rep = buildOK(t, writeJournal(t, []rec{gapRec(1000, "robot-1", "run-A", 20, "gap:dropped=7")}))
	if rep.GapRobots != 1 || rep.ReportsLost != 7 || rep.GapReportsUncounted != 0 {
		t.Fatalf("bare number: robots=%d lost=%d uncounted=%d, want 1 7 0", rep.GapRobots, rep.ReportsLost, rep.GapReportsUncounted)
	}
	// a robot whose only gap report does not read is still a robot with a gap
	rep = buildOK(t, writeJournal(t, []rec{gapRec(1000, "robot-1", "run-A", 20, "summary unavailable"), gapRec(1050, "robot-1", "run-A", 21, "summary unavailable"),
		gapRec(1100, "robot-2", "run-A", 20, gapDetailOf(5, 3))}))
	if rep.GapRobots != 2 || rep.ReportsLost != 5 || rep.GapReportsUncounted != 2 {
		t.Fatalf("unreadable twice: robots=%d lost=%d uncounted=%d, want 2 5 2", rep.GapRobots, rep.ReportsLost, rep.GapReportsUncounted)
	}
	// a sum over robots that does not fit stays at the largest number; it does not start again from a small one
	rep = buildOK(t, writeJournal(t, []rec{
		gapRec(1000, "robot-1", "run-A", 20, "gap:dropped=7;first_seq=1"),
		gapRec(1100, "robot-2", "run-A", 30, "gap:dropped=18446744073709551615;first_seq=100"),
		gapRec(1200, "robot-3", "run-A", 40, "gap:dropped=5;first_seq=200"),
	}))
	if rep.GapRobots != 3 || rep.ReportsLost != 18446744073709551615 {
		t.Fatalf("robots=%d reports lost=%d, want 3 and the largest number", rep.GapRobots, rep.ReportsLost)
	}
}

// A journal this tool only partly understands is not counted at all (functional LLD 7).
func TestUR20_AFieldOfAnotherTypeStopsTheReport(t *testing.T) {
	for _, field := range []string{"duplicate", "gap", "core_comm_record_confirmation"} {
		r := reportRec(1000, "robot-1", "r-1", permitOn("c1"))
		r.payload[field] = "true"
		if rep, err := build(writeJournal(t, []rec{r})); err == nil {
			t.Errorf("%s as a string: the report was built (%d decisions); want an error and no counts", field, rep.GateDecisions)
		}
	}
}
