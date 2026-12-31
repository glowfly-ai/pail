// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
package observability

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// One issuer serves robots that enforce and robots that observe. The ledger says which robots an operator
// registered as observing (record ROBOT_MODE, kind ROBOT_MODES) and every decision record carries the mode
// the robot's gate decided under. The view shows the two side by side for a robot that is registered as
// observing or reports anything but enforce, and says when they differ. Registered enforce with a report of
// observe is the warning: that robot does not gate commands. (Tests T-TM-60..62.)

func (w *written) modes(observe ...string) *written {
	if observe == nil {
		observe = []string{}
	}
	return w.add("ROBOT_MODE", fields{"kind": "ROBOT_MODES", "record_v": 1, "unix_ms": 1700000000000, "state": "loaded", "observe": observe, "sha256": strings.Repeat("ab", 32)})
}

// said is a decision record of a robot outside any plan, as the issuer journals a refused command.
func (w *written) said(robot, mode string) *written {
	f := fields{"kind": "GATE_DECISION", "journal_v": 10, "robot_id": robot, "decision": "BLOCK", "reason_code": "ERR_NO_TOKEN", "step_complete": false, "fatal": false, "chain_attributed": false}
	if mode != "" {
		f["effective_mode"] = mode
	}
	return w.add("GATE_DECISION", f)
}

func modeOf(t *testing.T, c *Collector, robot string) *LedgerMode {
	t.Helper()
	f := ledgerFacet(t, c, robot, "ledger")
	if f.Ledger == nil {
		t.Fatal("no ledger detail on ", robot)
	}
	return f.Ledger.RobotMode
}

func wantMode(t *testing.T, c *Collector, robot string, want LedgerMode) {
	t.Helper()
	got := modeOf(t, c, robot)
	if got == nil || *got != want {
		t.Fatalf("%s: robot_mode=%+v, want %+v", robot, got, want)
	}
}

// T-TM-60
func TestTM60_AnEnforcingRobotThatSaysEnforceGetsNoModeBlock(t *testing.T) {
	c, _ := ledgerFixture(t)
	(&written{}).modes().accepted("robot-1", "plan", "chain-a", 1).said("robot-1", "enforce").said("robot-2", "").ok(c)
	for _, robot := range []string{"robot-1", "robot-2"} {
		if m := modeOf(t, c, robot); m != nil {
			t.Fatalf("%s: robot_mode=%+v, want none", robot, m)
		}
	}
	b, _ := json.Marshal(c.Snapshot())
	if strings.Contains(string(b), "robot_mode") {
		t.Fatalf("the answer for enforcing robots carries a mode block: %s", b)
	}
	// and with no list record at all, and no report: the same
	c2, _ := ledgerFixture(t)
	(&written{}).accepted("robot-1", "plan", "chain-a", 1).ok(c2)
	if b, _ := json.Marshal(c2.Snapshot()); strings.Contains(string(b), "robot_mode") {
		t.Fatalf("a ledger without mode facts produced a mode block: %s", b)
	}
}

// T-TM-61
func TestTM61_AMismatchIsShownWithItsSeverity(t *testing.T) {
	c, _ := ledgerFixture(t)
	(&written{}).modes("robot-2").said("robot-1", "observe").said("robot-2", "enforce").ok(c)
	wantMode(t, c, "robot-1", LedgerMode{Registered: "enforce", Reported: "observe", State: "MISMATCH", Severity: "WARNING"})
	wantMode(t, c, "robot-2", LedgerMode{Registered: "observe", Reported: "enforce", State: "MISMATCH", Severity: "NOTICE"})
	b, _ := json.Marshal(c.Snapshot())
	if !strings.Contains(string(b), `"robot_mode":{"registered":"enforce","reported":"observe","state":"MISMATCH","severity":"WARNING"}`) {
		t.Fatalf("the warning is not in the answer: %s", b)
	}
	// without any list an observing robot is a robot nobody registered: the same warning
	c2, _ := ledgerFixture(t)
	(&written{}).said("robot-1", "observe").ok(c2)
	wantMode(t, c2, "robot-1", LedgerMode{Registered: "enforce", Reported: "observe", State: "MISMATCH", Severity: "WARNING"})
	// a word outside the two modes is shown as invalid, never as the robot wrote it
	c3, _ := ledgerFixture(t)
	(&written{}).modes("robot-2").said("robot-1", "<b>shadow</b>").said("robot-2", "OBSERVE").ok(c3)
	wantMode(t, c3, "robot-1", LedgerMode{Registered: "enforce", Reported: "invalid", State: "MISMATCH", Severity: "WARNING"})
	wantMode(t, c3, "robot-2", LedgerMode{Registered: "observe", Reported: "invalid", State: "MISMATCH", Severity: "WARNING"})
	if b, _ := json.Marshal(c3.Snapshot()); strings.Contains(string(b), "shadow") {
		t.Fatalf("the robot's own word reached the answer: %s", b)
	}
}

// T-TM-62
func TestTM62_RegisteredObserversAndTheLastListWin(t *testing.T) {
	c, _ := ledgerFixture(t)
	(&written{}).modes("robot-1", "robot-2", "robot-9").said("robot-1", "enforce").said("robot-1", "observe").ok(c)
	wantMode(t, c, "robot-1", LedgerMode{Registered: "observe", Reported: "observe", State: "MATCH"})
	wantMode(t, c, "robot-2", LedgerMode{Registered: "observe", State: "NOT_REPORTED"})
	b, _ := json.Marshal(c.Snapshot())
	if strings.Contains(string(b), "robot-9") {
		t.Fatalf("a robot this collector does not declare appeared through the mode list: %s", b)
	}
	// a later list replaces the earlier one; a removed list registers nobody
	c2, _ := ledgerFixture(t)
	w := (&written{}).modes("robot-1").said("robot-1", "observe").modes("robot-2")
	w.ok(c2)
	wantMode(t, c2, "robot-1", LedgerMode{Registered: "enforce", Reported: "observe", State: "MISMATCH", Severity: "WARNING"})
	wantMode(t, c2, "robot-2", LedgerMode{Registered: "observe", State: "NOT_REPORTED"})
	c3, _ := ledgerFixture(t)
	w3 := (&written{}).modes("robot-1")
	w3.add("ROBOT_MODE", fields{"kind": "ROBOT_MODES", "record_v": 1, "unix_ms": 1, "state": "not_configured", "observe": []string{}})
	w3.said("robot-1", "enforce").ok(c3)
	if m := modeOf(t, c3, "robot-1"); m != nil {
		t.Fatalf("after the list was removed robot-1 enforces and says so: robot_mode=%+v, want none", m)
	}
	// the issuer's own mismatch and match records carry the word too; a record of another kind does not register anybody
	c4, _ := ledgerFixture(t)
	w4 := (&written{}).modes()
	w4.add("ROBOT_MODE", fields{"kind": "ROBOT_MODE_MISMATCH", "record_v": 1, "unix_ms": 1, "robot_id": "robot-1", "registered_mode": "enforce", "reported_mode": "observe", "severity": "warning", "observe": []string{"robot-2"}})
	w4.ok(c4)
	wantMode(t, c4, "robot-1", LedgerMode{Registered: "enforce", Reported: "observe", State: "MISMATCH", Severity: "WARNING"})
	if m := modeOf(t, c4, "robot-2"); m != nil {
		t.Fatalf("a mismatch record registered robot-2: %+v", m)
	}
	// only the verified part of the ledger is shown
	c5, _ := ledgerFixture(t)
	w5 := (&written{}).modes().said("robot-1", "enforce")
	n := int64(len(w5.records))
	w5.said("robot-1", "observe")
	zero := int64(1)
	tip := n + 1
	w5.publish(c5, LedgerVerdict{State: "ok", VerifiedSeq: n, TipSeq: &tip, LagRecords: &zero, Published: true})
	if m := modeOf(t, c5, "robot-1"); m != nil {
		t.Fatalf("a record beyond the verified part changed the mode block: %+v", m)
	}
}

// T-TM-62b: the list is a record like any other. A list the verification has not reached registers nobody.
func TestTM62b_AListBeyondTheVerifiedPartRegistersNobody(t *testing.T) {
	c, _ := ledgerFixture(t)
	w := (&written{}).said("robot-1", "enforce")
	n := int64(len(w.records))
	w.modes("robot-1", "robot-2")
	lag, tip := int64(1), n+1
	w.publish(c, LedgerVerdict{State: "ok", VerifiedSeq: n, TipSeq: &tip, LagRecords: &lag, Published: true})
	for _, robot := range []string{"robot-1", "robot-2"} {
		if m := modeOf(t, c, robot); m != nil {
			t.Fatalf("%s: a list beyond the verified part of the ledger registered it: %+v", robot, m)
		}
	}
	// the same ledger, verified to its end, does register them
	c2, _ := ledgerFixture(t)
	w.ok(c2)
	wantMode(t, c2, "robot-1", LedgerMode{Registered: "observe", Reported: "enforce", State: "MISMATCH", Severity: "NOTICE"})
	wantMode(t, c2, "robot-2", LedgerMode{Registered: "observe", State: "NOT_REPORTED"})
}

// issuerWritten is the records of testdata/issuer_robot_modes.jsonl up to and including line `upTo`: written by
// the issuer's own code and held equal to it by the issuer's test T-TM-75. The record names are the ledger
// index's (internal/ledgerq recordName; T-TM-66 holds ROBOT_MODE).
func issuerWritten(t *testing.T, upTo int) *written {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "issuer_robot_modes.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	names := map[int]string{21: "CHAIN_REVOKED", 65: "ROBOT_MODE"}
	w := &written{}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if len(lines) != 7 {
		t.Fatalf("the fixture holds %d records, want 7", len(lines))
	}
	for _, l := range lines[:upTo] {
		var rec struct {
			Type    int             `json:"type"`
			Payload json.RawMessage `json:"payload"`
		}
		if err := json.Unmarshal([]byte(l), &rec); err != nil || names[rec.Type] == "" {
			t.Fatalf("fixture line %q: %v", l, err)
		}
		n := int64(len(w.records) + 1)
		w.records = append(w.records, LedgerRecord{Seq: n, Kind: names[rec.Type], Ms: uint64(1700000000000 + n), Payload: rec.Payload})
	}
	return w
}

// T-TM-64: the view reads the records the issuer writes, not records in the shape this package expects.
// The fixture's story (issuer test T-TM-75): robot-1 is registered as observing; robot-2 (registered enforce)
// reports observe, then enforce again; robot-1 reports enforce; robot-3 a word that is no mode; the list is removed.
func TestTM64_TheViewReadsWhatTheIssuerWrites(t *testing.T) {
	at := func(upTo int) *Collector {
		c, _ := ledgerFixture(t)
		issuerWritten(t, upTo).ok(c)
		return c
	}
	c := at(2) // the cancel and the list
	wantMode(t, c, "robot-1", LedgerMode{Registered: "observe", State: "NOT_REPORTED"})
	if m := modeOf(t, c, "robot-2"); m != nil {
		t.Fatalf("robot-2 is not on the list and reported nothing: %+v", m)
	}
	c = at(3) // robot-2 reports observe
	wantMode(t, c, "robot-2", LedgerMode{Registered: "enforce", Reported: "observe", State: "MISMATCH", Severity: "WARNING"})
	c = at(5) // robot-2 agrees again, robot-1 reports enforce
	if m := modeOf(t, c, "robot-2"); m != nil {
		t.Fatalf("robot-2 enforces and says so again: %+v", m)
	}
	wantMode(t, c, "robot-1", LedgerMode{Registered: "observe", Reported: "enforce", State: "MISMATCH", Severity: "NOTICE"})
	c = at(7) // the list is removed: robot-1 enforces and its last word is enforce
	for _, robot := range []string{"robot-1", "robot-2"} {
		if m := modeOf(t, c, robot); m != nil {
			t.Fatalf("%s after the list was removed: %+v, want none", robot, m)
		}
	}
	b, _ := json.Marshal(c.Snapshot())
	if strings.Contains(string(b), "robot-3") {
		t.Fatalf("robot-3, which this collector does not declare, appeared through a mode record: %.300s", b)
	}
}

// T-TM-62c: the issuer writes its list again at every start. A newer list the verification has not reached
// does not hide the verified one before it: the robot stays registered as the verified list says (independent
// review of list row 132, R7 — a false "registered enforce, reports observe" on a walk that stopped early).
func TestTM62c_AnUnverifiedNewerListDoesNotHideTheVerifiedOne(t *testing.T) {
	c, _ := ledgerFixture(t)
	w := (&written{}).modes("robot-1").said("robot-1", "observe")
	n := int64(len(w.records))
	w.modes() // the list of the next start, beyond what was verified: nobody observes
	lag, tip := int64(1), n+1
	w.publish(c, LedgerVerdict{State: "ok", VerifiedSeq: n, TipSeq: &tip, LagRecords: &lag, Published: true})
	wantMode(t, c, "robot-1", LedgerMode{Registered: "observe", Reported: "observe", State: "MATCH"})
	// verified to its end, the newer list holds
	c2, _ := ledgerFixture(t)
	w.ok(c2)
	wantMode(t, c2, "robot-1", LedgerMode{Registered: "enforce", Reported: "observe", State: "MISMATCH", Severity: "WARNING"})
}

// T-TM-62d: the fold keeps a bounded number of lists. When more newer lists than that lie beyond the verified
// position, the verified one is gone; the view then says nothing about the robot's mode instead of "enforce".
func TestTM62d_WhenTheVerifiedListIsNoLongerHeldTheViewSaysNothing(t *testing.T) {
	c, _ := ledgerFixture(t)
	w := (&written{}).modes("robot-1").said("robot-1", "observe")
	n := int64(len(w.records))
	for i := 0; i <= modeListsKept; i++ {
		w.modes()
	}
	lag, tip := int64(modeListsKept+1), n+int64(modeListsKept+1)
	w.publish(c, LedgerVerdict{State: "ok", VerifiedSeq: n, TipSeq: &tip, LagRecords: &lag, Published: true})
	if m := modeOf(t, c, "robot-1"); m != nil {
		t.Fatalf("the list in force at the verified position is not held any more, and the view still says %+v", m)
	}
}
