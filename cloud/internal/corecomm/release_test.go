// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
package corecomm

// Releasing what an operation left unresolved (0.2.11, list row 148; T-LK-8, T-LK-9 and T-LK-10 of the design). An
// unresolved operation holds its robot. A cancel of the plan releases it: by resolved_by when the cancel ended the
// plan, by ended_by when the plan had ended before. Expected values: requirements LK-R1, LK-R3 and LK-R7, and
// section 4, items 2, 3 and 10 of the design.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/glowfly/pail/services/internal/blackbox"
	devcrypto "github.com/glowfly/pail/services/internal/crypto"
	"github.com/glowfly/pail/services/internal/signer"
	pb "github.com/glowfly/pail/services/proto/pailv1"
	"google.golang.org/protobuf/proto"
)

func releaseWriter(t *testing.T) *blackbox.Writer {
	t.Helper()
	kp, err := devcrypto.NewDevKeypair("release-test")
	if err != nil {
		t.Fatal(err)
	}
	w, err := blackbox.OpenDir(t.TempDir(), blackbox.Config{Signer: signer.NewLocal(kp)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	return w
}

func releaseJournal(t *testing.T, w *blackbox.Writer) *Journal {
	t.Helper()
	j, err := OpenJournal(w)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func releaseCancel(cancelled bool) []byte {
	b, _ := proto.Marshal(&pb.CancelPlanResponse{PlanId: "p1", Cancelled: cancelled})
	return b
}

func releaseBegin(t *testing.T, j *Journal, kind, id, robot, plan, chain string) Entry {
	t.Helper()
	e, leader, err := j.Begin(Entry{Scope: "s", Robot: robot, Plan: plan, Chain: chain, Kind: kind, ID: id, Digest: make([]byte, 32), Critical: kind != "SUBMIT"})
	if err != nil || !leader {
		t.Fatalf("begin %s %s: %v", kind, id, err)
	}
	return e
}

// raw is one core record as a journal holds it, written without the code under test.
type raw map[string]any

func rawEntry(kind, id, robot, plan, chain, phase string, more raw) raw {
	r := raw{"v": 1, "key": Key("s", robot, kind, id), "scope": "s", "robot": robot, "plan": plan, "chain": chain, "kind": kind, "id": id,
		"digest": make([]byte, 32), "phase": phase, "critical": kind != "SUBMIT", "at_ms": 1}
	for k, v := range more {
		r[k] = v
	}
	return r
}

func writeRaw(t *testing.T, w *blackbox.Writer, rs ...raw) {
	t.Helper()
	for i, r := range rs {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		typ := blackbox.RecordCoreOperation
		if r["kind"] == "REPORT" {
			typ = blackbox.RecordCoreReport
		}
		if err := w.AppendDurable(typ, uint64(1000+i), b); err != nil {
			t.Fatal(err)
		}
	}
}

// T-LK-10 and the write side of T-LK-9
func TestLK10_ACancelReleasesItsOwnPlanOnly(t *testing.T) {
	for _, cancelled := range []bool{true, false} {
		w := releaseWriter(t)
		j := releaseJournal(t, w)
		stop := releaseBegin(t, j, "REPORT", "stop", "r1", "p1", "c1")
		sub := releaseBegin(t, j, "SUBMIT", "sub", "r1", "p1", "")
		old := releaseBegin(t, j, "CANCEL", "old-cancel", "r1", "p1", "c1")
		other := releaseBegin(t, j, "SUBMIT", "other", "r1", "p0", "")
		foreign := releaseBegin(t, j, "REPORT", "foreign", "r2", "p1", "c1")
		c := releaseBegin(t, j, "CANCEL", "cancel", "r1", "p1", "c1")
		c, err := j.Finish(c, "COMMITTED", releaseCancel(cancelled))
		if err != nil {
			t.Fatal(err)
		}
		if !cancelled {
			if _, err := j.Release(c, false); err == nil {
				t.Fatal("a cancel that cancelled nothing released a plan nobody says has ended")
			}
		}
		got, err := j.Release(c, !cancelled)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 3 {
			t.Fatalf("cancelled=%v: released %d operations, want 3: %+v", cancelled, len(got), got)
		}
		again := releaseJournal(t, w) // what the ledger says, read by a new process
		for _, x := range []struct {
			e        Entry
			released bool
		}{{stop, true}, {sub, true}, {old, true}, {other, false}, {foreign, false}} {
			for name, jj := range map[string]*Journal{"in memory": j, "from the ledger": again} {
				e := jj.entries[x.e.Key]
				if e.Blocking() == x.released {
					t.Errorf("cancelled=%v, %s: %s blocking=%v, want %v", cancelled, name, e.ID, e.Blocking(), !x.released)
				}
				if !x.released {
					continue
				}
				if e.Phase != "OUTCOME_UNKNOWN" {
					t.Errorf("%s: %s has phase %s: the release must not invent an outcome", name, e.ID, e.Phase)
				}
				// 0.2.10 refuses to start on resolved_by whose cancel cancelled nothing, and skips a field it does not know
				if (e.ResolvedBy != "") != cancelled || (e.EndedBy != "") == cancelled {
					t.Errorf("cancelled=%v, %s: %s resolved_by=%q ended_by=%q", cancelled, name, e.ID, e.ResolvedBy, e.EndedBy)
				}
			}
		}
		if !again.Blocked("r1") || !again.Blocked("r2") {
			t.Error("the operations of the other plan and the other robot hold no longer")
		}
	}
}

// T-LK-8: a journal whose release has no valid proof does not open.
func TestLK8_AReleaseWithoutItsProofIsRefused(t *testing.T) {
	cancelKey := Key("s", "r1", "CANCEL", "c")
	stop := func(phase string, more raw) raw { return rawEntry("REPORT", "stop", "r1", "p1", "c1", phase, more) }
	cancel := func(robot, plan, chain, phase string, cancelled bool) raw {
		return rawEntry("CANCEL", "c", robot, plan, chain, phase, raw{"response": releaseCancel(cancelled)})
	}
	bare := func(phase string, more raw) raw { return rawEntry("REPORT", "bare", "r1", "", "", phase, more) }
	bareKey := Key("s", "r1", "REPORT", "bare")
	relay := func(keys ...string) raw {
		return rawEntry("SUBMIT", "relay", "r1", "p1", "", "OUTCOME_UNKNOWN", raw{"refused_for": keys})
	}
	ended := raw{"ended_by": cancelKey}
	open := func(t *testing.T, rs ...raw) error {
		w := releaseWriter(t)
		writeRaw(t, w, rs...)
		_, err := OpenJournal(w)
		return err
	}
	for name, rs := range map[string][]raw{
		"with a plan":    {stop("IN_PROGRESS", nil), cancel("r1", "p1", "c1", "COMMITTED", false), stop("OUTCOME_UNKNOWN", ended)},
		"without a plan": {bare("IN_PROGRESS", nil), relay(bareKey), cancel("r1", "p1", "", "COMMITTED", true), bare("OUTCOME_UNKNOWN", ended)},
	} {
		if err := open(t, rs...); err != nil {
			t.Fatalf("precondition, a valid release %s: %v", name, err)
		}
	}
	half := func(plan, chain string) []raw {
		h := rawEntry("REPORT", "half", "r1", plan, chain, "IN_PROGRESS", nil)
		k := Key("s", "r1", "REPORT", "half")
		return []raw{h, relay(k), cancel("r1", "p1", "", "COMMITTED", true), rawEntry("REPORT", "half", "r1", plan, chain, "OUTCOME_UNKNOWN", ended)}
	}
	subKey := Key("s", "r1", "SUBMIT", "bare-sub")
	for name, rs := range map[string][]raw{
		"no such cancel":               {stop("IN_PROGRESS", nil), stop("OUTCOME_UNKNOWN", ended)},
		"cancel not finished":          {stop("IN_PROGRESS", nil), cancel("r1", "p1", "c1", "OUTCOME_UNKNOWN", false), stop("OUTCOME_UNKNOWN", ended)},
		"cancel of another plan":       {stop("IN_PROGRESS", nil), cancel("r1", "p2", "c1", "COMMITTED", false), stop("OUTCOME_UNKNOWN", ended)},
		"cancel of another chain":      {stop("IN_PROGRESS", nil), cancel("r1", "p1", "c2", "COMMITTED", false), stop("OUTCOME_UNKNOWN", ended)},
		"cancel of another robot":      {stop("IN_PROGRESS", nil), cancel("r2", "p1", "c1", "COMMITTED", false), stop("OUTCOME_UNKNOWN", raw{"ended_by": Key("s", "r2", "CANCEL", "c")})},
		"both kinds of proof":          {stop("IN_PROGRESS", nil), cancel("r1", "p1", "c1", "COMMITTED", true), stop("OUTCOME_UNKNOWN", raw{"ended_by": cancelKey, "resolved_by": cancelKey})},
		"no plan, not listed":          {bare("IN_PROGRESS", nil), relay("another"), cancel("r1", "p1", "", "COMMITTED", true), bare("OUTCOME_UNKNOWN", ended)},
		"no plan, no refused plan":     {bare("IN_PROGRESS", nil), cancel("r1", "p1", "", "COMMITTED", true), bare("OUTCOME_UNKNOWN", ended)},
		"no plan but a chain":          half("", "c1"),
		"no chain but another plan":    half("p9", ""),
		"no plan, not a report":        {rawEntry("SUBMIT", "bare-sub", "r1", "", "", "IN_PROGRESS", nil), relay(subKey), cancel("r1", "p1", "", "COMMITTED", true), rawEntry("SUBMIT", "bare-sub", "r1", "", "", "OUTCOME_UNKNOWN", ended)},
		"resolved_by, not cancelled":   {stop("IN_PROGRESS", nil), cancel("r1", "p1", "c1", "COMMITTED", false), stop("OUTCOME_UNKNOWN", raw{"resolved_by": cancelKey})},
		"a finished one is no release": {stop("IN_PROGRESS", nil), cancel("r1", "p1", "c1", "COMMITTED", false), stop("COMMITTED", ended)},
	} {
		if err := open(t, rs...); err == nil || !strings.Contains(err.Error(), "withdrawal") {
			t.Errorf("%s: the journal opened or failed for another reason: %v", name, err)
		}
	}
}
