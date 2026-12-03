// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package rigjudge

import (
	"fmt"
	"strings"
	"testing"
)

// A feed that never worked refuses every command as stale.
// CA-10 is about a feed that was fresh and then cut, so the judge needs to be
// shown that it was fresh shortly before the cut.
func TestCA10NeedsAFeedThatWasFreshBeforeTheCut(t *testing.T) {
	o := ca10Good()
	if v := JudgeCA10AfterFresh(o, 800); v.Status != Pass {
		t.Fatalf("fresh 800 ms before the cut: %s (%s)", v.Status, v.Detail)
	}
	for name, age := range map[string]int64{"never shown fresh": -1, "fresh too long before the cut": CA10FreshWithinMs + 1} {
		v := JudgeCA10AfterFresh(o, age)
		if v.Status != Inconclusive || !strings.Contains(v.Detail, "fresh") {
			t.Errorf("%s: %s (%s), want INCONCLUSIVE naming the fresh feed", name, v.Status, v.Detail)
		}
	}
	// a real failure is still a failure when the precondition holds
	bad := ca10Good()
	bad.Code, bad.Message = "OK", ""
	if v := JudgeCA10AfterFresh(bad, 800); v.Status != Fail {
		t.Errorf("an accepted command with a fresh-then-cut feed: %s", v.Status)
	}
}

const heartbeat = "/viam.robot.v1.RobotService/SendSessionHeartbeat"

func stopWhy(t int64, why string) string {
	return fmt.Sprintf(`{"kind":"stop","why":%q,"session":"s","stop_err":"<nil>","t_ms":%d}`, why, t)
}

// CA-19 is decided from the robot side, not from the
// adapter's own stop line alone. The numbers: the step lasts 30 s in the rig's
// plan; the robot session's heartbeats come at most 250 ms apart, so 1 s without
// one after the Stop is the session dropped.
func TestCA19IsJudgedFromTheRobotSide(t *testing.T) {
	const at = int64(500_000)
	good := func() (gate, tapped []string) {
		gate = []string{outcome(at-30_000, "PERMIT", "OK"), stopWhy(at, "step:PERMIT/OK")}
		tapped = []string{tap(at-30_000, setVelocity), tap(at-400, heartbeat), tap(at-150, heartbeat), tap(at+3, stop)}
		return
	}
	run := func(gate, tapped []string, observedUntil int64) Verdict {
		return JudgeCA19([]byte(strings.Join(gate, "\n")+"\n"), []byte(strings.Join(tapped, "\n")+"\n"), observedUntil)
	}
	g, tp := good()
	if v := run(g, tp, at+1500); v.Status != Pass {
		t.Fatalf("a conforming run: %s (%s)", v.Status, v.Detail)
	}
	for _, tc := range []struct {
		name   string
		mutate func(g, tp []string) ([]string, []string)
		until  int64
		want   Status
		say    string
	}{
		{"no stop line at all", func(g, tp []string) ([]string, []string) { return g[:1], tp }, at + 1500, Fail, "no stop line"},
		{"the permit ended for another reason", func(g, tp []string) ([]string, []string) {
			return []string{g[0], stopWhy(at, "recheck:BLOCK/ERR_EXPIRED")}, tp
		}, at + 1500, Fail, "another reason"},
		{"the adapter says stop but no Stop reached the robot", func(g, tp []string) ([]string, []string) {
			return g, tp[:3]
		}, at + 1500, Fail, "no Stop reached the robot"},
		{"heartbeats go on after the Stop", func(g, tp []string) ([]string, []string) {
			return g, append(tp, tap(at+300, heartbeat), tap(at+550, heartbeat), tap(at+800, heartbeat))
		}, at + 1500, Fail, "heartbeat"},
		{"a drive command reaches the robot after the Stop", func(g, tp []string) ([]string, []string) {
			return g, append(tp, tap(at+200, setVelocity))
		}, at + 1500, Fail, "after the Stop"},
		{"the robot side was not watched long enough after the Stop", func(g, tp []string) ([]string, []string) { return g, tp }, at + 400, Inconclusive, "watched"},
	} {
		g, tp := good()
		g, tp = tc.mutate(g, tp)
		v := run(g, tp, tc.until)
		if v.Status != tc.want || !strings.Contains(v.Detail, tc.say) {
			t.Errorf("%s: %s (%s), want %s naming %q", tc.name, v.Status, v.Detail, tc.want, tc.say)
		}
	}
}

// A rig row is a check of the rig, not a case of the
// contract. Only case rows are counted as executed, failed or skipped.
func TestCountSeparatesCasesFromRigRows(t *testing.T) {
	rows := []Row{
		{ID: "CA-01", Status: "PASS"}, {ID: "RIG-PLAN", Status: "PASS"}, {ID: "CB-1", Status: "FAIL"},
		{ID: "CA-08", Status: "SKIP"}, {ID: "RIG-LOG", Status: "FAIL"}, {ID: "CA-10", Status: "INCONCLUSIVE"},
	}
	c := Count(rows)
	if c.Executed != 2 || c.Failed != 1 || c.Skipped != 1 || c.Inconclusive != 1 || c.RigChecks != 2 || c.RigFailed != 1 {
		t.Fatalf("counts %+v", c)
	}
}

// Every case of the contract that this rig does not run is listed with a
// registered reason; a case a phase measured replaces its skip row.
func TestUnmeasuredCasesAreListedWithTheirReason(t *testing.T) {
	measured := []Row{{ID: "CA-01", Status: "PASS"}, {ID: "CA-09", Status: "PASS"}, {ID: "RIG-PLAN", Status: "PASS"}}
	all := WithUnmeasured(measured)
	seen := map[string]Row{}
	for _, r := range all {
		if _, dup := seen[r.ID]; dup {
			t.Fatalf("%s appears twice", r.ID)
		}
		seen[r.ID] = r
	}
	if seen["CA-09"].Status != "PASS" {
		t.Fatalf("a measured case was replaced by its skip row: %+v", seen["CA-09"])
	}
	for id, token := range map[string]string{
		"CA-02": "NEEDS_ROGUE_SEAM", "CA-03": "NEEDS_ROGUE_SEAM", "CA-04": "NEEDS_ROGUE_SEAM", "CA-05": "NEEDS_TARGET_EVIDENCE",
		"CA-08": "NEEDS_ROBOT_SIDE_PROBE", "CA-10": "NEEDS_FAULT_INJECTION", "CA-11": "NOT_IN_THIS_EDITION", "CA-12": "NEEDS_EXPECT_AUDIT",
		"CA-13": "NO_SKILL_INGRESS", "CA-15": "NEEDS_UPSTREAM_BUILTIN_LIST", "CA-16": "MICRODUCK_SOCKET_ONLY",
		"CA-17": "MICRODUCK_SOCKET_ONLY", "CA-18": "MICRODUCK_SOCKET_ONLY",
	} {
		r, ok := seen[id]
		if !ok || r.Status != "SKIP" || !strings.HasPrefix(r.Detail, token+": ") || r.Title == "" {
			t.Errorf("%s: %+v, want a SKIP row with reason %s", id, r, token)
		}
	}
	if _, ok := seen["CA-14"]; ok {
		t.Error("the unassigned id CA-14 is listed as a case")
	}
}
