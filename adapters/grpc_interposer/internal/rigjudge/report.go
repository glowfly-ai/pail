// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package rigjudge

import "regexp"

// Row is one line of a conformance report.
type Row struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Status string `json:"status"` // PASS | FAIL | SKIP | INCONCLUSIVE
	Detail string `json:"detail"`
}

// Counts is what a report says about its rows. A row whose id is a case id of
// the adapter contract (CA-nn, CB-n) is a case; any other row (RIG-…) is a
// check of the rig itself and is never counted as an executed case.
type Counts struct {
	Executed, Failed, Skipped, Inconclusive int
	RigChecks, RigFailed, RigInconclusive   int
}

var caseID = regexp.MustCompile(`^C[AB]-\d+$`)

// IsCase says whether a row id is a case id of the adapter contract.
func IsCase(id string) bool { return caseID.MatchString(id) }

// Count counts rows the way a report states them.
func Count(rows []Row) Counts {
	var c Counts
	for _, r := range rows {
		if !IsCase(r.ID) {
			switch r.Status {
			case "PASS":
				c.RigChecks++
			case "FAIL":
				c.RigChecks++
				c.RigFailed++
			case "INCONCLUSIVE":
				c.RigInconclusive++
			}
			continue
		}
		switch r.Status {
		case "PASS":
			c.Executed++
		case "FAIL":
			c.Executed++
			c.Failed++
		case "SKIP":
			c.Skipped++
		case "INCONCLUSIVE":
			c.Inconclusive++
		}
	}
	return c
}

// unmeasured lists, in the order of the adapter contract, every case this rig
// does not run by itself and why. The reason starts with a token of the
// contract's skip vocabulary. A phase that measured a case writes its own row,
// which replaces the one here.
var unmeasured = []Row{
	{ID: "CA-02", Title: "forged signature → BLOCK ERR_TAMPERED", Status: "SKIP",
		Detail: "NEEDS_ROGUE_SEAM: the rig has no token seam that serves a forged token"},
	{ID: "CA-03", Title: "expired token → BLOCK ERR_EXPIRED", Status: "SKIP",
		Detail: "NEEDS_ROGUE_SEAM: the rig has no token seam that serves an expired token"},
	{ID: "CA-04", Title: "action class not carried by the token → BLOCK", Status: "SKIP",
		Detail: "NEEDS_ROGUE_SEAM: robot class viam_base registers MOVE skills only, so the issuer cannot grant a token of another class; the rig has no seam that substitutes one"},
	{ID: "CA-05", Title: "evidence names another target → BLOCK ERR_TARGET_MISMATCH", Status: "SKIP",
		Detail: "NEEDS_TARGET_EVIDENCE: the interposer has no evidence ingress and the skills of robot class viam_base carry no target"},
	{ID: "CA-08", Title: "interposer dies → forwarding stops; the robot's own deadman holds", Status: "SKIP",
		Detail: "NEEDS_ROBOT_SIDE_PROBE: viam-server's fake base answers is_moving=false in every state (probed 2026-12-02), so whether its session deadman stopped it cannot be observed"},
	{ID: "CA-09", Title: "issuer unreachable with a permit held → BLOCK within the grace ladder", Status: "SKIP",
		Detail: "NEEDS_ISSUER_SEAM: this rig run did not cut the agent (run the phases through the rig script)"},
	{ID: "CA-10", Title: "safety feed stale or absent → no new permit", Status: "SKIP",
		Detail: "NEEDS_FAULT_INJECTION: this rig run did not cut the interposer's link feed (run the phases through the rig script)"},
	{ID: "CA-11", Title: "gate_mode observe → forwarded, would-BLOCK recorded", Status: "SKIP",
		Detail: "NOT_IN_THIS_EDITION: this edition of the interposer has no observe mode; under an observe policy it refuses to start"},
	{ID: "CA-12", Title: "an ATTESTATION record of the adapter exists in the issuer's chain", Status: "SKIP",
		Detail: "NEEDS_EXPECT_AUDIT: the rig driver does not read the issuer's chain; the rig row RIG-ATTEST shows that the attestation call was answered"},
	{ID: "CA-13", Title: "a skill's declared envelope over the token limit → BLOCK ERR_CONSTRAINT", Status: "SKIP",
		Detail: "NO_SKILL_INGRESS: every skill of this adapter is measured per request (CA-06); none has a declared envelope"},
	{ID: "CA-15", Title: "the skill table names a skill the robot does not answer to → refused at start", Status: "SKIP",
		Detail: "NEEDS_UPSTREAM_BUILTIN_LIST: the Viam API has no call that lists what a base answers to"},
	{ID: "CA-16", Title: "API44 queries preserve bytes; commands without a token are refused", Status: "SKIP",
		Detail: "MICRODUCK_SOCKET_ONLY: a case of the Microduck socket adapter"},
	{ID: "CA-17", Title: "pickup blocks; clearing the input cannot revive old authority", Status: "SKIP",
		Detail: "MICRODUCK_SOCKET_ONLY: a case of the Microduck socket adapter"},
	{ID: "CA-18", Title: "upstream and adapter support boundary agree", Status: "SKIP",
		Detail: "MICRODUCK_SOCKET_ONLY: a case of the Microduck socket adapter"},
}

// baseCases are the cases the rig's base phase measures. They have no skip
// reason: when a run did not produce one of them, the report says that the case
// could not be decided, so that a short report cannot be read as a clean one.
var baseCases = []Row{
	{ID: "CA-01", Title: "no token → BLOCK, nothing forwarded"},
	{ID: "CA-06", Title: "command faster than the token's limit → BLOCK ERR_CONSTRAINT"},
	{ID: "CA-07", Title: "permitted command reaches the robot and its response comes back"},
	{ID: "CA-19", Title: "permit ends by the step deadline: the hold is released and the safe state executed"},
	{ID: "CB-1", Title: "a requester principal is refused at the raw ingress"},
	{ID: "CB-2", Title: "a requester cannot take the robot's own hold (session answered locally, never forwarded)"},
}

// CaseIDs lists the case ids of the adapter contract this report covers: the
// rows of its case table (the unassigned id is not a case) and the two cases it
// defines for a transport with a separable hold.
func CaseIDs() []string {
	ids := make([]string, 0, len(baseCases)+len(unmeasured))
	for _, r := range baseCases {
		ids = append(ids, r.ID)
	}
	for _, r := range unmeasured {
		ids = append(ids, r.ID)
	}
	return ids
}

// WithUnmeasured returns the measured rows followed by a row for every case of
// the contract that none of them measured: its skip row where the rig does not
// run the case, an INCONCLUSIVE row where the phase that runs it produced none.
func WithUnmeasured(measured []Row) []Row {
	have := map[string]bool{}
	for _, r := range measured {
		have[r.ID] = true
	}
	out := append([]Row(nil), measured...)
	for _, r := range baseCases {
		if !have[r.ID] {
			r.Status, r.Detail = "INCONCLUSIVE", "the phase that measures this case did not produce a row for it in this run"
			out = append(out, r)
		}
	}
	for _, r := range unmeasured {
		if !have[r.ID] {
			out = append(out, r)
		}
	}
	return out
}
