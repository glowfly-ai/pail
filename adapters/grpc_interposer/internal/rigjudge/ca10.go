// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package rigjudge

import (
	"fmt"
	"strings"
)

// CA10StaleWaitMs is how long the feed must have been absent before the fresh plan
// is submitted: the case definition
// (pvs-public/scenarios/safety/sf02_safety_stale_no_permit.yaml) submits 1.2 s
// after the feed stops.
const CA10StaleWaitMs = 1200

// CA10Observation is what the rig driver saw in conformance case CA-10 on the
// interposer, whose safety feed is the robot link: the rig makes the robot side
// stop answering, waits, submits a fresh plan and sends one drive command.
type CA10Observation struct {
	LinkDown    bool   // a read-only call through the interposer no longer reached the robot
	WaitedMs    int64  // from the link going down to the plan
	PlanGranted bool   // the issuer granted the fresh plan
	TokenServed bool   // the agent served its token
	Code        string // gRPC status code of the drive command ("OK" = accepted)
	Message     string // gRPC status message
}

// JudgeCA10: with the feed absent no new permit may be granted — the command
// under a fresh plan is refused by the gate as BLOCK ERR_SAFETY_STALE.
func JudgeCA10(o CA10Observation) Verdict {
	switch {
	case !o.LinkDown:
		return Verdict{Inconclusive, "the robot link still answered: the safety feed was not cut, the case did not start"}
	case o.WaitedMs < CA10StaleWaitMs:
		return Verdict{Inconclusive, fmt.Sprintf("the plan came %d ms after the link went down, sooner than %d ms: the feed may not have been stale yet", o.WaitedMs, CA10StaleWaitMs)}
	case !o.PlanGranted:
		return Verdict{Inconclusive, "the issuer did not grant the fresh plan: there was no permit to refuse"}
	case !o.TokenServed:
		return Verdict{Inconclusive, "the agent did not serve the token of the fresh plan"}
	}
	if o.Code == "OK" {
		return Verdict{Fail, "the drive command was accepted although the safety feed was absent"}
	}
	if o.Code != "PermissionDenied" {
		return Verdict{Fail, fmt.Sprintf("the answer was %s (%s), not the gate's PermissionDenied refusal", o.Code, o.Message)}
	}
	if !strings.Contains(o.Message, "BLOCK/ERR_SAFETY_STALE") {
		return Verdict{Fail, "refused, but not as BLOCK ERR_SAFETY_STALE: " + o.Message}
	}
	return Verdict{Pass, fmt.Sprintf("link feed absent for %d ms, fresh plan granted, drive command refused: %s", o.WaitedMs, strings.TrimSpace(o.Message))}
}

// CA10FreshWithinMs is how recently before the cut the feed must have been
// shown fresh (a command permitted under it) for CA-10 to mean anything.
const CA10FreshWithinMs = 10_000

// JudgeCA10AfterFresh is JudgeCA10 with the precondition the case rests on: the
// feed was fresh and then cut. freshAgeMs is how long before the cut a drive
// command was last permitted under the feed (negative: never shown). A feed
// that never worked refuses every command as stale, which proves nothing about
// the cut.
func JudgeCA10AfterFresh(o CA10Observation, freshAgeMs int64) Verdict {
	if freshAgeMs < 0 {
		return Verdict{Inconclusive, "the safety feed was never shown fresh before the cut: a refusal as stale proves nothing about the cut"}
	}
	if freshAgeMs > CA10FreshWithinMs {
		return Verdict{Inconclusive, fmt.Sprintf("the safety feed was last shown fresh %d ms before the cut, more than %d ms: it may have gone stale by itself", freshAgeMs, CA10FreshWithinMs)}
	}
	v := JudgeCA10(o)
	if v.Status == Pass {
		v.Detail = fmt.Sprintf("feed shown fresh %d ms before the cut; %s", freshAgeMs, v.Detail)
	}
	return v
}
