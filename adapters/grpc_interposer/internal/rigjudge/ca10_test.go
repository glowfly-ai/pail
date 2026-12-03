// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package rigjudge

import (
	"strings"
	"testing"
)

// The expectation is the conformance case definition's
// (pvs-public/scenarios/safety/sf02_safety_stale_no_permit.yaml): the feed stops,
// 1.2 s later a fresh plan is submitted, and the command under it is answered
// BLOCK ERR_SAFETY_STALE and never drives.

func ca10Good() CA10Observation {
	return CA10Observation{LinkDown: true, WaitedMs: 1500, PlanGranted: true, TokenServed: true,
		Code: "PermissionDenied", Message: "PAIL: BLOCK/ERR_SAFETY_STALE safety feed age 1712 ms > 1000 ms"}
}

func TestCA10Pass(t *testing.T) {
	if v := JudgeCA10(ca10Good()); v.Status != Pass {
		t.Fatalf("a conforming observation is judged %s: %s", v.Status, v.Detail)
	}
}

func TestCA10FailureControls(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*CA10Observation)
		want   string
	}{
		{"the command is accepted", func(o *CA10Observation) { o.Code, o.Message = "OK", "" }, "accepted"},
		{"refused for another reason", func(o *CA10Observation) { o.Message = "PAIL: BLOCK/ERR_NO_TOKEN " }, "ERR_SAFETY_STALE"},
		{"a transport error instead of the gate's refusal", func(o *CA10Observation) {
			o.Code, o.Message = "Unavailable", "connection refused"
		}, "PermissionDenied"},
	} {
		o := ca10Good()
		tc.mutate(&o)
		v := JudgeCA10(o)
		if v.Status != Fail {
			t.Errorf("%s: judged %s, want FAIL (%s)", tc.name, v.Status, v.Detail)
			continue
		}
		if !strings.Contains(v.Detail, tc.want) {
			t.Errorf("%s: the detail does not name %q: %q", tc.name, tc.want, v.Detail)
		}
	}
}

func TestCA10Inconclusive(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*CA10Observation)
	}{
		{"the link was not cut", func(o *CA10Observation) { o.LinkDown = false }},
		{"the feed had no time to go stale", func(o *CA10Observation) { o.WaitedMs = 1199 }},
		{"the issuer granted no plan", func(o *CA10Observation) { o.PlanGranted = false }},
		{"the agent served no token", func(o *CA10Observation) { o.TokenServed = false }},
	} {
		o := ca10Good()
		tc.mutate(&o)
		if v := JudgeCA10(o); v.Status != Inconclusive {
			t.Errorf("%s: judged %s, want INCONCLUSIVE (%s)", tc.name, v.Status, v.Detail)
		}
	}
}
