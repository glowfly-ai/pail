// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// When the gate refused to start, CK-3 shows the last refusal line of this start, so one run of `pail-setup check`
// says why the gate is down (for example ERR_CLOCK_DRIFT on a clock behind the floor). The line comes from the
// journal of the current start only. Without a refusal line the CK-3 text is what it was.

import (
	"regexp"
	"strings"
	"testing"
)

var ck3Text = regexp.MustCompile(`(?m)^CK-3 FAIL (.*)$`)

func ck3(t *testing.T, out string) string {
	t.Helper()
	m := ck3Text.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no CK-3 FAIL line\n%s", out)
	}
	return m[1]
}

const clockRefusal = "PAIL PREFLIGHT FAIL: ERR_CLOCK_DRIFT boot wall clock is behind the persisted floor (/var/lib/pail/keyring/keyring_state.json) — refusing to start on a rewound clock"

func TestCheckShowsTheGatesRefusal(t *testing.T) {
	cases := []struct {
		name  string
		lines []string
		want  string
	}{
		{"clock behind the floor", []string{
			"PAIL PREFLIGHT: profile=production OK (S1,S2,S3) enclave=/pep_gate",
			"PAIL PREFLIGHT: profile=production OK (S10)",
			clockRefusal,
		}, clockRefusal},
		{"a startup refusal", []string{
			"PAIL PREFLIGHT: profile=production OK (S1,S2,S3) enclave=/pep_gate",
			"PAIL STARTUP REFUSED: RO_STATUS the status endpoint is not loopback [component=pep_gate]",
		}, "PAIL STARTUP REFUSED: RO_STATUS the status endpoint is not loopback [component=pep_gate]"},
		{"the last of two refusal lines", []string{
			"PAIL PREFLIGHT FAIL: S10 evidence_window_ms 99999 is outside 100..5000",
			"PAIL PREFLIGHT FAIL: S10 safety_stale_ms 1 is outside 50..2000",
		}, "PAIL PREFLIGHT FAIL: S10 safety_stale_ms 1 is outside 50..2000"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root, m := installed(t)
			j := goodJournals(m)
			j["pail-gate.service"] = c.lines
			_, out := check(t, root, writeJournals(t, j, nil))
			got := ck3(t, out)
			if !strings.HasSuffix(got, "; the gate refused: "+c.want) {
				t.Errorf("CK-3 text %q does not end with the refusal %q", got, c.want)
			}
			if !strings.HasPrefix(got, "this start of pail-gate.service lacks: ") {
				t.Errorf("CK-3 text %q lost its list of missing lines", got)
			}
		})
	}
}

// Without a refusal line the CK-3 text is byte for byte what it was.
func TestCheckWithoutRefusalKeepsTheText(t *testing.T) {
	root, m := installed(t)
	j := goodJournals(m)
	j["pail-gate.service"] = []string{"PAIL PREFLIGHT: profile=production OK (S1,S2,S3) enclave=/pep_gate"}
	_, out := check(t, root, writeJournals(t, j, nil))
	want := "this start of pail-gate.service lacks: the skill registry line (S33 OK); PAIL_GATE_READY; the PAIL_GATE_TRUST loaded line"
	if got := ck3(t, out); got != want {
		t.Errorf("CK-3 text %q, want %q", got, want)
	}
}

// A refusal of an earlier start is not shown for this start.
func TestCheckShowsOnlyThisStartsRefusal(t *testing.T) {
	root, m := installed(t)
	earlier := goodJournals(m)
	earlier["pail-gate.service"] = []string{clockRefusal}
	j := goodJournals(m)
	j["pail-gate.service"] = []string{"PAIL PREFLIGHT: profile=production OK (S1,S2,S3) enclave=/pep_gate"}
	_, out := check(t, root, writeJournals(t, j, earlier))
	if got := ck3(t, out); strings.Contains(got, "refused") || strings.Contains(got, "ERR_CLOCK_DRIFT") {
		t.Errorf("CK-3 text %q shows an earlier start's refusal", got)
	}
}
