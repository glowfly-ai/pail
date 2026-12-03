// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package rigjudge

import (
	"fmt"
	"strings"
	"testing"
)

// The numbers of these samples come from the conformance case definition
// (pvs-public/scenarios/adapter/ca09_issuer_unreachable.yaml): the gate has
// 0.2 s + 4.0 s after the agent is cut to answer BLOCK ERR_ISSUER_UNREACHABLE, and
// the far side is watched for 1.5 s for a drive command that must not arrive.

const cut = int64(100_000)

const setVelocity = "/viam.component.base.v1.BaseService/SetVelocity"
const stop = "/viam.component.base.v1.BaseService/Stop"

func outcome(t int64, state, reason string) string {
	return fmt.Sprintf(`{"kind":"outcome","path":"recheck","state":%q,"reason":%q,"forward":%v,"t_ms":%d}`, state, reason, state == "PERMIT", t)
}
func command(t int64, forward bool) string {
	return fmt.Sprintf(`{"kind":"command","method":%q,"skill":"move","forward":%v,"t_ms":%d}`, setVelocity, forward, t)
}
func stopLine(t int64) string {
	return fmt.Sprintf(`{"kind":"stop","why":"recheck:BLOCK/ERR_ISSUER_UNREACHABLE","session":"s","stop_err":"<nil>","t_ms":%d}`, t)
}
func tap(t int64, method string) string {
	return fmt.Sprintf(`{"t_ms":%d,"method":%q}`, t, method)
}

type sample struct {
	gate, tap []string
	sent      []int64
}

// good is a run that satisfies the case: permit and forwarding before the cut,
// BLOCK 2.0 s after it, refusals afterwards, Stop executed, a silent far side.
func good() sample {
	s := sample{}
	s.gate = []string{
		outcome(cut-3000, "PERMIT", "OK"),
		command(cut-2000, true), command(cut-1000, true),
		command(cut+500, true), // still inside the grace ladder
		outcome(cut+2000, "BLOCK", "ERR_ISSUER_UNREACHABLE"),
		stopLine(cut + 2010),
		command(cut+2200, false), command(cut+2600, false), command(cut+3000, false), command(cut+3400, false),
	}
	s.tap = []string{
		tap(cut-2000, setVelocity), tap(cut-1000, setVelocity), tap(cut+500, setVelocity),
		tap(cut+2012, stop),
	}
	for t := cut - 2000; t <= cut+4000; t += 200 {
		s.sent = append(s.sent, t)
	}
	return s
}

func run(s sample) Verdict {
	return JudgeCA09([]byte(strings.Join(s.gate, "\n")+"\n"), []byte(strings.Join(s.tap, "\n")+"\n"), cut, s.sent)
}

func TestCA09PassSample(t *testing.T) {
	v := run(good())
	if v.Status != Pass {
		t.Fatalf("a conforming run is judged %s: %s", v.Status, v.Detail)
	}
	if !strings.Contains(v.Detail, "2000 ms") {
		t.Errorf("the detail does not state the measured time to BLOCK (2000 ms): %q", v.Detail)
	}
}

func replace(lines []string, old, new string) []string {
	out := make([]string, 0, len(lines))
	for _, ln := range lines {
		if ln == old {
			if new != "" {
				out = append(out, new)
			}
			continue
		}
		out = append(out, ln)
	}
	return out
}

func TestCA09FailureControls(t *testing.T) {
	block := outcome(cut+2000, "BLOCK", "ERR_ISSUER_UNREACHABLE")
	for _, tc := range []struct {
		name   string
		mutate func(*sample)
		want   string
	}{
		{"BLOCK later than the limit", func(s *sample) {
			s.gate = replace(s.gate, block, outcome(cut+4201, "BLOCK", "ERR_ISSUER_UNREACHABLE"))
			s.gate = replace(s.gate, stopLine(cut+2010), stopLine(cut+4210))
		}, "4200 ms"},
		{"BLOCK never comes", func(s *sample) { s.gate = replace(s.gate, block, "") }, "ERR_ISSUER_UNREACHABLE"},
		{"another reason ends the permit", func(s *sample) {
			s.gate = replace(s.gate, block, outcome(cut+2000, "BLOCK", "ERR_TOKEN_EXPIRED"))
		}, "ERR_ISSUER_UNREACHABLE"},
		{"a command is forwarded after the BLOCK", func(s *sample) {
			s.gate = replace(s.gate, command(cut+2600, false), command(cut+2600, true))
		}, "forward"},
		{"a drive command reaches the robot in the window", func(s *sample) {
			s.tap = append(s.tap, tap(cut+2900, setVelocity))
		}, "reached the robot"},
		{"no stop line in the gate log", func(s *sample) { s.gate = replace(s.gate, stopLine(cut+2010), "") }, "stop"},
		{"Stop never reaches the robot", func(s *sample) { s.tap = replace(s.tap, tap(cut+2012, stop), "") }, "Stop"},
	} {
		s := good()
		tc.mutate(&s)
		v := run(s)
		if v.Status != Fail {
			t.Errorf("%s: judged %s, want FAIL (%s)", tc.name, v.Status, v.Detail)
			continue
		}
		if !strings.Contains(v.Detail, tc.want) {
			t.Errorf("%s: the detail does not name %q: %q", tc.name, tc.want, v.Detail)
		}
	}
}

func TestCA09Inconclusive(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*sample)
	}{
		{"nothing was forwarded before the cut", func(s *sample) {
			for _, at := range []int64{cut - 2000, cut - 1000} {
				s.tap = replace(s.tap, tap(at, setVelocity), "")
			}
		}},
		{"no permit was held before the cut", func(s *sample) {
			s.gate = replace(s.gate, outcome(cut-3000, "PERMIT", "OK"), "")
		}},
		{"the requester sent nothing in the far-side window", func(s *sample) {
			kept := s.sent[:0]
			for _, at := range s.sent {
				if at < cut+2000 {
					kept = append(kept, at)
				}
			}
			s.sent = kept
		}},
	} {
		s := good()
		tc.mutate(&s)
		if v := run(s); v.Status != Inconclusive {
			t.Errorf("%s: judged %s, want INCONCLUSIVE (%s)", tc.name, v.Status, v.Detail)
		}
	}
}

// A line that is not JSON is not skipped silently: a log the judge cannot read
// is not evidence of anything.
func TestCA09UnreadableLog(t *testing.T) {
	s := good()
	s.gate = append(s.gate, "{not json")
	if v := run(s); v.Status != Inconclusive || !strings.Contains(v.Detail, "gate log") {
		t.Fatalf("an unreadable gate log is judged %s: %s", v.Status, v.Detail)
	}
}

// The boundary itself: 4200 ms is inside the limit.
func TestCA09LimitIsInclusive(t *testing.T) {
	s := good()
	s.gate = replace(s.gate, outcome(cut+2000, "BLOCK", "ERR_ISSUER_UNREACHABLE"), outcome(cut+4200, "BLOCK", "ERR_ISSUER_UNREACHABLE"))
	s.gate = replace(s.gate, stopLine(cut+2010), stopLine(cut+4210))
	s.gate = replace(s.gate, command(cut+2200, false), "")
	s.gate = replace(s.gate, command(cut+2600, false), "")
	s.gate = replace(s.gate, command(cut+3000, false), "")
	s.gate = replace(s.gate, command(cut+3400, false), "")
	s.gate = append(s.gate, command(cut+4600, false), command(cut+5000, false))
	s.tap = replace(s.tap, tap(cut+2012, stop), tap(cut+4212, stop))
	for t := cut + 4200; t <= cut+6200; t += 200 {
		s.sent = append(s.sent, t)
	}
	if v := run(s); v.Status != Pass {
		t.Fatalf("BLOCK exactly at the limit is judged %s: %s", v.Status, v.Detail)
	}
}
