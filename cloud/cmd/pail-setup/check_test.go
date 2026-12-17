// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// `pail-setup check`: the lines CK-1 to CK-8.
//
// On a correct installation every line that can be judged passes; breaking one thing fails that line only; a gate
// journal whose trust line says `keys=0 reason=...` fails CK-3. The journal of this start only is read: an OK line of
// an earlier start does not count. Under the hidden --root the journals come from --test-journal (one file per unit;
// a line "-- start --" begins a start). --offline checks the configuration only and says what it skipped.

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

const journalStart = "-- start --"

type journals map[string][]string // unit -> lines of this start

func goodJournals(m *material) journals {
	exp := strconv.FormatInt(m.now.Add(7*time.Hour).Unix(), 10)
	return journals{
		"pail-gate.service": {
			"PAIL PREFLIGHT: profile=production OK (S1,S2,S3) enclave=/pep_gate",
			"PAIL PREFLIGHT: S33 OK skill registry /etc/pail/skills." + testClass + ".yaml (5 rows, 3 envelope names ⊆ measures) sha256=00",
			"PAIL_TOKEN_TRANSPORT: startup connected=true (command deadline unchanged)",
			"[INFO] [1.0] [pep_gate]: PAIL_GATE_TRUST loaded mode=bundle bundle_version=5 expires_at_unix=" + exp + " keys=2 revoked=0",
			"[INFO] [1.1] [pep_gate]: PAIL_GATE_READY: construction complete; no motion authorized",
		},
		"pail-bridge.service":      {"PAIL PREFLIGHT: profile=production OK (S1,S2,S3) enclave=/motion_bridge"},
		"pail-robot-agent.service": {"pail_robot_agent listening on :50051", "robot-agent: beacon stream connected (cloud=" + testIssuer + ")"},
	}
}

func writeJournals(t *testing.T, j journals, earlier journals) string {
	t.Helper()
	dir := t.TempDir()
	for unit, lines := range j {
		var all []string
		if old, ok := earlier[unit]; ok {
			all = append(append(all, journalStart), old...)
		}
		all = append(append(all, journalStart), lines...)
		mustWrite(t, filepath.Join(dir, unit+".log"), []byte(strings.Join(all, "\n")+"\n"), 0o644)
	}
	return dir
}

func check(t *testing.T, root, journalDir string, extra ...string) (int, string) {
	t.Helper()
	return runSetup(t, append([]string{"check", "--root", root, "--test-journal", journalDir, "--wait", "0"}, extra...)...)
}

var ckLine = regexp.MustCompile(`(?m)^(CK-[1-8]) (PASS|WARN|FAIL|SKIP)\b`)

func verdicts(out string) map[string]string {
	v := map[string]string{}
	for _, m := range ckLine.FindAllStringSubmatch(out, -1) {
		v[m[1]] = m[2]
	}
	return v
}

func wantVerdicts(t *testing.T, out string, want map[string]string) {
	t.Helper()
	got := verdicts(out)
	for i := 1; i <= 8; i++ {
		id := "CK-" + strconv.Itoa(i)
		if got[id] != want[id] {
			t.Errorf("%s: %q, want %q", id, got[id], want[id])
		}
	}
	if t.Failed() {
		t.Logf("output:\n%s", out)
	}
}

// under --root the services, the listening port and the time-sync unit cannot be queried
func allGood() map[string]string {
	return map[string]string{"CK-1": "PASS", "CK-2": "SKIP", "CK-3": "PASS", "CK-4": "PASS", "CK-5": "PASS", "CK-6": "PASS", "CK-7": "SKIP", "CK-8": "SKIP"}
}

func with(base map[string]string, id, v string) map[string]string {
	out := map[string]string{}
	for k, x := range base {
		out[k] = x
	}
	out[id] = v
	return out
}

func TestCheckCorrect(t *testing.T) {
	root, m := installed(t)
	before := snapshot(t, root)
	code, out := check(t, root, writeJournals(t, goodJournals(m), nil))
	if code != exitOK {
		t.Errorf("exit %d, want 0\n%s", code, out)
	}
	wantVerdicts(t, out, allGood())
	if !regexp.MustCompile(`(?m)^CHECK: 5 passed, 0 warned, 0 failed, 3 skipped`).MatchString(out) {
		t.Errorf("no summary line:\n%s", out)
	}
	if same, diff := sameRows(before, snapshot(t, root)); !same {
		t.Errorf("check changed the root:\n%s", diff)
	}
}

func TestCheckOneBrokenThingFailsItsLine(t *testing.T) {
	cases := []struct {
		name, id string
		breakIt  func(t *testing.T, root string, j journals)
	}{
		{"policy does not load", "CK-1", func(t *testing.T, root string, j journals) {
			mustWrite(t, under(root, "/etc/pail/policy.yaml"), []byte("version: [\n"), 0o640)
		}},
		{"client key readable by the group", "CK-1", func(t *testing.T, root string, j journals) {
			if err := os.Chmod(under(root, "/etc/pail/grpc_certs/"+testRobot+"/client.key"), 0o640); err != nil {
				t.Fatal(err)
			}
		}},
		{"enclave missing", "CK-1", func(t *testing.T, root string, j journals) {
			os.RemoveAll(under(root, "/etc/pail/sros2_keystore/enclaves/motion_bridge"))
		}},
		{"trust line with keys=0", "CK-3", func(t *testing.T, root string, j journals) {
			j["pail-gate.service"][3] = "[INFO] [1.0] [pep_gate]: PAIL_GATE_TRUST loaded mode=bundle bundle_version=0 expires_at_unix=0 keys=0 revoked=0 reason=bundle_expired"
		}},
		{"gate not ready", "CK-3", func(t *testing.T, root string, j journals) {
			j["pail-gate.service"] = j["pail-gate.service"][:4]
		}},
		{"no skill registry line", "CK-3", func(t *testing.T, root string, j journals) {
			j["pail-gate.service"][1] = "PAIL PREFLIGHT: something else"
		}},
		{"no gate preflight line", "CK-3", func(t *testing.T, root string, j journals) {
			j["pail-gate.service"][0] = "PAIL PREFLIGHT: profile=production OK (S7) token_provider_mode=grpc"
		}},
		{"no bridge preflight line", "CK-4", func(t *testing.T, root string, j journals) {
			j["pail-bridge.service"] = []string{"motion bridge started"}
		}},
		{"gate did not reach the agent", "CK-5", func(t *testing.T, root string, j journals) {
			j["pail-gate.service"][2] = "PAIL_TOKEN_TRANSPORT: startup connected=false (command deadline unchanged)"
		}},
		{"agent did not reach the issuer", "CK-5", func(t *testing.T, root string, j journals) {
			j["pail-robot-agent.service"] = j["pail-robot-agent.service"][:1]
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root, m := installed(t)
			j := goodJournals(m)
			c.breakIt(t, root, j)
			code, out := check(t, root, writeJournals(t, j, nil))
			if code != exitFailure {
				t.Errorf("exit %d, want %d", code, exitFailure)
			}
			wantVerdicts(t, out, with(allGood(), c.id, "FAIL"))
		})
	}
}

// An OK line of an earlier start does not count for this start.
func TestCheckReadsThisStartOnly(t *testing.T) {
	root, m := installed(t)
	j := goodJournals(m)
	earlier := goodJournals(m)
	j["pail-gate.service"] = []string{"PAIL PREFLIGHT FAIL: S10 could not read the policy"}
	code, out := check(t, root, writeJournals(t, j, earlier))
	if code != exitFailure {
		t.Errorf("exit %d, want %d", code, exitFailure)
	}
	got := verdicts(out)
	if got["CK-3"] != "FAIL" || got["CK-5"] != "FAIL" {
		t.Errorf("CK-3 %q, CK-5 %q: the earlier start's lines were counted\n%s", got["CK-3"], got["CK-5"], out)
	}
}

// CK-5a is the gate's one measurement at its start; the failure says so.
func TestCheckSaysTheGateConnectionIsMeasuredAtItsStart(t *testing.T) {
	root, m := installed(t)
	j := goodJournals(m)
	j["pail-gate.service"][2] = "PAIL_TOKEN_TRANSPORT: startup connected=false (command deadline unchanged)"
	_, out := check(t, root, writeJournals(t, j, nil))
	if !regexp.MustCompile(`(?m)^CK-5 FAIL .*when the gate started`).MatchString(out) {
		t.Errorf("the CK-5 failure does not say it was measured when the gate started:\n%s", out)
	}
}

func TestCheckRemainingPeriods(t *testing.T) {
	t.Run("certificate under 7 days warns", func(t *testing.T) {
		config, root, m := freshPair(t)
		m.writeClient(t, m.now.Add(3*24*time.Hour))
		if code, out := install(t, root, config, "--no-start"); code != exitOK {
			t.Fatalf("install: exit %d\n%s", code, out)
		}
		code, out := check(t, root, writeJournals(t, goodJournals(m), nil))
		if code != exitOK {
			t.Errorf("exit %d, want 0 (a warning is not a failure)", code)
		}
		wantVerdicts(t, out, with(allGood(), "CK-6", "WARN"))
	})
	t.Run("bundle under a quarter of its lifetime warns", func(t *testing.T) {
		config, root, m := freshPair(t)
		s := m.defaultBundle(5)
		s.issued, s.expires = m.now.Add(-7*time.Hour), m.now.Add(time.Hour)
		m.writeBundle(t, s)
		if code, out := install(t, root, config, "--no-start"); code != exitOK {
			t.Fatalf("install: exit %d\n%s", code, out)
		}
		code, out := check(t, root, writeJournals(t, goodJournals(m), nil))
		if code != exitOK {
			t.Errorf("exit %d, want 0", code)
		}
		wantVerdicts(t, out, with(allGood(), "CK-6", "WARN"))
	})
}

func TestCheckOffline(t *testing.T) {
	root, m := installed(t)
	j := goodJournals(m)
	j["pail-gate.service"] = nil // nothing runs
	code, out := check(t, root, writeJournals(t, j, nil), "--offline")
	if code != exitOK {
		t.Errorf("exit %d, want 0\n%s", code, out)
	}
	wantVerdicts(t, out, map[string]string{"CK-1": "PASS", "CK-2": "SKIP", "CK-3": "SKIP", "CK-4": "SKIP", "CK-5": "SKIP", "CK-6": "PASS", "CK-7": "SKIP", "CK-8": "SKIP"})
	if !regexp.MustCompile(`(?m)^OFFLINE CHECK: 2 passed, 0 warned, 0 failed, 6 skipped \(services not checked\)`).MatchString(out) {
		t.Errorf("the summary does not say it is an offline check with what was skipped:\n%s", out)
	}
	if regexp.MustCompile(`(?m)^CHECK: `).MatchString(out) {
		t.Errorf("an offline check prints the full summary:\n%s", out)
	}
}

func TestCheckUsage(t *testing.T) {
	root, m := installed(t)
	dir := writeJournals(t, goodJournals(m), nil)
	for _, args := range [][]string{
		{"check", "--test-journal", dir},
		{"check", "--root", "/", "--test-journal", dir},
		{"check", "--root", root, "--wait", "-1"},
		{"check", "--root", root, "extra"},
	} {
		if code, out := runSetup(t, args...); code != exitUsageC || !strings.Contains(out, "pail-setup check: ") {
			t.Errorf("%v: exit %d, want %d and the command's usage error\n%s", args, code, exitUsageC, out)
		}
	}
	code, help := runSetup(t, "check", "-h")
	if code != exitOK || !strings.Contains(help, "usage: pail-setup check") || strings.Contains(help, "--root") || strings.Contains(help, "--test-journal") {
		t.Errorf("check -h: exit %d\n%s", code, help)
	}
	// nothing installed: nothing to check
	_, empty, _ := freshPair(t)
	if code, out := runSetup(t, "check", "--root", empty, "--test-journal", dir); code != exitFailure || !strings.Contains(out, "not installed") {
		t.Errorf("check without an installation: exit %d\n%s", code, out)
	}
}
