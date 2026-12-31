// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// to-do row 130 (T-MS-G): switching a robot between the enforce chain and the observe (tap) arrangement.
// The two half-switched robots this tool can see are refused or named:
//   - an observe policy installed without the operator saying so (the robot would stop gating commands silently),
//   - an enforce policy beside a permission that lets another node read the command topic (left from the tap
//     arrangement: the base would take the commands around the gate).

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const observeBannerStart = "THIS ROBOT DOES NOT GATE COMMANDS"

// permissionsSubscribing is permissionsP7S with a subscribe rule for topics.
func permissionsSubscribing(enclave string, topics ...string) []byte {
	var list strings.Builder
	for _, topic := range topics {
		list.WriteString("<topic>" + topic + "</topic>")
	}
	b := string(permissionsP7S(enclave, "<id>0</id>"))
	return []byte(strings.Replace(b, "<publish><topics><topic>rt/*</topic></topics></publish>",
		"<publish><topics><topic>rt/rosout</topic></topics></publish>\n        <subscribe><topics>"+list.String()+"</topics></subscribe>", 1))
}

// observePair is freshPair with gate_mode: observe in the policy.
func observePair(t *testing.T) (string, string, *material) {
	t.Helper()
	config, root, m := freshPair(t)
	b, err := os.ReadFile(m.path("policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "gate_mode") {
		t.Fatalf("the source policy names gate_mode already; the fixture of this test assumes it does not")
	}
	mustWrite(t, m.path("policy.yaml"), append(b, []byte("\ngate_mode: observe\n")...), 0o644)
	return config, root, m
}

func installRefusedWith(t *testing.T, root, config, id string, extra ...string) string {
	t.Helper()
	before := snapshot(t, root)
	code, out := install(t, root, config, append([]string{"--no-start"}, extra...)...)
	if code != exitRefused {
		t.Errorf("exit %d, want %d\n%s", code, exitRefused, out)
	}
	refusedWith(t, id, out)
	if same, diff := sameRows(before, snapshot(t, root)); !same {
		t.Errorf("the refusal changed the installation root:\n%s", diff)
	}
	return out
}

func installedWith(t *testing.T, root, config string, extra ...string) string {
	t.Helper()
	code, out := install(t, root, config, append([]string{"--no-start"}, extra...)...)
	if code != exitOK {
		t.Fatalf("install: exit %d, want 0\n%s", code, out)
	}
	return out
}

func firstLine(s string) string {
	return strings.SplitN(s, "\n", 2)[0]
}

// T-MS-G1: an observe policy is not installed unless the operator says so.
func TestModeObservePolicyNeedsTheOperatorsWord(t *testing.T) {
	config, root, _ := observePair(t)
	out := installRefusedWith(t, root, config, "SC-15")
	for _, part := range []string{"--accept-observe", "NOT gate", "gate_mode: observe"} {
		if !strings.Contains(out, part) {
			t.Errorf("the refusal does not say %q:\n%s", part, out)
		}
	}
	if _, err := os.Lstat(filepath.Join(root, "etc", "pail")); !os.IsNotExist(err) {
		t.Errorf("/etc/pail was made by a refused installation (%v)", err)
	}
}

// T-MS-G1b: with the word it installs, and the output says what this robot does not do.
func TestModeObservePolicyInstallsWithTheWord(t *testing.T) {
	config, root, _ := observePair(t)
	out := installedWith(t, root, config, "--accept-observe")
	line(t, out, `mode: observe — `+observeBannerStart+` \(gate_mode: observe in /etc/pail/policy\.yaml\)$`)
	if strings.Contains(out, "MODE CHANGE") {
		t.Errorf("a first installation is no change of mode:\n%s", out)
	}
	config2, root2, _ := freshPair(t)
	out = installedWith(t, root2, config2)
	line(t, out, `mode: enforce$`)
	if strings.Contains(out, observeBannerStart) {
		t.Errorf("an enforce installation prints the observe sentence:\n%s", out)
	}
}

// T-MS-G2: the word without an observe policy is refused too (the operator believes this robot observes; it would gate).
func TestModeTheWordWithoutAnObservePolicyIsRefused(t *testing.T) {
	config, root, _ := freshPair(t)
	out := installRefusedWith(t, root, config, "SC-15", "--accept-observe")
	if !strings.Contains(out, "does not say gate_mode: observe") {
		t.Errorf("the refusal does not say what the policy says:\n%s", out)
	}
	// a value the gate does not know is not observe either
	config, root, m := freshPair(t)
	b, _ := os.ReadFile(m.path("policy.yaml"))
	mustWrite(t, m.path("policy.yaml"), append(b, []byte("\ngate_mode: shadow\n")...), 0o644)
	installRefusedWith(t, root, config, "SC-15", "--accept-observe")
}

// T-MS-G3 (the dangerous one): an enforce policy beside a permission that lets another node read the commands.
func TestModeEnforceRefusesALeftoverReaderOfCommands(t *testing.T) {
	config, root, m := freshPair(t)
	m.writeEnclave(t, "driver", "<id>0</id>")
	mustWrite(t, m.path("sros2_keystore/enclaves/driver/permissions.p7s"), permissionsSubscribing("driver", "rt/odom_reset", "rt/cmd_vel"), 0o644)
	out := installRefusedWith(t, root, config, "SC-16")
	for _, part := range []string{"driver", "/cmd_vel", "--allow-command-reader"} {
		if !strings.Contains(out, part) {
			t.Errorf("the refusal does not say %q:\n%s", part, out)
		}
	}
	if _, err := os.Lstat(filepath.Join(root, "etc", "pail")); !os.IsNotExist(err) {
		t.Errorf("/etc/pail was made by a refused installation (%v)", err)
	}
}

// T-MS-G3b: the bridge's own permission is read too; the gate's is the one reader the chain has.
func TestModeEnforceReadsThePailEnclavesToo(t *testing.T) {
	config, root, m := freshPair(t)
	mustWrite(t, m.path("sros2_keystore/enclaves/motion_bridge/permissions.p7s"), permissionsSubscribing("motion_bridge", "rt/safe_cmd_vel", "rt/cmd_vel"), 0o644)
	out := installRefusedWith(t, root, config, "SC-16")
	if !strings.Contains(out, "motion_bridge") {
		t.Errorf("the refusal does not name the bridge's enclave:\n%s", out)
	}
	config, root, m = freshPair(t)
	mustWrite(t, m.path("sros2_keystore/enclaves/pep_gate/permissions.p7s"), permissionsSubscribing("pep_gate", "rt/cmd_vel"), 0o644)
	mustWrite(t, m.path("sros2_keystore/enclaves/motion_bridge/permissions.p7s"), permissionsSubscribing("motion_bridge", "rt/safe_cmd_vel", "rt/pail/permit"), 0o644)
	installedWith(t, root, config)
}

// T-MS-G4: a pattern that covers the command topic is a grant of it.
func TestModeEnforceReadsPatterns(t *testing.T) {
	for _, pattern := range []string{"rt/*", "rt/cmd_*", "*", "rt/cmd_ve?", "rt/[a-d]md_vel", "*cmd_vel"} {
		config, root, m := freshPair(t)
		m.writeEnclave(t, "driver", "<id>0</id>")
		mustWrite(t, m.path("sros2_keystore/enclaves/driver/permissions.p7s"), permissionsSubscribing("driver", pattern), 0o644)
		out := installRefusedWith(t, root, config, "SC-16")
		if !strings.Contains(out, "driver") {
			t.Errorf("pattern %q: the refusal does not name the enclave:\n%s", pattern, out)
		}
	}
}

// T-MS-G4b: the driver of the enforce chain reads the bridge's output, and that is no refusal. Near names are no grant.
func TestModeEnforceTakesTheChainsDriver(t *testing.T) {
	config, root, m := freshPair(t)
	m.writeEnclave(t, "driver", "<id>0</id>")
	mustWrite(t, m.path("sros2_keystore/enclaves/driver/permissions.p7s"),
		permissionsSubscribing("driver", "rt/drive_cmd_vel", "rt/cmd_vel_raw", "rt/safe_cmd_vel", "rq/cmd_vel", "rt/robot1/cmd_ve?", "rt/cmd_vel/*"), 0o644)
	installedWith(t, root, config)
}

// T-MS-G5: a reader the operator names is taken (a recorder), and only that one.
func TestModeEnforceTakesANamedCommandReader(t *testing.T) {
	config, root, m := freshPair(t)
	for _, name := range []string{"driver", "recorder"} {
		m.writeEnclave(t, name, "<id>0</id>")
		mustWrite(t, m.path("sros2_keystore/enclaves/"+name+"/permissions.p7s"), permissionsSubscribing(name, "rt/cmd_vel"), 0o644)
	}
	out := installRefusedWith(t, root, config, "SC-16", "--allow-command-reader", "recorder")
	if !strings.Contains(out, "driver") || strings.Contains(out, "enclave recorder") {
		t.Errorf("naming the recorder must leave the driver refused, and only the driver:\n%s", out)
	}
	installRefusedWith(t, root, config, "SC-16", "--allow-command-reader", "drive")
	installedWith(t, root, config, "--allow-command-reader", "recorder,driver")
}

// T-MS-G5b: in the observe arrangement the driver reads the commands itself; naming readers belongs to enforce.
func TestModeObserveTakesTheDriversCommandGrant(t *testing.T) {
	config, root, m := observePair(t)
	m.writeEnclave(t, "driver", "<id>0</id>")
	mustWrite(t, m.path("sros2_keystore/enclaves/driver/permissions.p7s"), permissionsSubscribing("driver", "rt/cmd_vel"), 0o644)
	out := installRefusedWith(t, root, config, "SC-15", "--accept-observe", "--allow-command-reader", "driver")
	if !strings.Contains(out, "--allow-command-reader") {
		t.Errorf("the refusal does not name the option:\n%s", out)
	}
	installedWith(t, root, config, "--accept-observe")
}

// T-MS-G5c: a permission document that does not read is not taken for "grants nothing".
func TestModeEnforceRefusesAPermissionItCannotRead(t *testing.T) {
	config, root, m := freshPair(t)
	m.writeEnclave(t, "driver", "<id>0</id>")
	mustWrite(t, m.path("sros2_keystore/enclaves/driver/permissions.p7s"), []byte("not a permissions document\n"), 0o644)
	out := installRefusedWith(t, root, config, "SC-16")
	if !strings.Contains(out, "driver") {
		t.Errorf("the refusal does not name the enclave:\n%s", out)
	}
	config, root, m = freshPair(t)
	m.writeEnclave(t, "driver", "<id>0</id>")
	if err := os.Remove(m.path("sros2_keystore/enclaves/driver/permissions.p7s")); err != nil {
		t.Fatal(err)
	}
	installRefusedWith(t, root, config, "SC-16")
}

// T-MS-G6: an observe robot says so first, in status and in check; an enforce robot never prints the sentence.
func TestModeStatusAndCheckSayObserveFirst(t *testing.T) {
	config, root, _ := observePair(t)
	installedWith(t, root, config, "--accept-observe")
	code, out := runSetup(t, "status", "--root", root)
	if code != exitOK || !strings.HasPrefix(firstLine(out), observeBannerStart) {
		t.Errorf("status: exit %d, first line %q", code, firstLine(out))
	}
	code, out = runSetup(t, "check", "--root", root, "--offline")
	if code != exitOK || !strings.HasPrefix(firstLine(out), observeBannerStart) {
		t.Errorf("check: exit %d, first line %q\n%s", code, firstLine(out), out)
	}
	wantVerdicts(t, out, map[string]string{"CK-1": "PASS", "CK-2": "SKIP", "CK-3": "SKIP", "CK-4": "SKIP", "CK-5": "SKIP", "CK-6": "PASS", "CK-7": "SKIP", "CK-8": "SKIP"})

	root2, _ := installed(t)
	for _, args := range [][]string{{"status", "--root", root2}, {"check", "--root", root2, "--offline"}} {
		if _, out := runSetup(t, args...); strings.Contains(out, observeBannerStart) || strings.Contains(out, "gate_mode is observe") || strings.Contains(out, "stood down") {
			t.Errorf("%v on an enforce robot speaks of observe:\n%s", args, out)
		}
	}
}

// T-MS-G7 (journal): in observe the bridge's line is the one that says it stood down.
func TestModeCheckJudgesTheBridgeByTheMode(t *testing.T) {
	config, root, m := observePair(t)
	installedWith(t, root, config, "--accept-observe")
	standDown := "PAIL_BRIDGE_STAND_DOWN gate_mode=observe policy=/etc/pail/policy.yaml — the observe arrangement has no bridge; not starting (exit 0)"
	j := goodJournals(m)
	j["pail-bridge.service"] = append(j["pail-bridge.service"], standDown)
	code, out := check(t, root, writeJournals(t, j, nil))
	if code != exitOK {
		t.Errorf("observe, the bridge stood down: exit %d\n%s", code, out)
	}
	wantVerdicts(t, out, allGood())
	if !regexp.MustCompile(`(?m)^CK-4 PASS .*stood down`).MatchString(out) {
		t.Errorf("CK-4 does not say the bridge stood down:\n%s", out)
	}
	// the bridge started as in the enforce chain: it did not read the policy as observe
	code, out = check(t, root, writeJournals(t, goodJournals(m), nil))
	if code == exitOK {
		t.Errorf("observe, a bridge that did not stand down: exit 0\n%s", out)
	}
	wantVerdicts(t, out, with(allGood(), "CK-4", "FAIL"))
	// a stand-down line of an earlier start does not count
	code, out = check(t, root, writeJournals(t, goodJournals(m), j))
	wantVerdicts(t, out, with(allGood(), "CK-4", "FAIL"))
	_ = code

	// enforce: a bridge that stood down is a failure (it reads observe where the installation says enforce)
	root2, m2 := installed(t)
	j2 := goodJournals(m2)
	j2["pail-bridge.service"] = append(j2["pail-bridge.service"], standDown)
	code, out = check(t, root2, writeJournals(t, j2, nil))
	if code == exitOK {
		t.Errorf("enforce, the bridge stood down: exit 0\n%s", out)
	}
	wantVerdicts(t, out, with(allGood(), "CK-4", "FAIL"))
}

// T-MS-G7 (services): which services must run, by the mode.
func TestModeServicesByTheMode(t *testing.T) {
	all := map[string]bool{"pail-gate.service": true, "pail-bridge.service": true, "pail-robot-agent.service": true}
	noBridge := map[string]bool{"pail-gate.service": true, "pail-bridge.service": false, "pail-robot-agent.service": true}
	noGate := map[string]bool{"pail-gate.service": false, "pail-bridge.service": false, "pail-robot-agent.service": true}
	for _, c := range []struct {
		name    string
		observe bool
		active  map[string]bool
		verdict string
		says    string
	}{
		{"enforce, all three", false, all, "PASS", "are active"},
		{"enforce, no bridge", false, noBridge, "FAIL", "pail-bridge.service"},
		{"enforce, no gate", false, noGate, "FAIL", "pail-gate.service"},
		{"observe, gate and agent", true, noBridge, "PASS", "stood down"},
		{"observe, the bridge runs", true, all, "FAIL", "pail-bridge.service is active"},
		{"observe, no gate", true, noGate, "FAIL", "pail-gate.service"},
	} {
		id, verdict, text := judgeServices(c.observe, func(unit string) bool { return c.active[unit] })
		if id != "CK-2" || verdict != c.verdict || !strings.Contains(text, c.says) {
			t.Errorf("%s: %s %s %q, want CK-2 %s with %q", c.name, id, verdict, text, c.verdict, c.says)
		}
	}
	if got := strings.Join(unitsThatRun(false), " "); got != "pail-gate.service pail-bridge.service pail-robot-agent.service" {
		t.Errorf("enforce: the start waits for %q", got)
	}
	if got := strings.Join(unitsThatRun(true), " "); got != "pail-gate.service pail-robot-agent.service" {
		t.Errorf("observe: the start waits for %q (the bridge stands down and must not be waited for)", got)
	}
}

// T-MS-G8: installing over the other mode says so, in both directions; the same mode again does not.
func TestModeChangeIsNamed(t *testing.T) {
	config, root, _ := freshPair(t)
	installedWith(t, root, config)
	base := filepath.Dir(config)
	observe := filepath.Join(base, "config-observe")
	writeConfig(t, observe, testRobot)
	b, _ := os.ReadFile(filepath.Join(observe, "policy.yaml"))
	mustWrite(t, filepath.Join(observe, "policy.yaml"), append(b, []byte("\ngate_mode: observe\n")...), 0o644)

	out := installedWith(t, root, observe, "--accept-observe")
	line(t, out, `MODE CHANGE: enforce -> observe$`)
	if at, in := strings.Index(out, "MODE CHANGE"), strings.Index(out, "installed: robot"); at < 0 || in < 0 || at > in {
		t.Errorf("the change is named before the installed line:\n%s", out)
	}
	out = installedWith(t, root, observe, "--accept-observe")
	if strings.Contains(out, "MODE CHANGE") {
		t.Errorf("the same mode again is no change:\n%s", out)
	}
	enforce := filepath.Join(base, "config-enforce")
	writeConfig(t, enforce, testRobot)
	out = installedWith(t, root, enforce)
	line(t, out, `MODE CHANGE: observe -> enforce$`)
	line(t, out, `mode: enforce$`)
}

// T-MS-G9: the bridge is told the same policy file as the gate (it stands down by what that file says).
func TestModeBridgeIsToldTheGatesPolicyFile(t *testing.T) {
	root, _ := installed(t)
	etc := filepath.Join(root, "etc", "pail")
	gate, bridge := readEnv(t, filepath.Join(etc, "gate.env")), readEnv(t, filepath.Join(etc, "bridge.env"))
	if gate["PAIL_POLICY_FILE"] == "" || bridge["PAIL_POLICY_FILE"] != gate["PAIL_POLICY_FILE"] {
		t.Errorf("bridge.env PAIL_POLICY_FILE=%q, gate.env PAIL_POLICY_FILE=%q", bridge["PAIL_POLICY_FILE"], gate["PAIL_POLICY_FILE"])
	}
}

// The usage text names the two options.
func TestModeUsageNamesTheOptions(t *testing.T) {
	_, out := runSetup(t, "install", "--help")
	for _, part := range []string{"--accept-observe", "--allow-command-reader"} {
		if !strings.Contains(out, part) {
			t.Errorf("the usage does not name %s:\n%s", part, out)
		}
	}
}

// ---- after the independent review (2026-12-26) ---------------------------------------------------------------------

// permissionsDefault is a permissions document whose grant has no subscribe rule and the given default.
func permissionsDefault(enclave, def string) []byte {
	return []byte(strings.Replace(string(permissionsP7S(enclave, "<id>0</id>")), "<default>DENY</default>", "<default>"+def+"</default>", 1))
}

// Review S1: a grant whose default is ALLOW covers the command topic although no rule names it.
func TestModeEnforceReadsTheDefaultOfAGrant(t *testing.T) {
	config, root, m := freshPair(t)
	m.writeEnclave(t, "driver", "<id>0</id>")
	mustWrite(t, m.path("sros2_keystore/enclaves/driver/permissions.p7s"), permissionsDefault("driver", "ALLOW"), 0o644)
	out := installRefusedWith(t, root, config, "SC-16")
	if !strings.Contains(out, "driver") || !strings.Contains(out, "ALLOW") {
		t.Errorf("the refusal names neither the enclave nor the default:\n%s", out)
	}
	mustWrite(t, m.path("sros2_keystore/enclaves/driver/permissions.p7s"), permissionsDefault("driver", " allow "), 0o644)
	installRefusedWith(t, root, config, "SC-16")
	mustWrite(t, m.path("sros2_keystore/enclaves/driver/permissions.p7s"), permissionsDefault("driver", "DENY"), 0o644)
	installedWith(t, root, config)
}

// Review S1: sets the translation cannot carry are taken to match (C fnmatch reads "[!]x]" and "[[:lower:]]" as sets).
func TestModeEnforceTakesSetsItCannotTranslateForAGrant(t *testing.T) {
	for _, pattern := range []string{"[!]x]t/cmd_ve[l]", "[[:lower:]]t/cmd_ve[l]", "[]r]t/cmd_vel", "rt/cmd_ve[l"} {
		config, root, m := freshPair(t)
		m.writeEnclave(t, "driver", "<id>0</id>")
		mustWrite(t, m.path("sros2_keystore/enclaves/driver/permissions.p7s"), permissionsSubscribing("driver", pattern), 0o644)
		installRefusedWith(t, root, config, "SC-16")
	}
	// ordinary sets are still read exactly
	config, root, m := freshPair(t)
	m.writeEnclave(t, "driver", "<id>0</id>")
	mustWrite(t, m.path("sros2_keystore/enclaves/driver/permissions.p7s"), permissionsSubscribing("driver", "rt/[d-f]md_vel", "rt/cmd_ve[!l]", "rt/[!c]md_vel"), 0o644)
	installedWith(t, root, config)
}

// Review S8: an enclave below a namespace folder (enclaves/tb3/driver, as ros2 security makes for /tb3/driver) is
// read as the enclave tb3/driver; the namespace folder itself is not taken for an enclave without permissions.
// (The installer takes no private key at that depth, SC-2, so the folder holds the public part only.)
func TestModeEnforceReadsNestedEnclaves(t *testing.T) {
	nested := func(m *material, name string) {
		m.writeEnclave(t, name, "<id>0</id>")
		if err := os.Remove(m.path("sros2_keystore/enclaves/" + name + "/key.pem")); err != nil {
			t.Fatal(err)
		}
	}
	config, root, m := freshPair(t)
	nested(m, "tb3/recorder")
	installedWith(t, root, config)

	config, root, m = freshPair(t)
	nested(m, "tb3/driver")
	mustWrite(t, m.path("sros2_keystore/enclaves/tb3/driver/permissions.p7s"), permissionsSubscribing("driver", "rt/cmd_vel"), 0o644)
	out := installRefusedWith(t, root, config, "SC-16")
	if !strings.Contains(out, "enclave tb3/driver") {
		t.Errorf("the refusal does not name the nested enclave:\n%s", out)
	}
	if code, out := install(t, root, config, "--no-start", "--allow-command-reader", "../driver"); code != exitUsage {
		t.Errorf("a name that leaves the folder: exit %d, want %d\n%s", code, exitUsage, out)
	}
	installedWith(t, root, config, "--allow-command-reader", "tb3/driver")
}

// Review S5: the readers the operator allowed are printed at installation and shown by status afterwards.
func TestModeAllowedReadersLeaveATrace(t *testing.T) {
	config, root, m := freshPair(t)
	for _, name := range []string{"driver", "recorder"} {
		m.writeEnclave(t, name, "<id>0</id>")
		mustWrite(t, m.path("sros2_keystore/enclaves/"+name+"/permissions.p7s"), permissionsSubscribing(name, "rt/cmd_vel"), 0o644)
	}
	out := installedWith(t, root, config, "--allow-command-reader", "recorder, driver")
	line(t, out, `command readers allowed besides the gate: recorder, driver \(they receive the commands unfiltered\)$`)
	_, out = runSetup(t, "status", "--root", root)
	line(t, out, `command readers allowed besides the gate: recorder, driver \(they receive the commands unfiltered\)$`)
	// the note is a comment: no program is handed a variable for it
	gate := readEnv(t, filepath.Join(root, "etc", "pail", "gate.env"))
	for k := range gate {
		if strings.Contains(strings.ToLower(k), "reader") {
			t.Errorf("gate.env carries a variable for the readers: %s", k)
		}
	}
	// installing again without the option removes the trace (and is refused while the grants are there)
	root2, _ := installed(t)
	if _, out := runSetup(t, "status", "--root", root2); strings.Contains(out, "command readers") {
		t.Errorf("status names command readers although none was allowed:\n%s", out)
	}
}

// Review (two readers of one file): a policy two YAML readers can read differently is refused.
func TestModePolicyTwoReadersCouldReadDifferentlyIsRefused(t *testing.T) {
	for name, tail := range map[string]string{
		"a second document": "\n---\ngate_mode: observe\n",
		"U+0085":            "\n# note\u0085gate_mode: observe\n",
		"U+2028":            "\n# note\u2028gate_mode: observe\n",
		"a bare CR":         "\n# note\rgate_mode: observe\n",
	} {
		config, root, m := freshPair(t)
		b, _ := os.ReadFile(m.path("policy.yaml"))
		mustWrite(t, m.path("policy.yaml"), append(b, []byte(tail)...), 0o644)
		code, out := install(t, root, config, "--no-start")
		if code != exitRefused {
			t.Errorf("%s: exit %d, want %d\n%s", name, code, exitRefused, out)
		}
		// whichever check speaks first, the file is not installed; SC-15 names the cause when the file parses
		if !strings.Contains(out, refusedPrefix+"SC-15") && !strings.Contains(out, refusedPrefix+"SC-9") {
			t.Errorf("%s: refused by neither SC-15 nor SC-9:\n%s", name, out)
		}
	}
	// Windows line ends are ordinary
	config, root, m := freshPair(t)
	b, _ := os.ReadFile(m.path("policy.yaml"))
	mustWrite(t, m.path("policy.yaml"), []byte(strings.ReplaceAll(string(b), "\n", "\r\n")), 0o644)
	installedWith(t, root, config)
}

// Review S2 and the note on two readers: check compares the installed file with what the gate itself said in this
// start, and on an enforce robot reads how many programs subscribe the command topic.
func TestModeCheckReadsTheGatesOwnWord(t *testing.T) {
	root, m := installed(t)
	io := func(n string) string {
		return "[INFO] [9.0] [pep_gate_node]: PAIL_GATE_IO serving=1 cmd_publishers=1 evidence_publishers=1 safety_publishers=1 safe_subscribers=1 permit_subscribers=1 evidence_seen=1 safety_seen=1 cmd_subscribers=" + n
	}
	said := func(mode string) string {
		return "[INFO] [0.5] [pep_gate_node]: gate_mode=" + mode + " (policy=/etc/pail/policy.yaml)"
	}
	with3 := func(lines ...string) string {
		j := goodJournals(m)
		j["pail-gate.service"] = append(j["pail-gate.service"], lines...)
		return writeJournals(t, j, nil)
	}
	// the gate alone reads the commands
	code, out := check(t, root, with3(said("enforce"), io("2"), io("1")))
	if code != exitOK {
		t.Errorf("one subscriber: exit %d\n%s", code, out)
	}
	wantVerdicts(t, out, allGood())
	// a second program reads them: the latest line counts
	code, out = check(t, root, with3(said("enforce"), io("1"), io("2")))
	if code == exitOK || !regexp.MustCompile(`(?m)^CK-3 FAIL 2 programs subscribe /cmd_vel`).MatchString(out) {
		t.Errorf("two subscribers: exit %d\n%s", code, out)
	}
	wantVerdicts(t, out, with(allGood(), "CK-3", "FAIL"))
	// the gate started as observe although the file says enforce
	code, out = check(t, root, with3(said("observe"), io("1")))
	if code == exitOK || !regexp.MustCompile(`(?m)^CK-3 FAIL the gate started with gate_mode=observe but /etc/pail/policy.yaml now says enforce`).MatchString(out) {
		t.Errorf("the gate says observe: exit %d\n%s", code, out)
	}
	// an older gate says neither: as before
	code, out = check(t, root, with3())
	wantVerdicts(t, out, allGood())
	if code != exitOK {
		t.Errorf("no word of the gate: exit %d\n%s", code, out)
	}

	// readers the operator allowed: the count is shown, not failed
	config, root2, m2 := freshPair(t)
	m2.writeEnclave(t, "recorder", "<id>0</id>")
	mustWrite(t, m2.path("sros2_keystore/enclaves/recorder/permissions.p7s"), permissionsSubscribing("recorder", "rt/cmd_vel"), 0o644)
	installedWith(t, root2, config, "--allow-command-reader", "recorder")
	j := goodJournals(m2)
	j["pail-gate.service"] = append(j["pail-gate.service"], said("enforce"), io("2"))
	code, out = check(t, root2, writeJournals(t, j, nil))
	if code != exitOK || !regexp.MustCompile(`(?m)^CK-3 PASS .*2 programs subscribe /cmd_vel; allowed at installation besides the gate: recorder`).MatchString(out) {
		t.Errorf("an allowed reader: exit %d\n%s", code, out)
	}

	// an observe robot: its base reads the commands, the count is not judged; a gate that says enforce is
	config3, root3, m3 := observePair(t)
	installedWith(t, root3, config3, "--accept-observe")
	stood := "PAIL_BRIDGE_STAND_DOWN gate_mode=observe policy=/etc/pail/policy.yaml — the observe arrangement has no bridge; not starting (exit 0)"
	j3 := goodJournals(m3)
	j3["pail-bridge.service"] = append(j3["pail-bridge.service"], stood)
	j3["pail-gate.service"] = append(j3["pail-gate.service"], said("observe"), io("2"))
	code, out = check(t, root3, writeJournals(t, j3, nil))
	if code != exitOK {
		t.Errorf("observe, two subscribers: exit %d\n%s", code, out)
	}
	j3["pail-gate.service"] = append(j3["pail-gate.service"], said("enforce"))
	code, out = check(t, root3, writeJournals(t, j3, nil))
	if code == exitOK || !regexp.MustCompile(`(?m)^CK-3 FAIL the gate started with gate_mode=enforce but /etc/pail/policy.yaml now says observe`).MatchString(out) {
		t.Errorf("observe file, the gate says enforce: exit %d\n%s", code, out)
	}
}
