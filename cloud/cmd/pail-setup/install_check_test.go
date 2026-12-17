// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// install ends with `check` (step 8). The rollback stays with the step-8 start check; a FAIL line
// of `check` afterwards does not roll back: install ends with its own exit code 2, names the failed lines and says
// the previous configuration is already removed. Under the hidden --root, check runs only with --test-journal.

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

const exitCheckFailedWant = 2

func TestInstallRunsCheckAtTheEnd(t *testing.T) {
	config, root, m := freshPair(t)
	code, out := install(t, root, config, "--test-journal", writeJournals(t, goodJournals(m), nil))
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if !regexp.MustCompile(`(?m)^CK-1 PASS`).MatchString(out) || !regexp.MustCompile(`(?m)^CHECK: `).MatchString(out) {
		t.Errorf("install did not show the check:\n%s", out)
	}
}

func TestInstallCheckFailureDoesNotRollBack(t *testing.T) {
	config, root, m := freshPair(t)
	j := goodJournals(m)
	j["pail-robot-agent.service"] = j["pail-robot-agent.service"][:1] // the agent has not reached the Issuer
	code, out := install(t, root, config, "--test-journal", writeJournals(t, j, nil))
	if code != exitCheckFailedWant {
		t.Errorf("exit %d, want %d\n%s", code, exitCheckFailedWant, out)
	}
	if !strings.Contains(out, "installed and started, but check found problems: CK-5") {
		t.Errorf("the failed lines are not named:\n%s", out)
	}
	if !strings.Contains(out, "previous configuration was already removed") {
		t.Errorf("the output does not say the previous configuration is gone:\n%s", out)
	}
	if strings.Contains(out, "old configuration is back") {
		t.Errorf("install rolled back on a check failure:\n%s", out)
	}
	for _, abs := range []string{"/etc/pail/gate.env", "/var/lib/pail/keyring/" + bundleFile} {
		if _, err := os.Lstat(under(root, abs)); err != nil {
			t.Errorf("%s is not in place: %v", abs, err)
		}
	}
	if _, err := os.Lstat(under(root, "/etc/pail.staging")); err == nil {
		t.Errorf("/etc/pail.staging is left")
	}
}

func TestInstallNoStartRunsNoCheck(t *testing.T) {
	config, root, m := freshPair(t)
	code, out := install(t, root, config, "--no-start", "--test-journal", writeJournals(t, goodJournals(m), nil))
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if strings.Contains(out, "CK-1") {
		t.Errorf("--no-start ran the check:\n%s", out)
	}
}

func TestInstallTestJournalNeedsRoot(t *testing.T) {
	config, _, _ := freshPair(t)
	code, out := runSetup(t, "install", "--config", config, "--issuer", testIssuer, "--test-journal", t.TempDir())
	if code != exitUsageC || !strings.Contains(out, "--test-journal") {
		t.Errorf("exit %d, want %d naming --test-journal\n%s", code, exitUsageC, out)
	}
}
