// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// More cases of `install`: a staging place left by an earlier run that did not finish.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A staging place left by an earlier run may hold the last configuration that worked (a run killed between the exchange
// and the end of the start). It is not deleted: the run stops with exit 1 before anything changes, names the folder, and
// gives the commands to restore it and to discard it.
func TestReview4LeftoverStagingIsKeptAndNamed(t *testing.T) {
	config, root, m := freshPair(t)
	preinstall(t, root, testRobot, 5)
	m.writeBundle(t, m.defaultBundle(6))
	left := filepath.Join(root, "etc", "pail.staging")
	mustWrite(t, filepath.Join(left, "gate.env"), []byte("PAIL_ROBOT_ID=earlier\n"), 0o600)
	if err := os.Chmod(left, 0o700); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, root)
	code, out := install(t, root, config)
	if code != exitOther {
		t.Errorf("exit %d, want %d\n%s", code, exitOther, out)
	}
	if same, diff := sameRows(before, snapshot(t, root)); !same {
		t.Errorf("the run changed the installation root:\n%s", diff)
	}
	if rootRecord.MatchString(out) {
		t.Errorf("the run recorded a change although it stopped first:\n%s", out)
	}
	if strings.Contains(out, refusedLine) {
		t.Errorf("a leftover is a state problem, not a refused configuration (78):\n%s", out)
	}
	for _, want := range []*regexp.Regexp{
		regexp.MustCompile(`(?m)^pail-setup install: an earlier run did not finish: \S*/etc/pail\.staging `),
		regexp.MustCompile(`(?m)restore: systemctl stop pail-gate\.service pail-bridge\.service pail-robot-agent\.service && mv \S*/etc/pail \S*/etc/pail\.failed && mv \S*/etc/pail\.staging \S*/etc/pail && systemctl start pail\.target`),
		regexp.MustCompile(`(?m)discard: rm -rf \S*/etc/pail\.staging`),
	} {
		if !want.MatchString(out) {
			t.Errorf("the message does not match %s:\n%s", want, out)
		}
	}
}

// Without a leftover the run goes on as before (the guard above only looks at an existing staging place).
func TestReview4NoLeftoverInstallsAsBefore(t *testing.T) {
	config, root, m := freshPair(t)
	preinstall(t, root, testRobot, 5)
	m.writeBundle(t, m.defaultBundle(6))
	if code, out := install(t, root, config); code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if _, err := os.Lstat(filepath.Join(root, "etc", "pail.staging")); !os.IsNotExist(err) {
		t.Errorf("a staging place is left after a successful run: %v", err)
	}
}
