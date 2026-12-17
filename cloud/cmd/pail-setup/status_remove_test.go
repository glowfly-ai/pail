// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// `pail-setup status` and `pail-setup remove --yes`.
//
// status: the version, profile, robot name and remaining periods are what is placed; the reports left in the agent's
// queue are counted the way the agent counts them (records from the persisted head).
// remove: shows status first, stops the services in the stop order, disables pail.target, deletes /etc/pail and
// /var/lib/pail; a staging place left by an earlier install is kept and named; install works again afterwards.

import (
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

const testVersion = "0.2.10-0jammy"

func withBuildInfo(t *testing.T, root string) {
	t.Helper()
	mustWrite(t, under(root, "/usr/share/pail/build_info.env"), []byte("PAIL_BUILD_VERSION="+testVersion+"\nPAIL_BUILD_GIT_SHA=abc\n"), 0o644)
}

// writeQueue writes the agent's report log with n records and the persisted head after the first `done` of them.
func writeQueue(t *testing.T, root string, n, done int) {
	t.Helper()
	var log []byte
	head := 0
	for i := 0; i < n; i++ {
		body := []byte("report-" + strconv.Itoa(i))
		var hdr, crc [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(body)))
		binary.BigEndian.PutUint32(crc[:], crc32.ChecksumIEEE(body))
		if i == done {
			head = len(log)
		}
		log = append(append(append(log, hdr[:]...), body...), crc[:]...)
	}
	dir := under(root, "/var/lib/pail/agent/report_queue")
	mustWrite(t, filepath.Join(dir, "queue.log"), log, 0o600)
	mustWrite(t, filepath.Join(dir, "queue.head"), []byte(strconv.Itoa(head)+"\n"), 0o600)
}

func line(t *testing.T, out, re string) {
	t.Helper()
	if !regexp.MustCompile(`(?m)^` + re).MatchString(out) {
		t.Errorf("no line matching %q in:\n%s", re, out)
	}
}

func stamp(tm time.Time) string {
	return regexp.QuoteMeta(tm.UTC().Truncate(time.Second).Format(time.RFC3339))
}

func TestStatusShowsWhatIsPlaced(t *testing.T) {
	root, m := installed(t)
	withBuildInfo(t, root)
	writeQueue(t, root, 3, 1)
	code, out := runSetup(t, "status", "--root", root)
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	line(t, out, `version: `+regexp.QuoteMeta(testVersion)+`$`)
	line(t, out, `profile: production$`)
	line(t, out, `robot: `+regexp.QuoteMeta(testRobot)+`$`)
	line(t, out, `client certificate: expires `+stamp(m.now.Add(30*24*time.Hour))+` \(`)
	line(t, out, `server certificate: expires `+stamp(m.now.Add(30*24*time.Hour))+` \(`)
	line(t, out, `keyring bundle: version 5, expires `+stamp(time.Unix(m.now.Add(7*time.Hour).Unix(), 0))+` \(`)
	line(t, out, `report queue: 2 reports$`)
	if strings.Contains(out, "pail-setup[root]: chown") {
		t.Errorf("status changed an owner:\n%s", out)
	}
}

func TestStatusOfTheDevelopmentProfileAndOfNothing(t *testing.T) {
	root, _ := devRoot(t)
	code, out := runSetup(t, "status", "--root", root)
	if code != exitOK {
		t.Fatalf("nothing installed: exit %d\n%s", code, out)
	}
	line(t, out, `profile: not installed$`)
	if code, out := runSetup(t, "dev", "--root", root); code != exitOK {
		t.Fatalf("dev: exit %d\n%s", code, out)
	}
	code, out = runSetup(t, "status", "--root", root)
	if code != exitOK {
		t.Fatalf("dev: exit %d\n%s", code, out)
	}
	line(t, out, `profile: dev$`)
}

func systemctlRecords(out string) []string {
	var recs []string
	for _, m := range rootRecord.FindAllStringSubmatch(out, -1) {
		if m[1] == "systemctl" {
			recs = append(recs, m[2])
		}
	}
	return recs
}

func TestRemoveDeletesTheInstallation(t *testing.T) {
	root, _ := installed(t)
	writeQueue(t, root, 1, 0)
	mustWrite(t, under(root, "/etc/pail.staging/half"), []byte("x\n"), 0o600)
	code, out := runSetup(t, "remove", "--root", root, "--yes")
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, abs := range []string{"/etc/pail", "/var/lib/pail"} {
		if _, err := os.Lstat(under(root, abs)); err == nil {
			t.Errorf("%s is still there", abs)
		}
	}
	if _, err := os.Lstat(under(root, "/etc/pail.staging/half")); err != nil {
		t.Errorf("the staging place of an earlier install was deleted: %v", err)
	}
	if !strings.Contains(out, "/etc/pail.staging") {
		t.Errorf("the kept staging place is not named:\n%s", out)
	}
	want := []string{"stop pail-gate.service", "stop pail-bridge.service", "stop pail-robot-agent.service", "disable pail.target"}
	if got := systemctlRecords(out); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("systemctl records %q, want %q", got, want)
	}
	// status comes first
	if i, j := strings.Index(out, "robot: "+testRobot), strings.Index(out, "pail-setup[root]: systemctl"); i < 0 || j < 0 || i > j {
		t.Errorf("status is not shown before the services are stopped:\n%s", out)
	}
	os.RemoveAll(under(root, "/etc/pail.staging"))
	config, _, _ := freshPair(t)
	if code, out := install(t, root, config, "--no-start"); code != exitOK {
		t.Errorf("install after remove: exit %d\n%s", code, out)
	}
}

func TestRemoveTheDevelopmentProfile(t *testing.T) {
	root, _ := devRoot(t)
	if code, out := runSetup(t, "dev", "--root", root); code != exitOK {
		t.Fatalf("dev: exit %d\n%s", code, out)
	}
	if code, out := runSetup(t, "remove", "--root", root, "--yes"); code != exitOK {
		t.Fatalf("remove: exit %d\n%s", code, out)
	}
	if _, err := os.Lstat(under(root, "/etc/pail")); err == nil {
		t.Errorf("/etc/pail is still there")
	}
	config, _, _ := freshPair(t)
	if code, out := install(t, root, config, "--no-start"); code != exitOK {
		t.Errorf("install after removing the development profile: exit %d\n%s", code, out)
	}
}

func TestRemoveNeedsYes(t *testing.T) {
	root, _ := installed(t)
	before := snapshot(t, root)
	code, out := runSetup(t, "remove", "--root", root)
	if code != exitUsageC || !strings.Contains(out, "pail-setup remove: ") || !strings.Contains(out, "--yes") {
		t.Errorf("exit %d, want %d and a message naming --yes\n%s", code, exitUsageC, out)
	}
	if len(systemctlRecords(out)) != 0 {
		t.Errorf("services were touched without --yes:\n%s", out)
	}
	if same, diff := sameRows(before, snapshot(t, root)); !same {
		t.Errorf("the root changed:\n%s", diff)
	}
	if code, out := runSetup(t, "remove", "--root", "/", "--yes"); code != exitUsageC || !strings.Contains(out, "pail-setup remove: --root") {
		t.Errorf("remove --root /: exit %d\n%s", code, out)
	}
	if code, out := runSetup(t, "status", "--root", "/"); code != exitUsageC || !strings.Contains(out, "pail-setup status: --root") {
		t.Errorf("status --root /: exit %d\n%s", code, out)
	}
}
