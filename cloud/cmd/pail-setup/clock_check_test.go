// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// The clock line CK-8. `check` and `install`, also `install --no-start`, say whether a unit makes the start wait for
// the first time synchronisation: systemd-time-wait-sync.service (systemd-timesyncd) or chrony-wait.service (chrony).
// One of them enabled passes; neither is a warning, never a failure. Under --root no unit is queried.

import (
	"strings"
	"testing"
)

func withEnabledUnits(t *testing.T, enabled ...string) {
	t.Helper()
	set := map[string]bool{}
	for _, u := range enabled {
		set[u] = true
	}
	old := unitEnabled
	unitEnabled = func(unit string) bool { return set[unit] }
	t.Cleanup(func() { unitEnabled = old })
}

func TestClockCheckPassesWithTimesyncdWait(t *testing.T) {
	withEnabledUnits(t, "systemd-time-wait-sync.service")
	v, text := clockCheck(&system{})
	if v != "PASS" || !strings.Contains(text, "systemd-time-wait-sync.service") {
		t.Fatalf("got %s %q, want PASS naming systemd-time-wait-sync.service", v, text)
	}
}

func TestClockCheckPassesWithChronyWait(t *testing.T) {
	withEnabledUnits(t, "chrony-wait.service")
	v, text := clockCheck(&system{})
	if v != "PASS" || !strings.Contains(text, "chrony-wait.service") {
		t.Fatalf("got %s %q, want PASS naming chrony-wait.service", v, text)
	}
}

func TestClockCheckWarnsWhenNeitherWaits(t *testing.T) {
	withEnabledUnits(t)
	v, text := clockCheck(&system{})
	if v != "WARN" {
		t.Fatalf("got %s %q, want WARN", v, text)
	}
	for _, want := range []string{"systemd-time-wait-sync.service", "chrony-wait.service", "the gate may start before the clock is set"} {
		if !strings.Contains(text, want) {
			t.Errorf("warning %q does not say %q", text, want)
		}
	}
}

func TestClockCheckUnderRootQueriesNoUnit(t *testing.T) {
	asked := false
	old := unitEnabled
	unitEnabled = func(string) bool { asked = true; return true }
	t.Cleanup(func() { unitEnabled = old })
	v, _ := clockCheck(&system{root: t.TempDir()})
	if v != "SKIP" || asked {
		t.Fatalf("under --root: verdict %s, unit queried %v; want SKIP without a query", v, asked)
	}
}

func TestInstallNoStartPrintsTheClockLine(t *testing.T) {
	config, root, _ := freshPair(t)
	code, out := install(t, root, config, "--no-start")
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	found := false
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "CK-8 ") {
			found = true
		}
	}
	if !found {
		t.Errorf("install --no-start printed no CK-8 line:\n%s", out)
	}
	if strings.Contains(out, "CK-1") {
		t.Errorf("install --no-start ran the whole check:\n%s", out)
	}
}
