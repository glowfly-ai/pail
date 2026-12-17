// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import "os/exec"

// clockWaitUnits are the units that make the start wait for the first time synchronisation, one per time service:
// systemd-timesyncd and chrony.
var clockWaitUnits = []string{"systemd-time-wait-sync.service", "chrony-wait.service"}

// unitEnabled answers whether systemd has a unit enabled. Tests replace it.
var unitEnabled = func(unit string) bool {
	return exec.Command("systemctl", "is-enabled", "--quiet", unit).Run() == nil
}

// clockCheck is the line CK-8: whether a unit makes pail.target wait for the clock. A board without a battery-backed
// clock starts with the clock in the past, and the gate refuses a clock behind its floor; neither unit enabled is a
// warning, never a failure. Under --root no unit is queried.
func clockCheck(s *system) (verdict, text string) {
	if s.root != "" {
		return "SKIP", "units not queried (--root)"
	}
	for _, u := range clockWaitUnits {
		if unitEnabled(u) {
			return "PASS", u + " is enabled"
		}
	}
	return "WARN", "neither systemd-time-wait-sync.service nor chrony-wait.service is enabled: the gate may start before the clock is set"
}
