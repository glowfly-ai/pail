// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-UR-EX (0.2.11; approved 2026-12-28): the warning says "at least N" dropped reports. The help names the cases in
// which N can be more than were lost, and the case in which it is less, as spec/CORE_COMM.md states them.

import (
	"bytes"
	"strings"
	"testing"
)

func TestUREX_HelpNamesWhenTheDroppedNumberIsOff(t *testing.T) {
	var b bytes.Buffer
	usage(&b)
	text := strings.Join(strings.Fields(b.String()), " ")
	for _, w := range []string{"-dir", "-json", "dropped at least N",
		"more than were lost", "at most one for each lost answer", "an agent before 0.2.11", "the first start on a folder of such an agent",
		"fewer than were lost", "cannot be read", "clock"} {
		if !strings.Contains(text, w) {
			t.Errorf("the help does not say %q:\n%s", w, b.String())
		}
	}
}
