// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// Record type 62 SOFTWARE_INVENTORY: what a robot agent observed of the
// software on the machine.
package blackbox

import "testing"

func TestSI01_SoftwareInventoryIsType62(t *testing.T) {
	if RecordSoftwareInventory != 62 {
		t.Fatalf("RecordSoftwareInventory = %d, the design fixes 62", RecordSoftwareInventory)
	}
}

// PAIL records a change it saw; it does not say whether the change was
// authorized (function HLD v4 V-7), so the record counts on neither side.
func TestSI02_ClassTakesNoSide(t *testing.T) {
	c, ok := ClassOf(RecordSoftwareInventory)
	if !ok || c.Kind != "SOFTWARE_INVENTORY" || c.Class != "system" {
		t.Fatalf("type 62 row: %+v ok=%v", c, ok)
	}
	if !contains(c.Note, "does not say whether") {
		t.Fatalf("type 62 note %q must say that authorization is not judged", c.Note)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
