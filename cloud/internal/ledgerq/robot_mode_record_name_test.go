// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package ledgerq

import (
	"testing"

	"github.com/glowfly/pail/services/internal/blackbox"
)

// 0.2.11: the ledger index names record 65 ROBOT_MODE. The operator view looks for that name when it reads
// which robots are registered as observing; a record that kept the TYPE_65 fallback would be read by nobody.
// (Test T-TM-66.)
func TestTM66_TheLedgerNamesTheRobotModeRecord(t *testing.T) {
	if got := recordName(blackbox.RecordRobotMode); got != "ROBOT_MODE" {
		t.Fatalf("RecordRobotMode -> %q, want ROBOT_MODE", got)
	}
}
