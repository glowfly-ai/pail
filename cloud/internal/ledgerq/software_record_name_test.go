// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package ledgerq

import (
	"testing"

	"github.com/glowfly/pail/services/internal/blackbox"
)

// 1.1.9 supplement S1: the ledger index names record 62 like the other kinds.
func TestRecordNameSoftwareInventory(t *testing.T) {
	if got := recordName(blackbox.RecordSoftwareInventory); got != "SOFTWARE_INVENTORY" {
		t.Fatalf("RecordSoftwareInventory -> %q", got)
	}
}
