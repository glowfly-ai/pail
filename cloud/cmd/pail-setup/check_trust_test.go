// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import "testing"

// The gate prints its trust line also when loading failed; a reason on the line fails CK-3 even with keys left over.
func TestCheckTrustLineWithAReasonFails(t *testing.T) {
	root, m := installed(t)
	j := goodJournals(m)
	j["pail-gate.service"][3] = "[INFO] [1.0] [pep_gate]: PAIL_GATE_TRUST loaded mode=bundle bundle_version=5 expires_at_unix=0 keys=2 revoked=0 reason=bundle_signature"
	code, out := check(t, root, writeJournals(t, j, nil))
	if code != exitFailure {
		t.Errorf("exit %d, want %d", code, exitFailure)
	}
	wantVerdicts(t, out, with(allGood(), "CK-3", "FAIL"))
}
