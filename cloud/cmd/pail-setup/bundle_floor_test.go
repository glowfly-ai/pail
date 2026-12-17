// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// `bundle` and the version floor on its own: the gate raised the floor above the bundle in place (it accepted a
// newer bundle that was later replaced), so only the floor check can refuse a bundle that is newer than the one in
// place but below the floor.

import (
	"os"
	"strings"
	"testing"
)

func TestBundleBelowARaisedFloorIsRefused(t *testing.T) {
	root, m := installed(t) // bundle version 5 in place, floor 5
	if err := os.WriteFile(keyringAt(root, stateFile), []byte("{\"last_version\":8}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	file := specBytes(t, m, m.defaultBundle(6))
	before := snapshot(t, root)
	code, out := bundleCmd(t, root, file)
	if code != exitRefuseC || !strings.Contains(out, refusedLine+"SC-11") {
		t.Errorf("exit %d, want %d with SC-11\n%s", code, exitRefuseC, out)
	}
	if !strings.Contains(out, "floor 8") {
		t.Errorf("the refusal does not name the floor:\n%s", out)
	}
	if same, diff := sameRows(before, snapshot(t, root)); !same {
		t.Errorf("the installation root changed:\n%s", diff)
	}
}
