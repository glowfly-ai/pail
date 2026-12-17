// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import (
	"os"
	"strings"
	"testing"
)

// `dev` refuses an /etc/pail that holds anything it does not write, also without an environment file (for example the
// keys of an installation whose environment files are gone): the profile check alone does not see that case.
func TestDevRefusesAnyOtherFileInEtcPail(t *testing.T) {
	root, _ := devRoot(t)
	mustWrite(t, under(root, "/etc/pail/keys/root_pub.b64"), []byte("AAAA\n"), 0o640)
	before := snapshot(t, root)
	code, out := runSetup(t, "dev", "--root", root)
	if code != exitRefuseC || !strings.Contains(out, refusedLine+"SC-12") {
		t.Errorf("exit %d, want %d with SC-12\n%s", code, exitRefuseC, out)
	}
	if same, diff := sameRows(before, snapshot(t, root)); !same {
		t.Errorf("the root changed:\n%s", diff)
	}
	if _, err := os.Lstat(under(root, "/etc/pail/gate.env")); err == nil {
		t.Errorf("gate.env was written")
	}
}

// Only the files dev writes, but a production gate environment: refused by the profile check.
func TestDevRefusesAProductionEnvironmentFile(t *testing.T) {
	root, _ := devRoot(t)
	mustWrite(t, under(root, "/etc/pail/gate.env"), []byte("PAIL_PROFILE=production\n"), 0o640)
	before := snapshot(t, root)
	code, out := runSetup(t, "dev", "--root", root)
	if code != exitRefuseC || !strings.Contains(out, refusedLine+"SC-12") {
		t.Errorf("exit %d, want %d with SC-12\n%s", code, exitRefuseC, out)
	}
	if same, diff := sameRows(before, snapshot(t, root)); !same {
		t.Errorf("the root changed:\n%s", diff)
	}
}
