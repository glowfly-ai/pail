// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package identity

import (
	"strings"
	"testing"
)

func TestKM2Profile(t *testing.T) {
	for _, v := range []string{"dual", "ed25519", "typo"} {
		_, e := Parse([]byte("version: 2\nrobots:\n - robot_id: a\n   role: robot\n   fingerprints: [" + strings.Repeat("a", 64) + "]\n   signature_profile: " + v))
		if (e == nil) != (v != "typo") {
			t.Error(v, e)
		}
	}
}
