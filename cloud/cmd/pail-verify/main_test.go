// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
package main

import "testing"

func TestCLI(t *testing.T) {
	if run(nil) != 2 || run([]string{"seal", "missing", "--service-keys", "missing"}) != 2 {
		t.Fatal("usage")
	}
}
