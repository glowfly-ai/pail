// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

//go:build linux || darwin

package main

import (
	"fmt"
	"os"
	"syscall"
	"testing"
)

// ownerOf is "<uid>:<gid>" of a file, the form pail-setup records for an owner it gives back.
func ownerOf(t *testing.T, fi os.FileInfo) string {
	t.Helper()
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("no owner in the file information")
	}
	return fmt.Sprintf("%d:%d", st.Uid, st.Gid)
}
