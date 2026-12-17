// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

//go:build darwin

package main

import "golang.org/x/sys/unix"

// exchange swaps two paths in one step (renameatx_np with RENAME_SWAP). Used by the tests under --root on macOS; the
// packages run the Linux version.
func exchange(a, b string) error {
	return unix.RenameatxNp(unix.AT_FDCWD, a, unix.AT_FDCWD, b, unix.RENAME_SWAP)
}
