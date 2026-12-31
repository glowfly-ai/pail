// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

//go:build linux

package main

import (
	"runtime"

	"golang.org/x/sys/unix"
)

// swLowPriority locks the calling goroutine to its thread and lowers that thread to nice 19 and the idle I/O
// class. It never unlocks: when the goroutine ends, Go ends the thread instead of reusing it elsewhere.
func swLowPriority() error {
	runtime.LockOSThread()
	tid := unix.Gettid()
	if err := unix.Setpriority(unix.PRIO_PROCESS, tid, 19); err != nil {
		return err
	}
	const ioprioWhoProcess, ioprioClassIdle, ioprioClassShift = 1, 3, 13
	if _, _, e := unix.Syscall(unix.SYS_IOPRIO_SET, ioprioWhoProcess, uintptr(tid), ioprioClassIdle<<ioprioClassShift); e != 0 {
		return e
	}
	return nil
}
