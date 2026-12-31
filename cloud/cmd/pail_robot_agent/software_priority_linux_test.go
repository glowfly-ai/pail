// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

//go:build linux

// 1.1.9 supplement slice S6d load on Linux (function LLD v3 §3.2 R-B13, §6): the measuring goroutine runs on
// its own thread at nice 19 and I/O class idle; other threads keep their priority.
package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func threadNice(t *testing.T, tid int) int {
	t.Helper()
	b, err := os.ReadFile("/proc/self/task/" + strconv.Itoa(tid) + "/stat")
	if err != nil {
		return -100
	}
	f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+2:]))
	n, _ := strconv.Atoi(f[16]) // field 19 of stat; 3 before the fields slice
	return n
}

func TestSWLinux_LowPriorityThread(t *testing.T) {
	type res struct {
		tid, ioprio int
		err         error
	}
	ch := make(chan res)
	stop := make(chan struct{})
	go func() {
		err := swLowPriority()
		tid := unix.Gettid()
		io, _, _ := unix.Syscall(unix.SYS_IOPRIO_GET, 1, uintptr(tid), 0)
		ch <- res{tid, int(io), err}
		<-stop
	}()
	r := <-ch
	defer close(stop)
	if r.err != nil {
		t.Fatal(r.err)
	}
	if n := threadNice(t, r.tid); n != 19 {
		t.Fatalf("thread nice %d, want 19", n)
	}
	if r.ioprio>>13 != 3 {
		t.Fatalf("thread I/O class %d, want 3 (idle)", r.ioprio>>13)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if n := threadNice(t, unix.Gettid()); n != 0 {
		t.Fatalf("another thread got nice %d", n)
	}
}

// The run loop measures on such a thread.
// ended: the loop is over. Go parks the process's main thread for good instead of ending it, so when the loop ran there
// that thread keeps its low priority and runs nothing else.
func niceThreads(t *testing.T, ended bool) int {
	n := 0
	tasks, _ := filepath.Glob("/proc/self/task/*")
	for _, p := range tasks {
		tid, _ := strconv.Atoi(filepath.Base(p))
		if threadNice(t, tid) == 19 && !(ended && tid == os.Getpid()) {
			n++
		}
	}
	return n
}

func TestSWLinux_RunLoopIsLowPriority(t *testing.T) {
	swWaitFor(t, "no low-priority thread left from other tests", func() bool { return niceThreads(t, true) == 0 })
	f := newSWFx(t)
	ctx, cancel := context.WithCancel(context.Background())
	r := startSoftwareInventory(ctx, swRunConfig{RobotID: "robot-01", ManifestPath: f.manifest, ReadbackDir: f.bin,
		StateDir: t.TempDir(), DrainEvery: 20 * time.Millisecond, IntervalOverride: time.Hour, Client: &fakeSWIssuer{}})
	defer func() { cancel(); r.Wait() }()
	swWaitFor(t, "a thread at nice 19", func() bool { return niceThreads(t, false) >= 1 })
	cancel()
	r.Wait()
	swWaitFor(t, "the thread to end with the loop", func() bool { return niceThreads(t, true) == 0 })
}
