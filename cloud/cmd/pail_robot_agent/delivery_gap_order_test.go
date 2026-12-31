// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-U17h (0.2.11 delivery queues, design revision 9, section 3.4 item 1): the summary that counts a dropped report is
// saved before the head moves past it. The first save of the summary is held (its temporary file is a pipe nobody reads
// yet), and the folder is copied as it lies then. U19 cannot see this order: the report being pushed at the kill hides a loss of one.

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestDQU17h_ADroppedReportIsCountedBeforeTheHeadMoves(t *testing.T) {
	dir, c := t.TempDir(), newDQTally()
	q := dqQuietQueue(t, &dqStopIssuer{c: c, accept: dqNone}, dir)
	defer q.close()
	pipe := filepath.Join(dir, reportGapFile+".tmp")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	defer func() { // whoever still stands in the save is let go before the queue is closed
		if r, err := os.OpenFile(pipe, os.O_RDONLY|syscall.O_NONBLOCK, 0); err == nil {
			defer r.Close()
			time.Sleep(50 * time.Millisecond)
		}
	}()
	n := 0
	for full := false; !full; { // up to the cap: nothing dropped yet
		n++
		q.push(dqStopReport(n))
		q.mu.Lock()
		full = q.disk.liveBytes()+q.disk.liveBytes()/int64(n) > q.disk.capBytes
		q.disk.lastSave = time.Time{} // a second has passed since the head was saved: the next move of the head saves it
		q.mu.Unlock()
	}
	size := func() int64 {
		st, err := os.Stat(filepath.Join(dir, reportLogFile))
		if err != nil {
			t.Fatal(err)
		}
		return st.Size()
	}
	before := size()
	dqQuiet(t, q)
	pushed := make(chan struct{})
	go func() { q.push(dqStopReport(n + 1)); close(pushed) }() // drops report 1 and stands in the save of the summary
	for i := 0; size() == before; i++ {
		if i > 5000 {
			t.Fatal("the report was not appended")
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	select {
	case <-pushed:
		t.Fatal("the push did not wait in the save of the summary: nothing was dropped")
	default:
	}
	stopped := t.TempDir() // the queue is locked by the push; the files do not change
	for _, f := range []string{reportLogFile, reportHeadFile} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stopped, f), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r, err := os.Open(pipe)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	<-pushed
	dqStopStart(t, stopped, c)
	dqStopCheck(t, c, n+1)
}
