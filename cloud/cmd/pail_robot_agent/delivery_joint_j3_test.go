// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-J3 (0.2.11 delivery queues, slice S5; requirement DQ-R6). A robot whose agent of 0.2.10 or older is stuck
// behind its gap summary keeps that queue folder. Upgraded to this agent, the robot must deliver it without anyone
// removing the folder. testdata/stuck_report_queue is such a folder, written by the agent code before the fix
// (commit f25123a8): queue.log, queue.head and queue.gap as that code left them, and manifest.json with what the
// generator pushed, what that code dropped and which reports remain.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDQJ3_StuckQueueFolderIsDeliveredAfterTheUpgrade(t *testing.T) {
	src := filepath.Join("testdata", "stuck_report_queue")
	var m struct {
		RobotID   string   `json:"robot_id"`
		Dropped   uint64   `json:"dropped"`
		Remaining []string `json:"remaining"`
	}
	b, err := os.ReadFile(filepath.Join(src, "manifest.json"))
	if err != nil || json.Unmarshal(b, &m) != nil || len(m.Remaining) == 0 || m.Dropped == 0 {
		t.Fatalf("manifest: %v", err)
	}
	base := t.TempDir()
	dir := filepath.Join(base, "queue")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{reportLogFile, reportHeadFile, reportGapFile} {
		b, err := os.ReadFile(filepath.Join(src, n))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	issuer := startJointIssuer(t, filepath.Join(base, "journal"))
	tc := jointDial(t, issuer.addr())
	q, err := newReportQueue(tc, reportQueueOptions{ReceiptVersion: 1, RobotID: m.RobotID, Dir: dir, MaxBytes: 4096,
		RetryMax: time.Second, NoJitter: true})
	if err != nil {
		t.Fatal(err)
	}
	defer q.close()
	jointWait(10*time.Second, func() bool { return q.pending() == 0 })
	pending := q.pending()
	issuer.stop()

	decisions, _ := jointJournal(t, issuer.dir)
	got := map[string]int{}
	gaps := 0
	for _, d := range decisions {
		switch {
		case d.Gap:
			if !d.Duplicate && !d.Confirmation {
				gaps++
				var dropped uint64
				if _, err := fmt.Sscanf(d.Detail, "gap:dropped=%d;", &dropped); err != nil || dropped != m.Dropped {
					t.Errorf("gap record says dropped=%d (%v), the manifest %d", dropped, err, m.Dropped)
				}
			}
		case d.Confirmation, d.Duplicate:
		default:
			got[d.ReportID]++
		}
	}
	if pending != 0 {
		t.Errorf("%d still wait in the queue after 10 s", pending)
	}
	if gaps != 1 {
		t.Errorf("gap records: %d, want 1", gaps)
	}
	for _, id := range m.Remaining {
		if got[id] != 1 {
			t.Errorf("%s journaled %d times as new, want once", id, got[id])
		}
	}
	if len(got) != len(m.Remaining) {
		t.Errorf("reports journaled: %d, the manifest names %d", len(got), len(m.Remaining))
	}
	if _, err := os.Stat(filepath.Join(dir, reportGapFile)); !os.IsNotExist(err) {
		t.Errorf("%s is still there (%v)", reportGapFile, err)
	}
}
