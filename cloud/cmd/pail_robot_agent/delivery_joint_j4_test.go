// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-J4 (0.2.11 delivery queues, slices S6 and S7; section 5.1 of the detailed functional design). An observation
// the Issuer can never write — here 20,000 bytes, over the Issuer's 16 KiB, as a queue of an older agent or the
// declaration socket could hold — stood at the head of the observation queue for good before 0.2.11, and nothing behind
// it reached the journal (list row 145, measured by the review of row 142). Now the real Issuer answers REFUSED, the
// agent keeps the observation on the robot and sends a gap record with its number, and the queue goes on.

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glowfly/pail/services/internal/blackbox"
)

// dqValidObservation is an observation the Issuer's checks accept.
func dqValidObservation(seq int, note string) []byte {
	b, _ := json.Marshal(map[string]any{"v": 1, "entry": "observation", "robot_id": "robot-1", "boot_id": "boot-j4", "seq": seq,
		"machine_serial": "AMR-1", "component_id": "safety_plc_fw", "measured_at_ms": 1804000000000 + seq,
		"deployed": map[string]any{"state": "present", "sha256": strings.Repeat("ab", 32)}, "change": "initial",
		"running": map[string]any{"state": "unavailable"}, "note": note})
	return b
}

func TestDQJ4_RefusedObservationDoesNotBlockTheQueue(t *testing.T) {
	logs := dqCaptureLog(t)
	base := t.TempDir()
	issuer := startJointIssuer(t, filepath.Join(base, "journal"))
	tc := jointDial(t, issuer.addr())
	state := filepath.Join(base, "software")
	q := newQueue(t, state, 1<<20)
	big := dqValidObservation(2, strings.Repeat("x", 20000))
	for _, r := range [][]byte{dqValidObservation(1, ""), big, dqValidObservation(3, "")} {
		if err := q.Push(r); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 5 && q.Len() > 0; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = swDrain(ctx, tc, "robot-1", q)
		cancel()
	}
	left := q.Len()
	issuer.stop()

	type rec62 struct {
		Entry       string          `json:"entry"`
		Seq         uint64          `json:"seq"`
		Observation json.RawMessage `json:"observation"`
	}
	var got []rec62
	if _, err := blackbox.WalkDir(issuer.dir, func(r blackbox.Record) error {
		if r.Type == blackbox.RecordSoftwareInventory {
			var x rec62
			if err := json.Unmarshal(r.Payload, &x); err != nil {
				return err
			}
			got = append(got, x)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if left != 0 {
		t.Errorf("%d observations still wait in the queue", left)
	}
	if len(got) != 3 || got[0].Seq != 1 || got[1].Seq != 2 || got[2].Seq != 3 {
		t.Fatalf("journal records 62: %+v, want seqs 1, 2, 3", got)
	}
	if got[0].Entry != "observation" || got[2].Entry != "observation" || !dqGapOf(got[1].Observation, 2, "refused") {
		t.Fatalf("seq 2 must be journaled as a gap with reason refused: %s", got[1].Observation)
	}
	lines := dqRefusedLines(t, filepath.Join(state, "software_refused.jsonl"))
	if len(lines) != 1 || lines[0].Seq != 2 || lines[0].Reason != "refused" || lines[0].Record != string(big) || lines[0].SHA256 != dqSHA(big) {
		t.Fatalf("kept on the robot: %+v", lines)
	}
	if n := strings.Count(logs(), "observation seq=2 of boot boot-j4 refused by the Issuer"); n != 1 {
		t.Errorf("log lines about the refused observation: %d, want 1", n)
	}
}
