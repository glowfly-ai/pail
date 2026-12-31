// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-J2 (0.2.11 delivery queues; requirement DQ-R4). "Never block on a record the Issuer will never write" must not
// turn into "give up on a record the Issuer cannot write right now". While the Issuer is away, and while its journal
// cannot be written, the three queues keep everything: no rejected file, nothing kept as refused, no gap record in
// place of a record, every record still queued. Once the Issuer is back, every record reaches the journal once.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glowfly/pail/services/internal/blackbox"
)

func TestDQJ2_FailuresThatMayPassAreWaitedOut(t *testing.T) {
	for _, mode := range []string{"issuer away", "journal fails"} {
		t.Run(mode, func(t *testing.T) {
			base := t.TempDir()
			issuer := startJointIssuer(t, filepath.Join(base, "journal"))
			tc := jointDial(t, issuer.addr())
			q, err := newReportQueue(tc, reportQueueOptions{ReceiptVersion: 1, RobotID: "robot-1", Dir: filepath.Join(base, "queue"),
				MaxBytes: 1 << 20, RetryMax: 300 * time.Millisecond, NoJitter: true})
			if err != nil {
				t.Fatal(err)
			}
			defer q.close()
			sq := newQueue(t, filepath.Join(base, "software"), 1<<20)
			in, acDir := dqIntake(t, tc, "robot-1")

			if mode == "issuer away" {
				issuer.stop()
			} else {
				for _, sw := range []string{"reports", "software", "actions"} {
					issuer.fail(sw, true)
				}
			}
			for i := 1; i <= 20; i++ {
				q.push(dqReport(i))
			}
			for i := 1; i <= 5; i++ {
				if err := sq.Push([]byte(strings.Replace(string(dqValidObservation(i, "")), "boot-j4", "boot-j2", 1))); err != nil {
					t.Fatal(err)
				}
				r := dqActBody("robot-1", i)
				in.q.mu.Lock()
				err := in.q.append(acLine{Boot: in.boot, Seq: uint64(i), Run: "r1", N: uint64(i), H: acHash([]byte(r)), Rec: json.RawMessage(r)}, 1<<20)
				in.q.mu.Unlock()
				if err != nil {
					t.Fatal(err)
				}
			}
			in.seq = 5
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) { // the senders try again and again while it lasts
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				_ = swDrain(ctx, tc, "robot-1", sq)
				_ = in.drain(ctx)
				cancel()
				time.Sleep(200 * time.Millisecond)
			}
			rej, _ := filepath.Glob(filepath.Join(base, "queue", "rejected-*.json"))
			_, swKept := os.Stat(filepath.Join(base, "software", "software_refused.jsonl"))
			_, acKept := os.Stat(filepath.Join(acDir, "refused.jsonl"))
			if len(rej) != 0 || swKept == nil || acKept == nil {
				t.Fatalf("while it lasted: %d rejected files, software kept file: %v, action kept file: %v", len(rej), swKept == nil, acKept == nil)
			}
			if q.pending() != 20 || sq.Len() != 5 || in.q.Len() != 5 {
				t.Fatalf("while it lasted: queued %d reports, %d observations, %d action records; want 20, 5, 5", q.pending(), sq.Len(), in.q.Len())
			}
			for _, r := range append(sq.All(), func() (out [][]byte) {
				_, l := in.q.batch()
				for _, x := range l {
					out = append(out, x.Rec)
				}
				return
			}()...) {
				if strings.Contains(string(r), `"entry":"gap"`) {
					t.Fatalf("a gap record stands in place of a record: %s", r)
				}
			}

			if mode == "issuer away" {
				issuer.start()
			} else {
				for _, sw := range []string{"reports", "software", "actions"} {
					issuer.fail(sw, false)
				}
			}
			q.kickNow()
			jointWait(15*time.Second, func() bool {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				_ = swDrain(ctx, tc, "robot-1", sq)
				_ = in.drain(ctx)
				return q.pending() == 0 && sq.Len() == 0 && in.q.Len() == 0
			})
			left := fmt.Sprintf("%d, %d, %d", q.pending(), sq.Len(), in.q.Len())
			issuer.stop()

			decisions, _ := jointJournal(t, issuer.dir)
			reports := map[string]int{}
			for _, d := range decisions {
				if !d.Gap && !d.Confirmation && !d.Duplicate {
					reports[d.ReportID]++
				}
			}
			sw, ac := map[uint64]int{}, map[uint64]int{}
			if _, err := blackbox.WalkDir(issuer.dir, func(r blackbox.Record) error {
				var x struct {
					Entry string `json:"entry"`
					Seq   uint64 `json:"seq"`
				}
				_ = json.Unmarshal(r.Payload, &x)
				switch r.Type {
				case blackbox.RecordSoftwareInventory:
					if x.Entry == "observation" {
						sw[x.Seq]++
					}
				case blackbox.RecordActionObserved:
					if x.Entry == "action" {
						ac[x.Seq]++
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if left != "0, 0, 0" {
				t.Errorf("after it passed, still queued (reports, observations, action records): %s", left)
			}
			for i := 1; i <= 20; i++ {
				if id := fmt.Sprintf("gate-report-%04d", i); reports[id] != 1 {
					t.Errorf("%s journaled %d times as new, want once", id, reports[id])
				}
			}
			for i := uint64(1); i <= 5; i++ {
				if sw[i] != 1 || ac[i] != 1 {
					t.Errorf("seq %d: observation journaled %d times, action record %d times; want once each", i, sw[i], ac[i])
				}
			}
		})
	}
}
