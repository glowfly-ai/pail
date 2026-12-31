// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-U9 and T-DQ-J5 (0.2.11 delivery queues, slices S6 and S8; section 6 of the detailed functional design of the
// delivery queues). An action record the Issuer answers REFUSED for is kept on the robot with its number and hash
// (refused.jsonl beside the queue file) and replaced, under the same number, by a gap record with reason "refused";
// the observer's run and number stay known, so the same record sent again by the observer is answered "ok duplicate".
// The agent's own replacement, refused again, is kept and removed. The queue never stops on such a record.

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glowfly/pail/services/internal/actionrecord"
	"github.com/glowfly/pail/services/internal/blackbox"
	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
	"google.golang.org/grpc"
)

// dqActBody is an action record the Issuer's checks accept (the shape of the Issuer's own tests).
func dqActBody(robot string, n int) string {
	return fmt.Sprintf(`{"v":2,"entry":"action","robot_id":"%s","robot_class":"diff_drive_amr","observer":{"run_id":"r1","n":%d,"build_info":"pail-build:v1:action_observer:0.2.11:-:-:-","config_sha256":"%s"},"permit":{"token_id":"t%d","chain_id":"c","segment":1,"mode":"enforce","gate_config_digest":"d"},"part":1,"final":true,"start_seen":true,"end":{"reason":"completed","match":"token","state":"BLOCK","code":"ERR_TOKEN_CONSUMED","detail":"x"},"start_ms":1797853985328,"end_ms":1797853996705,"duration_ms":11377,"delivered":[],"stop":{"state":"overlapped"},"channels":[{"id":"base","kind":"base_motion","source":"wheel_encoder","source_auth":"none","basis":"measured","state":"ok","reasons":[],"samples":10,"max_gap_ms":20,"dropped":{"invalid":0,"same_time":0,"reversed":0,"late":0},"values":{"distance_m":0.5}}]}`,
		robot, n, strings.Repeat("ab", 32), n)
}

// dqActRefusing answers ReportActions: refuses, once each, the records whose seq is in refuse.
type dqActRefusing struct {
	mu     sync.Mutex
	refuse map[uint64]bool
	seqs   []uint64
	recs   []json.RawMessage
}

func (f *dqActRefusing) ReportActions(_ context.Context, req *tokenpb.ReportActionsRequest, _ ...grpc.CallOption) (*tokenpb.ReportActionsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	resp := &tokenpb.ReportActionsResponse{Status: "OK"}
	for _, b := range req.ActionsJson {
		var e struct {
			Seq    uint64          `json:"seq"`
			Action json.RawMessage `json:"action"`
		}
		_ = json.Unmarshal(b, &e)
		if f.refuse[e.Seq] {
			delete(f.refuse, e.Seq)
			resp.Status = "REFUSED"
			return resp, nil
		}
		f.seqs = append(f.seqs, e.Seq)
		f.recs = append(f.recs, e.Action)
		resp.RecordedThroughSeq = e.Seq
	}
	return resp, nil
}

func dqIntake(t *testing.T, client acReportClient, robot string) (*acIntake, string) {
	t.Helper()
	dir := t.TempDir()
	q, _, err := openACQueue(filepath.Join(dir, "queue"), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(q.Close)
	// Built by hand: startActionRecord needs a configuration file, a socket and a group. Its default for the rate,
	// acPerSecond, is set here the same way, or answer() refuses every message.
	return &acIntake{cfg: acRunConfig{RobotID: robot, StateDir: dir, Client: client, Now: time.Now, PerSec: acPerSecond}, boot: "boot-ac", q: q,
		perSec: acPerSecond, newEntry: make(chan struct{}, 1)}, dir
}

// dqGapRecord says whether rec is an action gap record with reason refused that the Issuer's check accepts.
func dqActGapRefused(rec []byte) bool {
	r, err := actionrecord.Parse(rec)
	return err == nil && r.Entry == "gap" && r.Gap != nil && r.Gap.Reason == "refused"
}

func TestDQU9_RefusedActionRecordIsKeptAndReplaced(t *testing.T) {
	ownGap := `{"v":2,"entry":"gap","robot_id":"robot-01","gap":{"reason":"refused","count":1,"start_ms":1,"end_ms":1}}`
	cases := []struct {
		name   string
		recs   []string
		refuse uint64
		sent   string // seqs the Issuer records
		gapAt  uint64
	}{
		{"the first of the batch", []string{dqActBody("robot-01", 1), dqActBody("robot-01", 2), dqActBody("robot-01", 3)}, 1, "[1,2,3]", 1},
		{"one in the middle", []string{dqActBody("robot-01", 1), dqActBody("robot-01", 2), dqActBody("robot-01", 3)}, 2, "[1,2,3]", 2},
		{"the agent's own refused gap refused again", []string{ownGap, dqActBody("robot-01", 2)}, 1, "[2]", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			logs := dqCaptureLog(t)
			f := &dqActRefusing{refuse: map[uint64]bool{c.refuse: true}}
			in, dir := dqIntake(t, f, "robot-01")
			for i, r := range c.recs {
				x := acLine{Rec: json.RawMessage(r)}
				if !strings.Contains(r, `"entry":"gap"`) {
					x.Run, x.N, x.H = "r1", uint64(i+1), acHash([]byte(r))
				}
				in.q.mu.Lock()
				x.Boot, x.Seq = in.boot, uint64(i+1)
				if err := in.q.append(x, 1<<20); err != nil {
					t.Fatal(err)
				}
				in.q.mu.Unlock()
			}
			in.seq = uint64(len(c.recs))
			for i := 0; i < 5 && in.q.Len() > 0; i++ {
				_ = in.drain(context.Background())
			}
			if in.q.Len() != 0 {
				t.Fatalf("the queue stopped: %d left", in.q.Len())
			}
			if jsonOf(f.seqs) != c.sent {
				t.Fatalf("recorded seqs %v, want %s", f.seqs, c.sent)
			}
			for i, s := range f.seqs {
				if (s == c.gapAt) != dqActGapRefused(f.recs[i]) {
					t.Errorf("seq %d recorded as a refused gap the Issuer accepts: %v, want %v (%s)", s, !(s == c.gapAt), s == c.gapAt, f.recs[i])
				}
			}
			lines := dqRefusedLines(t, filepath.Join(dir, "refused.jsonl"))
			orig := []byte(c.recs[c.refuse-1])
			if len(lines) != 1 || lines[0].Seq != c.refuse || lines[0].BootID != "boot-ac" || lines[0].Reason != "refused" ||
				lines[0].Record != string(orig) || lines[0].SHA256 != dqSHA(orig) {
				t.Fatalf("kept lines %+v; want seq %d, boot-ac, refused, the bytes and their hash", lines, c.refuse)
			}
			if !strings.Contains(logs(), fmt.Sprintf("seq=%d of boot boot-ac refused by the Issuer (sha256 %s)", c.refuse, dqSHA(orig))) {
				t.Errorf("no log line naming the refused record and its hash:\n%s", logs())
			}
			if c.gapAt != 0 { // the observer sends the replaced record again: known by its first content
				if a := in.answer([]byte(c.recs[c.refuse-1])); a != "ok duplicate" {
					t.Errorf("the observer's resend of the replaced record was answered %q, want ok duplicate", a)
				}
			}
		})
	}
}

func TestDQJ5_RefusedActionRecordDoesNotBlockTheQueue(t *testing.T) {
	base := t.TempDir()
	issuer := startJointIssuer(t, filepath.Join(base, "journal"))
	tc := jointDial(t, issuer.addr())
	in, dir := dqIntake(t, tc, "robot-1")
	bad := strings.Replace(dqActBody("robot-1", 2), `"entry":"action"`, `"entry":"teleport"`, 1)
	for i, r := range []string{dqActBody("robot-1", 1), bad, dqActBody("robot-1", 3)} {
		in.q.mu.Lock()
		err := in.q.append(acLine{Boot: in.boot, Seq: uint64(i + 1), Run: "r1", N: uint64(i + 1), H: acHash([]byte(r)), Rec: json.RawMessage(r)}, 1<<20)
		in.q.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	in.seq = 3
	for i := 0; i < 5 && in.q.Len() > 0; i++ {
		_ = in.drain(context.Background())
	}
	left := in.q.Len()
	issuer.stop()
	type rec63 struct {
		Entry  string          `json:"entry"`
		Seq    uint64          `json:"seq"`
		Action json.RawMessage `json:"action"`
	}
	var got []rec63
	if _, err := blackbox.WalkDir(issuer.dir, func(r blackbox.Record) error {
		if r.Type == blackbox.RecordActionObserved {
			var x rec63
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
		t.Errorf("%d records still wait in the queue", left)
	}
	if len(got) != 3 || got[0].Seq != 1 || got[1].Seq != 2 || got[2].Seq != 3 || got[1].Entry != "gap" || !dqActGapRefused(got[1].Action) {
		t.Fatalf("journal records 63: %+v; want seqs 1, 2 (a refused gap), 3", got)
	}
	lines := dqRefusedLines(t, filepath.Join(dir, "refused.jsonl"))
	if len(lines) != 1 || lines[0].Seq != 2 || lines[0].Record != bad {
		t.Fatalf("kept on the robot: %+v", lines)
	}
}
