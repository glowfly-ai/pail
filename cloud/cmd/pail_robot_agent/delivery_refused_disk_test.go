// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

//go:build unix

package main

// T-DQ-U22..U26 (0.2.11 delivery queues, slices S7 and S8; cases the independent review of those slices found
// missing; sections 5 and 6 of the detailed functional design of the delivery queues). A refused record is given up
// only for the bound of the kept file. A disk that cannot be written may be written later: nothing is lost, nothing is
// replaced, the queue waits (requirement DQ-R4). What replace and remove do is on the disk and in the byte count.

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
	"google.golang.org/grpc"
)

// dqFileLimit lets no file grow over n bytes until the returned function is called: writes fail as on a full disk.
func dqFileLimit(t *testing.T, n uint64) (restore func()) {
	t.Helper()
	signal.Ignore(syscall.SIGXFSZ)
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	lim := old
	lim.Cur = n
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &lim); err != nil {
		t.Skipf("no file size limit here: %v", err)
	}
	done := false
	restore = func() {
		if !done {
			done = true
			_ = syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old)
		}
	}
	t.Cleanup(restore)
	return restore
}

func dqAllBytes(recs [][]byte) (n int) {
	for _, r := range recs {
		n += len(r) + 1
	}
	return n
}

// U22: a failed write never puts a short queue file in place of the good one, and says so.
func TestDQU22_AFailedSaveKeepsTheQueueFile(t *testing.T) {
	dir := t.TempDir()
	q := newQueue(t, dir, 1<<20)
	for i := 1; i <= 10; i++ {
		if err := q.Push(obsBytes("boot-1", i)); err != nil {
			t.Fatal(err)
		}
	}
	restore := dqFileLimit(t, 300)
	err := q.Push(obsBytes("boot-1", 11))
	restore()
	if err == nil {
		t.Error("a push that could not be written returned no error")
	}
	if n := newQueue(t, dir, 1<<20).Len(); n != 10 {
		t.Fatalf("after a restart %d of the 10 queued observations are left", n)
	}
	if q.Len() != 10 {
		t.Errorf("in memory %d, want 10", q.Len())
	}
}

// U23: while the disk cannot be written, a refused record stays in the queue as it was; later it is kept and replaced.
func TestDQU23_ADiskErrorSetsNothingAside(t *testing.T) {
	t.Run("observation", func(t *testing.T) {
		dqCaptureLog(t)
		dir := t.TempDir()
		q := newQueue(t, dir, 1<<20)
		orig := dqSizedObservation(t, 1, 600)
		_ = q.Push(orig)
		_ = q.Push(obsBytes("boot-1", 2))
		size := q.Bytes()
		restore := dqFileLimit(t, 300)
		for i := 0; i < 3; i++ {
			if err := swDrain(context.Background(), dqRefusingIssuer(map[uint64]bool{1: true}), "robot-01", q); err == nil {
				t.Error("no error while the refused observation could be neither kept nor replaced")
			}
		}
		restore()
		if recs := q.All(); len(recs) != 2 || !bytes.Equal(recs[0], orig) || q.Bytes() != size {
			t.Fatalf("the refused observation was given up: %d records, %d bytes counted, want 2 and %d", len(recs), q.Bytes(), size)
		}
		if re := newQueue(t, dir, 1<<20).All(); len(re) != 2 || !bytes.Equal(re[0], orig) {
			t.Fatalf("on the disk: %d records", len(re))
		}
		iss := dqRefusingIssuer(map[uint64]bool{1: true})
		if err := swDrain(context.Background(), iss, "robot-01", q); err != nil || q.Len() != 0 || jsonOf(iss.stored["boot-1"]) != "[1,2]" || !dqGapOf(iss.bodies[0], 1, "refused") {
			t.Fatalf("once the disk works: err %v, left %d, recorded %v", err, q.Len(), iss.stored)
		}
		if l := dqRefusedLines(t, filepath.Join(dir, "software_refused.jsonl")); len(l) != 1 || l[0].Record != string(orig) {
			t.Fatalf("kept lines: %d, want the one observation", len(l))
		}
	})
	t.Run("action record", func(t *testing.T) {
		dqCaptureLog(t)
		f := &dqActRefusing{refuse: map[uint64]bool{1: true}}
		in, dir := dqIntake(t, f, "robot-01")
		orig := dqActBody("robot-01", 1)
		in.q.mu.Lock()
		err := in.q.append(acLine{Boot: in.boot, Seq: 1, Run: "r1", N: 1, H: acHash([]byte(orig)), Rec: json.RawMessage(orig)}, 1<<20)
		size := in.q.bytes
		in.q.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		restore := dqFileLimit(t, 300)
		for i := 0; i < 3; i++ {
			f.refuse[1] = true
			if err := in.drain(context.Background()); err == nil {
				t.Error("no error while the refused record could be neither kept nor replaced")
			}
		}
		restore()
		if in.q.Len() != 1 || string(in.q.wait[0].Rec) != orig || in.q.bytes != size {
			t.Fatalf("the refused record was given up: %d waiting, %d bytes", in.q.Len(), in.q.bytes)
		}
		f.refuse[1] = true
		if err := in.drain(context.Background()); err != nil || in.q.Len() != 0 || jsonOf(f.seqs) != "[1]" || !dqActGapRefused(f.recs[0]) {
			t.Fatalf("once the disk works: err %v, left %d, recorded %v", err, in.q.Len(), f.seqs)
		}
		if l := dqRefusedLines(t, filepath.Join(dir, "refused.jsonl")); len(l) != 1 || l[0].Record != orig {
			t.Fatalf("kept lines: %d, want the one record", len(l))
		}
	})
}

// U23b: the two halves of setting aside fail apart. Kept but the queue cannot be saved: the queue is as it was, and the
// record is kept once, not once per try. Not kept although the bound is not reached: the queue is not touched.
func TestDQU23b_KeepingAndSavingFailApart(t *testing.T) {
	big, small := strings.Repeat("y", 4000), bytes.Repeat([]byte("#"), 5000)
	for _, c := range []struct {
		name    string
		limit   uint64
		prefill []byte // of the kept file
		filler  int    // more records that make the queue file large
		lines   int    // kept lines while it lasts
	}{{"the queue cannot be saved", 3000, nil, 1, 1}, {"the record cannot be kept", 5200, append(small, '\n'), 0, 0}} {
		t.Run(c.name+", observation", func(t *testing.T) {
			dqCaptureLog(t)
			dir := t.TempDir()
			kept := filepath.Join(dir, "software_refused.jsonl")
			if c.prefill != nil {
				_ = os.WriteFile(kept, c.prefill, 0o600)
			}
			q := newQueue(t, dir, 1<<20)
			orig := dqSizedObservation(t, 1, 600)
			_ = q.Push(orig)
			if c.filler > 0 {
				_ = q.Push(dqSizedObservation(t, 2, 4000))
			}
			size := q.Bytes()
			restore := dqFileLimit(t, c.limit)
			for i := 0; i < 3; i++ {
				if err := swRefused("robot-01", "boot-1", 0, q.All(), q); err == nil {
					t.Error("no error")
				}
			}
			restore()
			if recs := q.All(); !bytes.Equal(recs[0], orig) || q.Bytes() != size {
				t.Errorf("the record was given up, or the byte count moved (%d, want %d)", q.Bytes(), size)
			}
			b, _ := os.ReadFile(kept)
			if n := bytes.Count(b, []byte(`"reason":"refused"`)); n != c.lines || len(b) > 0 && b[len(b)-1] != '\n' || (c.lines == 0 && len(b) != len(c.prefill)) {
				t.Errorf("kept file: %d lines of the record, %d bytes; want %d lines and no part of a line", n, len(b), c.lines)
			}
		})
		t.Run(c.name+", action record", func(t *testing.T) {
			dqCaptureLog(t)
			f := &dqActRefusing{refuse: map[uint64]bool{}}
			in, dir := dqIntake(t, f, "robot-01")
			kept := filepath.Join(dir, "refused.jsonl")
			if c.prefill != nil {
				_ = os.WriteFile(kept, c.prefill, 0o600)
			}
			orig := dqActBody("robot-01", 1)
			in.q.mu.Lock()
			_ = in.q.append(acLine{Boot: in.boot, Seq: 1, Rec: json.RawMessage(orig)}, 1<<20)
			if c.filler > 0 {
				_ = in.q.append(acLine{Boot: in.boot, Seq: 2, Rec: json.RawMessage(`{"x":"` + big + `"}`)}, 1<<20)
			}
			size := in.q.bytes
			in.q.mu.Unlock()
			restore := dqFileLimit(t, c.limit)
			err := in.refused(in.boot, 0, in.q.wait)
			_ = in.refused(in.boot, 0, in.q.wait)
			restore()
			if err == nil || string(in.q.wait[0].Rec) != orig || in.q.bytes != size {
				t.Errorf("err %v; the record was given up, or the byte count moved (%d, want %d)", err, in.q.bytes, size)
			}
			b, _ := os.ReadFile(kept)
			if n := bytes.Count(b, []byte(`"reason":"refused"`)); n != c.lines {
				t.Errorf("kept %d times, want %d", n, c.lines)
			}
		})
	}
	// the number alone does not name a record: another start may use it too
	q := newQueue(t, t.TempDir(), 1<<20)
	_ = q.Push(obsBytes("boot-0", 1))
	_ = q.Push(obsBytes("boot-1", 1))
	_ = q.replace("boot-1", 1, []byte(`{"boot_id":"boot-1","seq":1}`))
	if !bytes.Equal(q.All()[0], obsBytes("boot-0", 1)) {
		t.Error("replace changed the record of another start")
	}
	in, _ := dqIntake(t, nil, "robot-01")
	_ = in.q.append(acLine{Boot: "boot-0", Seq: 1, Rec: json.RawMessage(`{"a":1}`)}, 1<<20)
	_ = in.q.append(acLine{Boot: "boot-1", Seq: 1, Rec: json.RawMessage(`{"b":1}`)}, 1<<20)
	_ = in.q.replace("boot-1", 1, json.RawMessage(`{"c":1}`))
	if string(in.q.wait[0].Rec) != `{"a":1}` {
		t.Error("replace changed the action record of another start")
	}
}

// U24: half a line left by an earlier stop does not spoil the record kept next.
func TestDQU24_ATornKeptLineDoesNotSpoilTheNext(t *testing.T) {
	dqCaptureLog(t)
	dir := t.TempDir()
	kept := filepath.Join(dir, "software_refused.jsonl")
	if err := os.WriteFile(kept, []byte(`{"at_ms":1,"boot_id":"b","rec`), 0o600); err != nil {
		t.Fatal(err)
	}
	q := newQueue(t, dir, 1<<20)
	orig := obsBytes("boot-1", 1)
	_ = q.Push(orig)
	_ = swDrain(context.Background(), dqRefusingIssuer(map[uint64]bool{1: true}), "robot-01", q)
	b, _ := os.ReadFile(kept)
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	var l dqRefusedLine
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &l); err != nil || l.Record != string(orig) {
		t.Fatalf("the record kept after half a line cannot be read (%v): %s", err, b)
	}
}

// U24b: beyond the bound the count is logged, in its own line.
func TestDQU24b_BeyondTheBoundTheCountIsLogged(t *testing.T) {
	logs := dqCaptureLog(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "software_refused.jsonl"), append(bytes.Repeat([]byte("#"), 1<<20-50), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	q := newQueue(t, dir, 1<<20)
	_ = q.Push(obsBytes("boot-1", 1))
	if err := swDrain(context.Background(), dqRefusingIssuer(map[uint64]bool{1: true}), "robot-01", q); err != nil || q.Len() != 0 {
		t.Fatalf("err %v, left %d: beyond the bound the queue goes on", err, q.Len())
	}
	if !strings.Contains(logs(), "refused records not kept so far: 1") {
		t.Errorf("the count is not logged:\n%s", logs())
	}
}

// U25: replace and remove are on the disk and in the byte count, touch the right start only, and the gap names the
// component.
func TestDQU25_ReplaceAndRemoveReachTheDisk(t *testing.T) {
	gapRec := func(boot string, seq int, reason string) []byte {
		b, _ := json.Marshal(map[string]any{"v": 1, "entry": "gap", "robot_id": "robot-01", "boot_id": boot, "seq": seq, "measured_at_ms": 1,
			"gap": map[string]any{"start_ms": 1, "end_ms": 1, "reason": reason, "components": []any{}}})
		return b
	}
	stop := func(refuse int) *fakeSWIssuer { // refuses the first record of the first request, then is away
		n := 0
		f := &fakeSWIssuer{}
		f.answer = func(*tokenpb.ReportSoftwareRequest) (*tokenpb.ReportSoftwareResponse, error) {
			if n++; n <= refuse {
				return &tokenpb.ReportSoftwareResponse{Status: "REFUSED"}, nil
			}
			return nil, errDQDown
		}
		return f
	}
	t.Run("observation replaced", func(t *testing.T) {
		dqCaptureLog(t)
		dir := t.TempDir()
		q := newQueue(t, dir, 1<<20)
		other := obsBytes("boot-0", 1)
		_ = q.Push(dqSizedObservation(t, 1, 600))
		_ = q.Push(other) // the same number of another start
		_ = swDrain(context.Background(), stop(1), "robot-01", q)
		re := newQueue(t, dir, 1<<20)
		for name, x := range map[string]*swQueue{"memory": q, "disk": re} {
			recs := x.All()
			if len(recs) != 2 || !dqGapOf(recs[0], 1, "refused") || !bytes.Equal(recs[1], other) || x.Bytes() != dqAllBytes(recs) {
				t.Errorf("%s: %d records, %d bytes counted, %d there", name, len(recs), x.Bytes(), dqAllBytes(recs))
			}
		}
		if !strings.Contains(string(q.All()[0]), `"components":["c"]`) {
			t.Errorf("the gap does not name the component: %s", q.All()[0])
		}
	})
	for _, reason := range []string{"refused", "oversize"} {
		t.Run("own gap removed: "+reason, func(t *testing.T) {
			logs := dqCaptureLog(t)
			dir := t.TempDir()
			q := newQueue(t, dir, 1<<20)
			_ = q.Push(gapRec("boot-1", 1, reason))
			_ = q.Push(obsBytes("boot-1", 2))
			_ = swDrain(context.Background(), stop(1), "robot-01", q)
			re := newQueue(t, dir, 1<<20)
			if q.Len() != 1 || re.Len() != 1 || q.Bytes() != dqAllBytes(q.All()) {
				t.Errorf("memory %d, disk %d, want 1 and 1; bytes %d", q.Len(), re.Len(), q.Bytes())
			}
			if strings.Contains(logs(), "sent as a gap") {
				t.Errorf("the log says a removed gap was sent as a gap:\n%s", logs())
			}
		})
	}
	t.Run("another gap is replaced", func(t *testing.T) {
		dqCaptureLog(t)
		q := newQueue(t, t.TempDir(), 1<<20)
		_ = q.Push(gapRec("boot-1", 1, "agent_down"))
		_ = swDrain(context.Background(), stop(1), "robot-01", q)
		if recs := q.All(); len(recs) != 1 || !dqGapOf(recs[0], 1, "refused") {
			t.Errorf("a refused agent_down gap must be replaced: %s", recs)
		}
	})
}

// U25 for the action records.
func TestDQU25b_ActionReplaceAndRemoveReachTheDisk(t *testing.T) {
	gap := func(reason string) string {
		return `{"v":2,"entry":"gap","robot_id":"robot-01","gap":{"reason":"` + reason + `","count":1,"start_ms":1,"end_ms":1}}`
	}
	other := dqActBody("robot-01", 9)
	for _, c := range []struct {
		name, rec string
		left      int
	}{{"replaced", dqActBody("robot-01", 1), 2}, {"own gap removed", gap("refused"), 1}, {"another gap replaced", gap("agent_down"), 2}} {
		t.Run(c.name, func(t *testing.T) {
			logs := dqCaptureLog(t)
			n := 0
			in, dir := dqIntake(t, dqActAnswer{func() *tokenpb.ReportActionsResponse {
				if n++; n == 1 {
					return &tokenpb.ReportActionsResponse{Status: "REFUSED"}
				}
				return &tokenpb.ReportActionsResponse{Status: "ERROR"}
			}}, "robot-01")
			in.q.mu.Lock()
			_ = in.q.append(acLine{Boot: in.boot, Seq: 1, Rec: json.RawMessage(c.rec)}, 1<<20)
			_ = in.q.append(acLine{Boot: "boot-0", Seq: 1, Rec: json.RawMessage(other)}, 1<<20) // the same number of another start
			in.q.mu.Unlock()
			_ = in.drain(context.Background())
			re, _, err := openACQueue(filepath.Join(dir, "queue"), 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			defer re.Close()
			for name, q := range map[string]*acQueue{"memory": in.q, "disk": re} {
				sum := 0
				for _, x := range q.wait {
					sum += len(x.Rec)
				}
				if len(q.wait) != c.left || q.bytes != sum || string(q.wait[len(q.wait)-1].Rec) != other {
					t.Fatalf("%s: %d records, %d bytes counted, %d there; the other start's record must stay", name, len(q.wait), q.bytes, sum)
				}
				if c.left == 2 && (!dqActGapRefused(q.wait[0].Rec) || !strings.Contains(string(q.wait[0].Rec), `"count":1`)) {
					t.Errorf("%s: in place of the record: %s", name, q.wait[0].Rec)
				}
			}
			if c.left == 1 && strings.Contains(logs(), "sent as a gap") {
				t.Errorf("the log says a removed gap was sent as a gap:\n%s", logs())
			}
		})
	}
}

type dqActAnswer struct {
	answer func() *tokenpb.ReportActionsResponse
}

func (f dqActAnswer) ReportActions(context.Context, *tokenpb.ReportActionsRequest, ...grpc.CallOption) (*tokenpb.ReportActionsResponse, error) {
	return f.answer(), nil
}

// U26: only REFUSED, for a record of the batch, sets a record aside.
func TestDQU26_OnlyARefusalOfTheBatchSetsAside(t *testing.T) {
	dqCaptureLog(t)
	for name, a := range map[string]*tokenpb.ReportActionsResponse{
		"ERROR": {Status: "ERROR"}, "PARTIAL": {Status: "PARTIAL"}, "REFUSED outside the batch": {Status: "REFUSED", RecordedThroughSeq: 0}} {
		in, dir := dqIntake(t, dqActAnswer{func() *tokenpb.ReportActionsResponse { return a }}, "robot-01")
		orig := dqActBody("robot-01", 1)
		in.q.mu.Lock()
		_ = in.q.append(acLine{Boot: in.boot, Seq: 1, Run: "r1", N: 1, H: acHash([]byte(orig)), Rec: json.RawMessage(orig)}, 1<<20)
		in.q.mu.Unlock()
		if name == "REFUSED outside the batch" {
			if err := in.refused(in.boot, 1, in.q.wait); err == nil {
				t.Errorf("%s: no error", name)
			}
		} else if err := in.drain(context.Background()); err == nil {
			t.Errorf("%s: no error", name)
		}
		if _, err := os.Stat(filepath.Join(dir, "refused.jsonl")); err == nil || in.q.Len() != 1 || string(in.q.wait[0].Rec) != orig {
			t.Errorf("%s: the record was set aside", name)
		}
	}
	// the old Issuer's PARTIAL without progress (T-DQ-U10 b): the observation waits as it is
	dir := t.TempDir()
	q := newQueue(t, dir, 1<<20)
	_ = q.Push(obsBytes("boot-1", 1))
	f := &fakeSWIssuer{}
	f.answer = func(*tokenpb.ReportSoftwareRequest) (*tokenpb.ReportSoftwareResponse, error) {
		return &tokenpb.ReportSoftwareResponse{Status: "PARTIAL"}, nil
	}
	if err := swDrain(context.Background(), f, "robot-01", q); err == nil || q.Len() != 1 || len(dqRefusedLines(t, filepath.Join(dir, "software_refused.jsonl"))) != 0 {
		t.Errorf("PARTIAL without progress: err %v, left %d", err, q.Len())
	}
	if err := swRefused("robot-01", "boot-1", 5, q.All(), q); err == nil {
		t.Error("REFUSED after a number that is not in the batch: no error")
	}
	// an oversize observation is not a full queue
	m := newSWModule(swModuleConfig{RobotID: "robot-01", BootID: "boot-1", StateDir: t.TempDir(), Queue: newQueue(t, t.TempDir(), 1<<20), Now: time.Now})
	m.mu.Lock()
	m.push(dqSizedObservation(t, 1, 16385))
	if m.refused || m.gapOpen {
		t.Error("an oversize observation was taken for a full queue")
	}
	m.mu.Unlock()
}
