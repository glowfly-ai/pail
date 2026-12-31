// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// T-DQ-U17, T-DQ-U18c and T-DQ-U19 (0.2.11 delivery queues, design revision 9, section 3.4). Wherever the agent's process stops,
// after the next start:
//
//	reports pushed = different reports that reached the Issuer + reports the gap summaries count as dropped
//
// A summary counts as the readers count it: per stretch (first_ms) the largest number, stretches added. U17 opens a copy of
// the queue folder taken at a named moment; U19 kills a real process at any moment.

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glowfly/pail/services/internal/corecomm"
	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
	"google.golang.org/grpc"
)

const dqStopBaseMS = int64(1_800_000_000_000)

// dqStopReport is report n, decided at its own millisecond, so every stretch has a first_ms of its own.
func dqStopReport(n int) *tokenpb.ReportDecisionRequest {
	r := dqReport(n)
	r.DecidedUnixMs = dqStopBaseMS + int64(n)
	r.ReportDigest, _ = corecomm.ReportDigest(r)
	return r
}

// dqTally is what reached the Issuer, over all starts of the agent.
type dqTally struct {
	mu      sync.Mutex
	reports map[string]int
	gaps    map[string]uint64 // first_ms -> the largest dropped
}

func newDQTally() *dqTally { return &dqTally{reports: map[string]int{}, gaps: map[string]uint64{}} }

func (c *dqTally) record(r *tokenpb.ReportDecisionRequest) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r.GetReasonCode() != reportGapReason {
		c.reports[r.GetReportId()]++
		return
	}
	stretch, n := dqStretch(r.GetDetail())
	c.gaps[stretch] = max(c.gaps[stretch], n)
}

func dqStretch(detail string) (string, uint64) {
	var stretch string
	var n uint64
	for _, p := range strings.Split(strings.TrimPrefix(detail, "gap:"), ";") {
		if v, ok := strings.CutPrefix(p, "first_ms="); ok {
			stretch = v
		}
		if v, ok := strings.CutPrefix(p, "dropped="); ok {
			n, _ = strconv.ParseUint(v, 10, 64)
		}
	}
	return stretch, n
}

func (c *dqTally) counts() (delivered int, dropped uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, n := range c.gaps {
		dropped += n
	}
	return len(c.reports), dropped
}

// dqStopIssuer records what it accepts in the tally before it answers, as the Issuer journals before it answers.
type dqStopIssuer struct {
	tokenpb.TokenServiceClient
	c       *dqTally
	accept  func(*tokenpb.ReportDecisionRequest) bool
	holdGap chan struct{} // when set, the answer to an accepted summary waits for it
	gapSeen chan struct{}
	once    sync.Once
}

func (f *dqStopIssuer) ReportDecision(ctx context.Context, in *tokenpb.ReportDecisionRequest, _ ...grpc.CallOption) (*tokenpb.ReportDecisionResponse, error) {
	if !f.accept(in) {
		return nil, errDQDown
	}
	f.c.record(in)
	if f.holdGap != nil && in.GetReasonCode() == reportGapReason {
		f.once.Do(func() { close(f.gapSeen) })
		select {
		case <-f.holdGap:
		case <-ctx.Done():
		}
		return nil, errDQDown
	}
	return dqRecorded(in), nil
}

func dqAll(*tokenpb.ReportDecisionRequest) bool  { return true }
func dqNone(*tokenpb.ReportDecisionRequest) bool { return false }

func dqStopQueue(t *testing.T, f tokenpb.TokenServiceClient, dir string) *reportQueue {
	t.Helper()
	q, err := newReportQueue(f, reportQueueOptions{ReceiptVersion: 1, RobotID: "robot-1", Dir: dir, MaxBytes: 2048,
		RetryMax: 20 * time.Millisecond, NoJitter: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeAndRest(q) })
	return q
}

// dqQuietQueue is dqStopQueue with long pauses between attempts; dqQuiet waits until no report is on its way. What is pushed
// right after that is dropped, if it must be, by the push itself.
func dqQuietQueue(t *testing.T, f tokenpb.TokenServiceClient, dir string) *reportQueue {
	t.Helper()
	q, err := newReportQueue(f, reportQueueOptions{ReceiptVersion: 1, RobotID: "robot-1", Dir: dir, MaxBytes: 2048,
		RetryMax: time.Minute, NoJitter: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeAndRest(q) })
	return q
}

func dqQuiet(t *testing.T, q *reportQueue) {
	t.Helper()
	quiet := func() bool { q.mu.Lock(); defer q.mu.Unlock(); return q.attempted && !q.headSent }
	for end := time.Now().Add(5 * time.Second); !quiet(); time.Sleep(100 * time.Microsecond) {
		if time.Now().After(end) {
			t.Fatal("no attempt came to its end")
		}
	}
}

// dqStopCopy is the folder as a process that stops now leaves it: a copy taken while the queue does nothing.
func dqStopCopy(t *testing.T, q *reportQueue, dir string) string {
	t.Helper()
	to := t.TempDir()
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, n := range []string{reportLogFile, reportHeadFile, reportGapFile} {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(to, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return to
}

// dqStopStart starts an agent on the folder with an Issuer that takes everything and waits until nothing waits.
func dqStopStart(t *testing.T, dir string, c *dqTally) {
	t.Helper()
	q := dqStopQueue(t, &dqStopIssuer{c: c, accept: dqAll}, dir)
	defer q.close()
	for end := time.Now().Add(10 * time.Second); q.pending() != 0; time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d still wait 10 s after the start", q.pending())
		}
	}
}

func dqStopCheck(t *testing.T, c *dqTally, pushed int) {
	t.Helper()
	if delivered, dropped := c.counts(); uint64(delivered)+dropped != uint64(pushed) {
		t.Fatalf("pushed %d, but %d different reports arrived and %d are counted as dropped (together %d)",
			pushed, delivered, dropped, uint64(delivered)+dropped)
	}
}

// dqStopFill pushes reports 1..n into a queue whose Issuer takes nothing.
func dqStopFill(t *testing.T, q *reportQueue, from, to int) {
	t.Helper()
	before := q.dropped.Load()
	for i := from; i <= to; i++ {
		q.push(dqStopReport(i))
	}
	// a report on its way holds the drops until its attempt is over
	for end := time.Now().Add(2 * time.Second); q.dropped.Load() < before+5 && time.Now().Before(end); time.Sleep(time.Millisecond) {
	}
	if q.dropped.Load() < before+5 {
		t.Fatalf("reports %d..%d dropped only %d", from, to, q.dropped.Load()-before)
	}
}

func TestDQU17a_StopAfterTheSummaryIsSavedBeforeTheHead(t *testing.T) {
	dir, c := t.TempDir(), newDQTally()
	q := dqStopQueue(t, &dqStopIssuer{c: c, accept: dqNone}, dir)
	defer q.close()
	dqStopFill(t, q, 1, 40)
	dqStopStart(t, dqStopCopy(t, q, dir), c)
	dqStopCheck(t, c, 40)
}

func TestDQU17b_StopAfterTheHeadIsSaved(t *testing.T) {
	dir, c := t.TempDir(), newDQTally()
	q := dqStopQueue(t, &dqStopIssuer{c: c, accept: dqNone}, dir)
	dqStopFill(t, q, 1, 40)
	q.close() // an orderly end saves the head
	dqStopStart(t, dqStopCopy(t, q, dir), c)
	dqStopCheck(t, c, 40)
}

func TestDQU17c_StopRightAfterTheSummaryIsCleared(t *testing.T) {
	dir, c := t.TempDir(), newDQTally()
	// the Issuer takes summaries only, and only once the pushes are over: a summary that grew on its way would wait for a
	// report to go first, and this Issuer takes none
	var pushed atomic.Bool
	q := dqStopQueue(t, &dqStopIssuer{c: c, accept: func(r *tokenpb.ReportDecisionRequest) bool {
		return pushed.Load() && r.GetReasonCode() == reportGapReason
	}}, dir)
	defer q.close()
	dqStopFill(t, q, 1, 40)
	dqSettled(t, q)
	pushed.Store(true)
	cleared := func() bool { q.mu.Lock(); defer q.mu.Unlock(); return q.gap == nil }
	if !jointWait(5*time.Second, cleared) {
		t.Fatal("the summary was not recorded and cleared")
	}
	dqStopStart(t, dqStopCopy(t, q, dir), c)
	dqStopCheck(t, c, 40)
}

func TestDQU17d_StopAfterTheSummaryIsRecordedBeforeItIsCleared(t *testing.T) {
	dir, c := t.TempDir(), newDQTally()
	f := &dqStopIssuer{c: c, holdGap: make(chan struct{}), gapSeen: make(chan struct{})}
	var mu sync.Mutex
	up := false
	f.accept = func(*tokenpb.ReportDecisionRequest) bool { mu.Lock(); defer mu.Unlock(); return up }
	q := dqStopQueue(t, f, dir)
	defer q.close()
	defer close(f.holdGap)
	dqStopFill(t, q, 1, 40)
	mu.Lock()
	up = true
	mu.Unlock()
	select {
	case <-f.gapSeen:
	case <-time.After(5 * time.Second):
		t.Fatal("the summary did not arrive")
	}
	dqStopStart(t, dqStopCopy(t, q, dir), c)
	dqStopCheck(t, c, 40)
}

// A folder of 0.2.10 or earlier has no mark: nothing is skipped, every report from the saved head on arrives.
func TestDQU17e_FolderWithoutTheMark(t *testing.T) {
	dir, c := t.TempDir(), newDQTally()
	q := dqStopQueue(t, &dqStopIssuer{c: c, accept: dqNone}, dir)
	defer q.close()
	dqStopFill(t, q, 1, 40)
	old := dqStopCopy(t, q, dir)
	gapPath := filepath.Join(old, reportGapFile)
	b, err := os.ReadFile(gapPath)
	if err != nil {
		t.Fatal(err)
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(b, &all); err != nil {
		t.Fatal(err)
	}
	kept := map[string]json.RawMessage{} // the fields 0.2.10 writes
	for _, k := range []string{"dropped", "first_seq", "last_seq", "first_ms", "last_ms", "reasons", "durable"} {
		kept[k] = all[k]
	}
	b, _ = json.Marshal(kept)
	if err := os.WriteFile(gapPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	logBytes, err := os.ReadFile(filepath.Join(old, reportLogFile))
	if err != nil {
		t.Fatal(err)
	}
	headBytes, err := os.ReadFile(filepath.Join(old, reportHeadFile))
	if err != nil {
		t.Fatal(err)
	}
	off, err := strconv.Atoi(strings.Fields(string(headBytes))[0])
	if err != nil {
		t.Fatal(err)
	}
	want := 0
	for off < len(logBytes) { // u32 length, bytes, u32 checksum
		off += 8 + int(binary.BigEndian.Uint32(logBytes[off:]))
		want++
	}
	dqStopStart(t, old, c)
	if got, _ := c.counts(); got != want || want == 0 {
		t.Fatalf("%d reports lie behind the saved head of a folder without a mark, %d arrived", want, got)
	}
}

func TestDQU17f_DropsAreCountedWhileTheHeadCannotBeSaved(t *testing.T) {
	dir, c := t.TempDir(), newDQTally()
	q := dqStopQueue(t, &dqStopIssuer{c: c, accept: dqNone}, dir)
	defer q.close()
	block := filepath.Join(dir, reportHeadFile+".tmp") // a folder where the head's temporary file goes: every save fails
	if err := os.Mkdir(block, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 120; i++ {
		q.push(dqStopReport(i))
	}
	dqStopStart(t, dqStopCopy(t, q, dir), c)
	dqStopCheck(t, c, 120)
}

func TestDQU17g_StopAfterAnUnreadableReportIsDropped(t *testing.T) {
	dir, c := t.TempDir(), newDQTally()
	q := dqQuietQueue(t, &dqStopIssuer{c: c, accept: dqNone}, dir)
	defer q.close()
	q.push(dqStopReport(1))
	dqQuiet(t, q)
	f, err := os.OpenFile(filepath.Join(dir, reportLogFile), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	for n := 2; ; n++ {
		q.push(dqStopReport(n))
		if q.dropped.Load() < 3 {
			continue
		}
		// damage the record now at the head: its checksum no longer fits
		q.mu.Lock()
		_, err := f.WriteAt([]byte{0xff, 0xff}, q.disk.head+20)
		q.mu.Unlock()
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		q.push(dqStopReport(n + 1)) // drops the damaged one
		q.mu.Lock()
		corrupt := q.gap.Reasons["?corrupt"]
		q.mu.Unlock()
		if corrupt != 1 {
			t.Fatalf("the damaged record was not dropped (%d)", corrupt)
		}
		dqStopStart(t, dqStopCopy(t, q, dir), c)
		dqStopCheck(t, c, n+1)
		return
	}
}

// T-DQ-U18c: the log empties while the head cannot be saved, then fills again.
func TestDQU18c_LogEmptiedWhileTheHeadCannotBeSaved(t *testing.T) {
	dir, c := t.TempDir(), newDQTally()
	var mu sync.Mutex
	up := false
	set := func(v bool) { mu.Lock(); up = v; mu.Unlock() }
	q := dqStopQueue(t, &dqStopIssuer{c: c, accept: func(*tokenpb.ReportDecisionRequest) bool {
		mu.Lock()
		defer mu.Unlock()
		return up
	}}, dir)
	defer q.close()
	dqStopFill(t, q, 1, 40)
	q.mu.Lock()
	_ = q.disk.persistHead(true) // a head well inside the log is what stays on disk
	q.mu.Unlock()
	if err := os.Mkdir(filepath.Join(dir, reportHeadFile+".tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	set(true)
	q.kickNow()
	if !jointWait(5*time.Second, func() bool { return q.pending() == 0 }) {
		t.Fatalf("%d still wait", q.pending())
	}
	set(false)
	for n := 41; n <= 90; n++ {
		q.push(dqStopReport(n))
	}
	dqStopStart(t, dqStopCopy(t, q, dir), c)
	dqStopCheck(t, c, 90)
}

const dqStopDirEnv, dqStopFromEnv, dqStopSeedEnv, dqStopRoundsEnv = "DQ_STOP_DIR", "DQ_STOP_FROM", "DQ_STOP_SEED", "DQ_STOP_ROUNDS"

// TestDQU19Child is the process U19 kills. It writes one line per event, each in one write: "P <n>" when push returned,
// "D <report id>" and "G <first_ms> <dropped>" when its Issuer recorded a report or a summary, "X" when it took nothing,
// "Q <report id>" when the queue says that it dropped a report, and "L" when it starts.
func TestDQU19Child(t *testing.T) {
	dir := os.Getenv(dqStopDirEnv)
	if dir == "" {
		t.Skip("started by TestDQU19_")
	}
	from, _ := strconv.Atoi(os.Getenv(dqStopFromEnv))
	seed, _ := strconv.ParseInt(os.Getenv(dqStopSeedEnv), 10, 64)
	out, err := os.OpenFile(dir+".events", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(out, "L")
	r := rand.New(rand.NewSource(seed))
	var mu sync.Mutex
	// In a quarter of the rounds the first life delivers all the time and is killed doing so, and the second finds the Issuer
	// gone and overflows: what the first delivered must not be dropped by the second.
	steady := seed/10%4 == 1
	up := steady && seed%10 == 0
	f := &dqStopIssuer{c: newDQTally(), accept: func(in *tokenpb.ReportDecisionRequest) bool {
		mu.Lock()
		defer mu.Unlock()
		if up && in.GetReasonCode() == reportGapReason {
			stretch, n := dqStretch(in.GetDetail())
			fmt.Fprintf(out, "G %s %d\n", stretch, n)
		} else if up {
			fmt.Fprintf(out, "D %s\n", in.GetReportId())
		} else {
			fmt.Fprintln(out, "X")
		}
		if up {
			time.Sleep(time.Duration(seed*int64(in.GetAgentSeq())%400) * time.Microsecond) // reports come in while one is on its way
		}
		return up
	}}
	q := dqStopQueue(t, f, dir)
	for n := from; ; n++ {
		if n%25 == 0 {
			mu.Lock()
			if !steady {
				up = r.Intn(3) == 0
			}
			mu.Unlock()
			q.kickNow()
		}
		rep := dqStopReport(n)
		rep.TokenId = fmt.Sprintf("token-%d", n) // the queue tells the fate of a report by robot, chain, token and reason
		rep.ReportDigest, _ = corecomm.ReportDigest(rep)
		id := rep.ReportId
		q.pushWithAck(rep, func(delivered bool) {
			if !delivered {
				fmt.Fprintf(out, "Q %s\n", id)
			}
		})
		fmt.Fprintf(out, "P %d\n", n)
		time.Sleep(time.Duration(r.Intn(200)) * time.Microsecond)
	}
}

func TestDQU19_AKilledAgentLosesNoCount(t *testing.T) {
	rounds := 200
	if testing.Short() {
		rounds = 20
	}
	if n, err := strconv.Atoi(os.Getenv(dqStopRoundsEnv)); err == nil && n > 0 {
		rounds = n
	}
	wrong, mixed, killedWithDrops, unanswered, final := 0, 0, 0, 0, 0
	for round := 0; round < rounds; round++ {
		r := rand.New(rand.NewSource(int64(round)))
		dir := filepath.Join(t.TempDir(), "queue")
		c, last, inHand := newDQTally(), 0, 0
		for life := 0; life < 1+round%2; life++ { // every other round is killed twice before it comes to rest
			child := exec.Command(os.Args[0], "-test.run=^TestDQU19Child$")
			child.Env = append(os.Environ(), dqStopDirEnv+"="+dir, dqStopFromEnv+"="+strconv.Itoa(last+2),
				dqStopSeedEnv+"="+strconv.Itoa(round*10+life))
			if err := child.Start(); err != nil {
				t.Fatal(err)
			}
			started := func() bool {
				b, _ := os.ReadFile(dir + ".events")
				return strings.Contains(string(b), "P "+strconv.Itoa(last+2)+"\n")
			}
			for i := 0; i < 5000 && !started(); i++ {
				time.Sleep(time.Millisecond)
			}
			time.Sleep(time.Duration(5+r.Intn(120)) * time.Millisecond)
			_ = child.Process.Kill()
			_ = child.Wait()
			b, err := os.ReadFile(dir + ".events")
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range strings.Split(string(b), "\n") {
				if v, ok := strings.CutPrefix(line, "P "); ok {
					last, _ = strconv.Atoi(v)
				}
			}
			inHand++ // the report after the last "P" may or may not be in the queue; the next life starts one later
		}
		b, _ := os.ReadFile(dir + ".events")
		pushed := 0
		// A report that was the last request of a life was recorded, but its answer may have been lost with the process:
		// the agent cannot know that it arrived, and may count it as dropped later (design 3.4, the one exception).
		inDoubt, lastReport := map[string]bool{}, ""
		endLife := func() {
			if lastReport != "" {
				inDoubt[lastReport] = true
			}
			lastReport = ""
		}
		// A drop is final when two requests followed it in the same life. The first may have been on its way already (a summary);
		// the second was chosen after the summary that counts the drop was saved, under the same lock.
		var named, once []string
		dropped1 := map[string]bool{}
		for _, line := range strings.Split(string(b), "\n") {
			w := strings.Fields(line)
			if len(w) > 0 {
				switch w[0] {
				case "L":
					endLife()
					named, once = nil, nil
				case "Q":
					named = append(named, w[1])
				case "D", "G", "X":
					if lastReport = ""; w[0] == "D" {
						lastReport = w[1]
					}
					for _, id := range once {
						dropped1[id] = true
					}
					named, once = nil, named
				}
			}
			switch {
			case len(w) == 2 && w[0] == "P":
				pushed++
			case len(w) == 2 && w[0] == "D":
				c.reports[w[1]]++
			case len(w) == 3 && w[0] == "G":
				n, _ := strconv.ParseUint(w[2], 10, 64)
				c.gaps[w[1]] = max(c.gaps[w[1]], n)
			}
		}
		endLife()
		if pushed == 0 {
			t.Fatalf("round %d: the child pushed nothing", round)
		}
		dqStopStart(t, dir, c)
		delivered, dropped := c.counts()
		if dropped > 0 {
			killedWithDrops++
		}
		// report by report: one counted as dropped that arrived, and one lost without a count, cancel out in the sum
		final += len(dropped1)
		both := 0
		for id := range dropped1 {
			if c.reports[id] > 0 && !inDoubt[id] {
				both++
			}
		}
		if both > 0 {
			if mixed++; mixed <= 5 {
				t.Errorf("round %d: %d reports arrived and were dropped", round, both)
			}
		}
		if got := delivered + int(dropped); got < pushed || got > pushed+inHand+len(inDoubt) {
			wrong++
			if wrong <= 5 {
				t.Errorf("round %d: pushed %d (and up to %d in hand, %d in doubt), %d different reports arrived, %d counted as dropped: together %d",
					round, pushed, inHand, len(inDoubt), delivered, dropped, got)
			}
		} else if got > pushed+inHand {
			unanswered++
		}
	}
	t.Logf("%d rounds, %d with drops, %d drops checked report by report; in %d a report whose answer was lost was counted as dropped too", rounds, killedWithDrops, final, unanswered)
	if final < 3*rounds {
		t.Errorf("only %d drops in %d rounds were checked report by report, want at least 3 a round", final, rounds)
	}
	if killedWithDrops < rounds/2 {
		t.Errorf("only %d of %d rounds dropped reports: the test does not reach what it is for", killedWithDrops, rounds)
	}
	if wrong > 0 {
		t.Errorf("%d of %d rounds do not add up", wrong, rounds)
	}
	if mixed > 0 {
		t.Errorf("in %d of %d rounds reports arrived and were dropped", mixed, rounds)
	}
}
