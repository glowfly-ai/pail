// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"google.golang.org/grpc"

	"github.com/glowfly/pail/services/internal/actionrecord"
	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
)

// startActionRecord takes the records of the action observer (a program of its own, without a key and without a
// connection to the issuer) over a local socket, stores them and hands them to the issuer (record type 63). It is off
// without the robot maker's configuration file. Nothing in the permit path waits for it.

const (
	acQueueCap      = 16 << 20
	acSilentAfter   = 180 * time.Second
	acPerSecond     = 20
	acAliveEvery    = 5 * time.Second
	acConfigDefault = "/etc/pail-oem/action_observation.yaml"
)

type acReportClient interface {
	ReportActions(ctx context.Context, in *tokenpb.ReportActionsRequest, opts ...grpc.CallOption) (*tokenpb.ReportActionsResponse, error)
}

type acRunConfig struct {
	RobotID, ConfigPath, StateDir, SockPath string
	SockGID                                 int // the group that may write; -1: no such group
	Client                                  acReportClient
	DrainEvery                              time.Duration
	QueueCap, PerSec                        int
	Now                                     func() time.Time
}

type acRunner struct {
	wg  sync.WaitGroup
	off bool
}

func (r *acRunner) Wait()     { r.wg.Wait() }
func (r *acRunner) Off() bool { return r.off }

// acIntake is what the socket and the timers share.
type acIntake struct {
	mu       sync.Mutex
	cfg      acRunConfig
	boot     string
	seq      uint64
	q        *acQueue
	conf     *actionrecord.Config
	perSec   int
	hits     []time.Time
	lastRun  string
	last     time.Time // the last message of the observer
	silent   bool      // told already
	full     bool      // told already
	newEntry chan struct{}
}

func startActionRecord(ctx context.Context, cfg acRunConfig) *acRunner {
	r := &acRunner{}
	raw, err := os.ReadFile(cfg.ConfigPath)
	if errors.Is(err, fs.ErrNotExist) {
		r.off = true
		return r
	}
	if cfg.DrainEvery <= 0 {
		cfg.DrainEvery = 5 * time.Second
	}
	if cfg.QueueCap <= 0 {
		cfg.QueueCap = acQueueCap
	}
	if cfg.PerSec <= 0 {
		cfg.PerSec = acPerSecond
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	var conf *actionrecord.Config
	if err == nil {
		conf, err = actionrecord.ParseConfig(raw, cfg.RobotID)
	}
	if err == nil {
		if n := conf.NotMeasured(); len(n) > 0 {
			err = fmt.Errorf("this version does not measure %v", n)
		}
	}
	q, existed, qerr := openACQueue(filepath.Join(cfg.StateDir, "queue"), cfg.QueueCap)
	if qerr != nil {
		log.Printf("action record: queue in %s unusable: %v — not started", cfg.StateDir, qerr)
		r.off = true
		return r
	}
	in := &acIntake{cfg: cfg, boot: newBootID(), q: q, conf: conf, perSec: cfg.PerSec, last: cfg.Now(), newEntry: make(chan struct{}, 1)}
	if n := len(q.seen); n > 0 {
		in.lastRun = q.seen[n-1].Run
	}
	now := cfg.Now().UnixMilli()
	if existed {
		start := now
		if b, err := os.ReadFile(in.alive()); err == nil {
			_, _ = fmt.Sscan(string(b), &start)
		}
		in.own("gap", map[string]any{"reason": "agent_down", "count": "unknown", "start_ms": start, "end_ms": now})
	}
	var ln net.Listener
	if err != nil {
		log.Printf("action record: %s refused: %v — nothing is observed", cfg.ConfigPath, err)
		in.own("module", map[string]any{"state": "config_rejected", "reason": acShort(err.Error())})
	} else {
		in.own("module", map[string]any{"state": "enabled", "config_sha256": conf.SHA256})
		if ln, err = acListen(cfg.SockPath, cfg.SockGID); err != nil {
			log.Printf("action record: socket %s: %v — the observer cannot report", cfg.SockPath, err)
		} else {
			log.Printf("action record: on (%s, %d channels)", cfg.ConfigPath, len(conf.Channels))
			r.wg.Add(1)
			go func() { defer r.wg.Done(); in.serve(ctx, ln) }()
		}
	}
	r.wg.Add(1)
	go func() { defer r.wg.Done(); defer q.Close(); in.loop(ctx, ln != nil) }()
	return r
}

// acShort cuts a text to what the format takes.
func acShort(s string) string {
	if r := []rune(s); len(r) > 64 {
		return string(r[:64])
	}
	return s
}

// markAlive notes that the agent runs: the next start tells the time since the last mark as not covered.
func (in *acIntake) markAlive() {
	_ = os.WriteFile(in.alive(), strconv.AppendInt(nil, in.cfg.Now().UnixMilli(), 10), 0o600)
}

func (in *acIntake) alive() string { return filepath.Join(in.cfg.StateDir, "alive") }

// own stores a record the agent makes itself; it may use the reserve of the queue.
func (in *acIntake) own(entry string, body map[string]any) {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.ownLocked(entry, body)
}

func (in *acIntake) ownLocked(entry string, body map[string]any) {
	b, _ := json.Marshal(map[string]any{"v": actionrecord.Version, "entry": entry, "robot_id": in.cfg.RobotID, entry: body})
	if err := in.store(acLine{Rec: b}, in.q.cap+acQueueReserve); err != nil {
		log.Printf("action record: %s not stored: %v", entry, err)
	}
}

func (in *acIntake) store(x acLine, limit int) error {
	x.Boot, x.Seq = in.boot, in.seq+1
	in.q.mu.Lock()
	err := in.q.append(x, limit)
	in.q.mu.Unlock()
	if err != nil {
		return err // the number was not used
	}
	in.seq++
	select {
	case in.newEntry <- struct{}{}:
	default:
	}
	return nil
}

// ---- the socket ----

func acListen(path string, gid int) (net.Listener, error) {
	if gid < 0 {
		return nil, errors.New("the group of PAIL_ACTION_GROUP (default pail-observe) was not found")
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o750)
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(path, 0o660)
	if os.Geteuid() == 0 {
		_ = os.Chown(path, 0, gid)
	}
	return ln, nil
}

func (in *acIntake) serve(ctx context.Context, ln net.Listener) {
	var wg sync.WaitGroup
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	slots := make(chan struct{}, 4)
	for {
		c, err := ln.Accept()
		if err != nil {
			break
		}
		if !swPeerInGroup(c, in.cfg.SockGID) {
			c.Close() // cut off, no answer
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			c.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			done := context.AfterFunc(ctx, func() { c.Close() })
			defer done()
			defer c.Close()
			in.talk(c)
		}()
	}
	wg.Wait()
}

func (in *acIntake) talk(c net.Conn) {
	r := bufio.NewReaderSize(c, actionrecord.MaxBytes+2)
	for {
		line, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			_, _ = io.WriteString(c, "refused format\n")
			return
		}
		if err != nil {
			return
		}
		answer := in.answer(line[:len(line)-1])
		_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(c, answer+"\n"); err != nil {
			return
		}
	}
}

// answer: "ok" only when the record is on the disk; "retry ..." for the observer to send it again; "refused ..." when
// that would not help.
// observerGap: the gaps the observer itself may report. The other reasons are the agent's own words about the observer.
var observerGap = map[string]bool{"observer_overflow": true, "observer_refused": true, "link_lost": true}

func (in *acIntake) answer(raw []byte) string {
	if string(raw) == "config" {
		l := in.conf.Lines()
		return l[:len(l)-1]
	}
	if !in.allow(time.Now()) {
		return "retry rate"
	}
	rec, err := actionrecord.Parse(raw)
	if err == nil && (rec.Observer == nil || (rec.Entry == "gap" && !observerGap[rec.Gap.Reason])) {
		err = errors.New("not a record of an observer")
	}
	if err != nil {
		log.Printf("action record: refused: %v", err)
		return "refused format"
	}
	if rec.RobotID != in.cfg.RobotID {
		return "refused robot"
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	run, n, h := rec.Observer.RunID, rec.Observer.N, acHash(raw)
	in.q.mu.Lock()
	var before *acLine
	for i := range in.q.seen {
		if in.q.seen[i].Run == run && in.q.seen[i].N == n {
			x := in.q.seen[i]
			before = &x
		}
	}
	in.q.mu.Unlock()
	in.last, in.silent = in.cfg.Now(), false
	if before != nil {
		if before.H == h {
			return "ok duplicate"
		}
		if !before.Told {
			b, _ := json.Marshal(map[string]any{"v": actionrecord.Version, "entry": "conflict", "robot_id": in.cfg.RobotID,
				"conflict": map[string]any{"run_id": run, "n": n, "recorded_sha256": before.H, "received_sha256": h}})
			// the number stays known by its first content
			if err := in.store(acLine{Run: run, N: n, H: before.H, Told: true, Rec: b}, in.q.cap+acQueueReserve); err != nil {
				return "retry not_stored"
			}
		}
		return "refused conflict"
	}
	if in.lastRun != "" && in.lastRun != run {
		now := in.cfg.Now().UnixMilli()
		in.ownLocked("gap", map[string]any{"reason": "observer_lost", "count": "unknown", "start_ms": now, "end_ms": now, "run_id": in.lastRun})
	}
	in.lastRun = run
	switch err := in.store(acLine{Run: run, N: n, H: h, Rec: append(json.RawMessage(nil), raw...)}, in.q.cap); {
	case errors.Is(err, errACFull):
		if !in.full {
			in.full = true
			now := in.cfg.Now().UnixMilli()
			in.ownLocked("gap", map[string]any{"reason": "queue_full", "count": "unknown", "start_ms": now, "end_ms": now})
		}
		return "retry full"
	case err != nil:
		log.Printf("action record: not stored: %v", err)
		return "retry not_stored"
	}
	in.full = false
	return "ok"
}

func (in *acIntake) allow(now time.Time) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	keep := in.hits[:0]
	for _, h := range in.hits {
		if now.Sub(h) < time.Second {
			keep = append(keep, h)
		}
	}
	in.hits = keep
	if len(in.hits) >= in.perSec {
		return false
	}
	in.hits = append(in.hits, now)
	return true
}

// ---- to the issuer ----

func (in *acIntake) loop(ctx context.Context, listening bool) {
	t := time.NewTicker(in.cfg.DrainEvery)
	defer t.Stop()
	var lastLog time.Time
	alive := time.NewTicker(acAliveEvery)
	defer alive.Stop()
	in.markAlive()
	defer in.markAlive()
	failed := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-alive.C:
			in.markAlive()
			continue
		case <-t.C:
		case <-in.newEntry:
			if failed { // the issuer is away: wait for the timer
				continue
			}
		}
		if listening {
			in.watchSilence()
		}
		err := in.drain(ctx)
		if failed = err != nil; failed && ctx.Err() == nil && time.Since(lastLog) >= time.Minute {
			lastLog = time.Now()
			log.Printf("action record: report: %v (kept %d)", err, in.q.Len())
		}
	}
}

func (in *acIntake) watchSilence() {
	in.mu.Lock()
	defer in.mu.Unlock()
	now := in.cfg.Now()
	if in.silent || now.Sub(in.last) <= acSilentAfter {
		return
	}
	in.silent = true
	in.ownLocked("gap", map[string]any{"reason": "observer_silent", "count": "unknown", "start_ms": in.last.UnixMilli(), "end_ms": now.UnixMilli()})
}

// drain hands the queue over in order and forgets only what the issuer says it has recorded.
func (in *acIntake) drain(ctx context.Context) error {
	for {
		boot, l := in.q.batch()
		if len(l) == 0 {
			return nil
		}
		req := &tokenpb.ReportActionsRequest{RobotId: in.cfg.RobotID, BootId: boot}
		for _, x := range l {
			req.ActionsJson = append(req.ActionsJson, acEnvelope(in.cfg.RobotID, x))
		}
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		resp, err := in.cfg.Client.ReportActions(cctx, req)
		cancel()
		if err != nil {
			return err
		}
		if s := resp.GetStatus(); s != "OK" && s != "PARTIAL" && s != "REFUSED" {
			return fmt.Errorf("the issuer answered %q", s)
		}
		n, err := in.q.recorded(boot, resp.GetRecordedThroughSeq())
		if err != nil {
			return err
		}
		if resp.GetStatus() == "REFUSED" { // the next record can never be written: keep it, replace it, go on
			if err := in.refused(boot, resp.GetRecordedThroughSeq(), l); err != nil {
				return err
			}
			continue
		}
		if n < len(l) {
			return fmt.Errorf("the issuer recorded %d of %d (%s)", n, len(l), resp.GetStatus())
		}
	}
}

// acRefusedFile keeps the records the Issuer refused, beside the queue file (0.2.11, list row 145).
const acRefusedFile = "refused.jsonl"

// refused handles the Issuer's REFUSED for the record after through in l: it is kept on the robot and replaced, under
// the same number, by a gap record with reason "refused"; when it is already such a gap, it is kept and removed.
func (in *acIntake) refused(boot string, through uint64, l []acLine) error {
	var bad *acLine
	for i := range l {
		if l[i].Seq > through {
			bad = &l[i]
			break
		}
	}
	if bad == nil {
		return fmt.Errorf("the issuer refused a record after seq %d that is not in the batch", through)
	}
	now, dir := in.cfg.Now(), filepath.Dir(in.q.path)
	var own struct {
		Entry string `json:"entry"`
		Gap   struct {
			Reason string `json:"reason"`
		} `json:"gap"`
	}
	if json.Unmarshal(bad.Rec, &own) == nil && own.Entry == "gap" && own.Gap.Reason == "refused" {
		if err := keepRefusedRecord(dir, acRefusedFile, "action record: gap record", boot, bad.Seq, bad.Rec, "refused", "removed: it already stood in for a record", now); err != nil {
			return err
		}
		return in.q.remove(boot, bad.Seq)
	}
	if err := keepRefusedRecord(dir, acRefusedFile, "action record: record", boot, bad.Seq, bad.Rec, "refused", "sent as a gap", now); err != nil {
		return err
	}
	ms := now.UnixMilli()
	gap, _ := json.Marshal(map[string]any{"v": actionrecord.Version, "entry": "gap", "robot_id": in.cfg.RobotID,
		"gap": map[string]any{"reason": "refused", "count": 1, "start_ms": ms, "end_ms": ms}})
	return in.q.replace(boot, bad.Seq, gap)
}

// acEnvelope puts the record, byte for byte, into what the issuer reads.
func acEnvelope(robot string, x acLine) []byte {
	id, _ := json.Marshal(robot)
	b := fmt.Appendf(nil, `{"v":1,"robot_id":%s,"boot_id":"%s","seq":%d,"action":`, id, x.Boot, x.Seq)
	return append(append(b, x.Rec...), '}')
}

// ---- --check-actions ----

// actionCheckCommand runs `pail_robot_agent --check-actions [file]`: whether the configuration is right for this robot,
// and how much will be recorded. It changes nothing and sends nothing. Exit codes as --check-software.
func actionCheckCommand(args []string, out io.Writer, getenv func(string) string) (rc int, taken bool) {
	if len(args) == 0 || args[0] != "--check-actions" {
		return 0, false
	}
	if len(args) > 2 {
		fmt.Fprintln(out, "usage: pail_robot_agent --check-actions [file]")
		return swCheckUsage, true
	}
	path := swOr(getenv("PAIL_ACTION_CONFIG"), acConfigDefault)
	if len(args) == 2 {
		path = args[1]
	}
	robot := swOr(getenv("PAIL_ROBOT_ID"), robotIDFromEnvFile(swAgentEnv))
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(out, "REFUSED %v. Without this file nothing the robot does is recorded.\n", err)
		return swCheckRefused, true
	}
	c, err := actionrecord.ParseConfig(raw, robot)
	if err != nil {
		fmt.Fprintf(out, "REFUSED %s: %v. The agent would record that the file was refused, and observe nothing.\n", path, err)
		return swCheckRefused, true
	}
	if n := c.NotMeasured(); len(n) > 0 {
		fmt.Fprintf(out, "REFUSED %s: this version does not measure %v.\n", path, n)
		return swCheckRefused, true
	}
	size := 750
	for _, ch := range c.Channels {
		size += 450 + 60*len(ch.JointNames)
		note := ""
		if len(ch.Uncertainty) == 0 {
			note = "; no uncertainty is given, so nothing will be compared with the limits of a permit"
		}
		fmt.Fprintf(out, "OK %s: %s from %s, %s by %s%s.\n", ch.ID, ch.Kind, ch.Topic, ch.Basis, ch.Source, note)
	}
	fmt.Fprintf(out, "%s: robot %s, %d channels. About %d bytes for each permit, and one more record for each further minute of it.\n", path, c.RobotID, len(c.Channels), size)
	return swCheckOK, true
}
