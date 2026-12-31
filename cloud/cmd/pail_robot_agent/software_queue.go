// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"

	"github.com/glowfly/pail/services/internal/buildinfo"
	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
)

// The software_inventory module's report queue (function LLD v3 §3.9): its own file, apart from the
// decision report queue and lower in priority. Observations are kept until the issuer has recorded them;
// a full queue stops measuring and opens a queue_full gap instead of dropping anything already queued.

var errSWQueueFull = errors.New("software queue full")

// swQueueReserve is room kept above the cap for gap records, so a full queue can still say that it is full.
const swQueueReserve = 64 << 10

type swQueue struct {
	mu    sync.Mutex
	path  string
	cap   int
	recs  [][]byte
	bytes int
}

func openSWQueue(path string, capBytes int) (*swQueue, error) {
	q := &swQueue{path: path, cap: capBytes}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return q, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || !json.Valid(line) {
			continue // a torn last line of a power cut: the record was never acknowledged
		}
		q.recs = append(q.recs, append([]byte(nil), line...))
		q.bytes += len(line) + 1
	}
	return q, sc.Err()
}

// save rewrites the queue file durably (temporary file, fsync, rename, directory fsync).
func (q *swQueue) save() error {
	if err := os.MkdirAll(filepath.Dir(q.path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(q.path), ".software_queue-*")
	if err != nil {
		return err
	}
	w := bufio.NewWriter(tmp)
	for _, r := range q.recs {
		w.Write(r)
		w.WriteByte('\n')
	}
	if err = w.Flush(); err == nil {
		err = tmp.Sync()
	}
	tmp.Close()
	if err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), q.path); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if d, err := os.Open(filepath.Dir(q.path)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

func (q *swQueue) push(b []byte, limit int) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.bytes+len(b)+1 > limit {
		return errSWQueueFull
	}
	q.recs = append(q.recs, append([]byte(nil), b...))
	q.bytes += len(b) + 1
	if err := q.save(); err != nil {
		q.recs = q.recs[:len(q.recs)-1]
		q.bytes -= len(b) + 1
		return err
	}
	return nil
}

// Push queues an observation within the cap.
func (q *swQueue) Push(b []byte) error { return q.push(b, q.cap) }

// pushReserved queues a gap record, which may use the reserve above the cap.
func (q *swQueue) pushReserved(b []byte) error { return q.push(b, q.cap+swQueueReserve) }

func (q *swQueue) Len() int   { q.mu.Lock(); defer q.mu.Unlock(); return len(q.recs) }
func (q *swQueue) Bytes() int { q.mu.Lock(); defer q.mu.Unlock(); return q.bytes }

func (q *swQueue) All() [][]byte {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([][]byte, len(q.recs))
	copy(out, q.recs)
	return out
}

type swHead struct {
	BootID       string `json:"boot_id"`
	Seq          uint64 `json:"seq"`
	MeasuredAtMs int64  `json:"measured_at_ms"`
}

func headOf(b []byte) swHead { var h swHead; _ = json.Unmarshal(b, &h); return h }

// dropThrough removes the records of boot whose seq is at most seq.
func (q *swQueue) dropThrough(boot string, seq uint64) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	keep := q.recs[:0]
	n := 0
	for _, r := range q.recs {
		h := headOf(r)
		if h.BootID == boot && h.Seq <= seq {
			continue
		}
		keep = append(keep, r)
		n += len(r) + 1
	}
	q.recs, q.bytes = keep, n
	return q.save()
}

// replace puts b in place of the record of boot with number seq (0.2.11, list row 145).
func (q *swQueue) replace(boot string, seq uint64, b []byte) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i, r := range q.recs {
		if h := headOf(r); h.BootID == boot && h.Seq == seq {
			q.bytes += len(b) - len(r)
			q.recs[i] = append([]byte(nil), b...)
			if err := q.save(); err != nil { // the record is not given up while its replacement is not on the disk
				q.bytes -= len(b) - len(r)
				q.recs[i] = r
				return err
			}
			return nil
		}
	}
	return fmt.Errorf("no record %d of boot %s in the queue", seq, boot)
}

// remove takes the record of boot with number seq out of the queue.
func (q *swQueue) remove(boot string, seq uint64) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i, r := range q.recs {
		if h := headOf(r); h.BootID == boot && h.Seq == seq {
			was := q.recs
			q.bytes -= len(r) + 1
			q.recs = append(q.recs[:i:i], q.recs[i+1:]...)
			if err := q.save(); err != nil {
				q.bytes += len(r) + 1
				q.recs = was
				return err
			}
			return nil
		}
	}
	return fmt.Errorf("no record %d of boot %s in the queue", seq, boot)
}

// Records the Issuer will never write (0.2.11, list row 145; functional design of the delivery queues, section 5).
// The Issuer answers REFUSED for such an observation; the agent itself refuses one over the Issuer's limit before it
// is queued. Either way the observation is kept on the robot, with its number and hash, in software_refused.jsonl
// beside the queue file (at most swRefusedMax bytes; beyond, it is counted and logged, not kept), and a gap record with
// the same number takes its place: reason "refused" (the Issuer refused it) or "oversize" (over the limit). So the
// numbers have no hole, the journal shows where something is missing, and the queue never stands still on one record.
const (
	swRefusedFile    = "software_refused.jsonl"
	swRefusedMax     = 1 << 20
	swObservationMax = 16 * 1024 // the Issuer's limit for one observation, in compact JSON
)

// swGapReasonOwn are the gap reasons of the records the agent puts in place of an observation.
var swGapReasonOwn = map[string]bool{"refused": true, "oversize": true}

// swKeepRefused keeps an observation in dir/software_refused.jsonl (keepRefusedRecord).
func swKeepRefused(dir, boot string, seq uint64, raw []byte, reason, fate string, now time.Time) error {
	return keepRefusedRecord(dir, swRefusedFile, "software inventory: observation", boot, seq, raw, reason, fate, now)
}

// refusedKept guards the kept files: the drain and the module's push both write them. last is, per file, the record
// kept last: while its replacement cannot be saved the same record comes again and is not kept twice.
var refusedKept = struct {
	sync.Mutex
	last map[string]string
	not  map[string]uint64 // records beyond the bound
}{last: map[string]string{}, not: map[string]uint64{}}

// keepRefusedRecord keeps one record the Issuer will never write in dir/file, one JSON line (at_ms, boot_id, seq,
// sha256, reason, record as a string), within swRefusedMax bytes, and logs it once with its number and hash. what
// starts the log line, fate ends it. Beyond the bound the record is counted, not kept, and nil is returned: the queue
// goes on. An error means that the file could not be written now: the caller must not give the record up. Shared by
// the observation and the action queue.
func keepRefusedRecord(dir, file, what, boot string, seq uint64, raw []byte, reason, fate string, now time.Time) error {
	sum := sha256.Sum256(raw)
	h := hex.EncodeToString(sum[:])
	line, _ := json.Marshal(map[string]any{"at_ms": now.UnixMilli(), "boot_id": boot, "seq": seq, "sha256": h, "reason": reason, "record": string(raw)})
	if dir == "" {
		return fmt.Errorf("%s seq=%d of boot %s (sha256 %s) cannot be kept: no state folder", what, seq, boot, h)
	}
	path := filepath.Join(dir, file)
	id := fmt.Sprintf("%s %d %s", boot, seq, h)
	refusedKept.Lock()
	defer refusedKept.Unlock()
	if refusedKept.last[path] == id {
		return nil
	}
	kept, err := appendRefusedLine(path, line)
	if err != nil {
		return fmt.Errorf("%s seq=%d of boot %s (sha256 %s) cannot be kept in %s: %w", what, seq, boot, h, file, err)
	}
	refusedKept.last[path] = id
	where := "kept in " + file
	if !kept {
		where = "not kept (" + file + " is full)"
		refusedKept.not[path]++
		if n := refusedKept.not[path]; n == 1 || n%1000 == 0 {
			log.Printf("%s: %s is full (%d bytes): refused records not kept so far: %d", strings.SplitN(what, ":", 2)[0], file, swRefusedMax, n)
		}
	}
	why := "refused by the Issuer"
	if reason == "oversize" {
		why = fmt.Sprintf("is over %d bytes", swObservationMax)
	}
	log.Printf("%s seq=%d of boot %s %s (sha256 %s); %s, %s", what, seq, boot, why, h, where, fate)
	return nil
}

// appendRefusedLine appends line to the file at path unless it would grow over swRefusedMax. Half a line left by an
// earlier stop is ended first; a failed write is taken back.
func appendRefusedLine(path string, line []byte) (kept bool, err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return false, err
	}
	defer f.Close()
	size, err := f.Seek(0, 2)
	if err != nil {
		return false, err
	}
	var last [1]byte
	b := append(append([]byte(nil), line...), '\n')
	if size > 0 {
		if _, err := f.ReadAt(last[:], size-1); err != nil {
			return false, err
		}
		if last[0] != '\n' {
			b = append([]byte{'\n'}, b...)
		}
	}
	if size+int64(len(b)) > swRefusedMax {
		return false, nil
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if err != nil {
		_ = f.Truncate(size)
		return false, err
	}
	return true, nil
}

// swGapFor is the gap record that takes the place of the observation raw (same robot, start and number).
func swGapFor(robotID, boot string, seq uint64, raw []byte, reason string, now time.Time) []byte {
	var o struct {
		ComponentID string `json:"component_id"`
	}
	_ = json.Unmarshal(raw, &o)
	comps := []any{}
	if o.ComponentID != "" {
		comps = append(comps, o.ComponentID)
	}
	ms := now.UnixMilli()
	b, _ := json.Marshal(map[string]any{"v": 1, "entry": "gap", "robot_id": robotID, "boot_id": boot, "seq": seq, "measured_at_ms": ms,
		"gap": map[string]any{"start_ms": ms, "end_ms": ms, "reason": reason, "components": comps}})
	return b
}

// swOwnGap says whether raw is a gap record the agent put in place of an observation.
func swOwnGap(raw []byte) bool {
	var g struct {
		Entry string `json:"entry"`
		Gap   struct {
			Reason string `json:"reason"`
		} `json:"gap"`
	}
	return json.Unmarshal(raw, &g) == nil && g.Entry == "gap" && swGapReasonOwn[g.Gap.Reason]
}

// swRefused handles the Issuer's REFUSED for the record after through in batch: it is kept and replaced by a gap, or,
// when it is already such a gap, kept and removed.
func swRefused(robotID, boot string, through uint64, batch [][]byte, q *swQueue) error {
	var bad []byte
	for _, r := range batch {
		if headOf(r).Seq > through {
			bad = r
			break
		}
	}
	if bad == nil {
		return fmt.Errorf("issuer refused a record after seq %d that is not in the batch", through)
	}
	seq, now, dir := headOf(bad).Seq, time.Now(), filepath.Dir(q.path)
	if swOwnGap(bad) {
		if err := keepRefusedRecord(dir, swRefusedFile, "software inventory: gap record", boot, seq, bad, "refused", "removed: it already stood in for an observation", now); err != nil {
			return err
		}
		return q.remove(boot, seq)
	}
	if err := swKeepRefused(dir, boot, seq, bad, "refused", "sent as a gap", now); err != nil {
		return err
	}
	return q.replace(boot, seq, swGapFor(robotID, boot, seq, bad, "refused", now))
}

type swReportClient interface {
	ReportSoftware(ctx context.Context, in *tokenpb.ReportSoftwareRequest, opts ...grpc.CallOption) (*tokenpb.ReportSoftwareResponse, error)
}

// swDrain sends the queue in order: one boot per request, at most 64 observations. It stops at the first
// request the issuer did not record entirely and keeps the rest for the next round.
func swDrain(ctx context.Context, c swReportClient, robotID string, q *swQueue) error {
	for q.Len() > 0 {
		recs := q.All()
		boot := headOf(recs[0]).BootID
		var batch [][]byte
		for _, r := range recs {
			if headOf(r).BootID != boot || len(batch) == 64 {
				break
			}
			batch = append(batch, r)
		}
		resp, err := c.ReportSoftware(ctx, &tokenpb.ReportSoftwareRequest{RobotId: robotID, BootId: boot, ObservationsJson: batch})
		if err != nil {
			return err
		}
		if s := resp.GetStatus(); s != "OK" && s != "PARTIAL" && s != "REFUSED" {
			return fmt.Errorf("issuer answered %q", s)
		}
		before := q.Len()
		if err := q.dropThrough(boot, resp.GetRecordedThroughSeq()); err != nil {
			return err
		}
		if resp.GetStatus() == "REFUSED" { // the next record can never be written: keep it, replace it, go on
			if err := swRefused(robotID, boot, resp.GetRecordedThroughSeq(), batch, q); err != nil {
				return err
			}
			continue
		}
		if q.Len() == before { // no progress, whatever the status says: stop instead of looping
			return fmt.Errorf("issuer recorded nothing (%s, through %d)", resp.GetStatus(), resp.GetRecordedThroughSeq())
		}
		if resp.GetStatus() == "PARTIAL" {
			return nil
		}
	}
	return nil
}

// swModule is the software_inventory module: the inventory, its queue, gap records, heartbeat, the alive
// file and the robot-local status file.
type swModuleConfig struct {
	RobotID, BootID, ManifestPath, ReadbackDir string
	StateDir, StatusDir                        string
	Queue                                      *swQueue
	Now                                        func() time.Time
	Readback                                   func(swComponent) swRunning
	Reloaded                                   func(dirs []string)
}

type swModule struct {
	// work: one operation that reads files at a time. It is taken before mu and handed over between the pieces of a
	// file (yield), so a declaration does not wait for a large file the run loop is reading.
	work sync.Mutex
	// interrupt (optional, set before the run loop starts) is called by the run loop's own reads between pieces.
	interrupt func()
	// mu: the run loop, the declaration socket, the reports and the status files use the module from different
	// goroutines. It is released while a file is read (swInventoryConfig.Outside).
	mu         sync.Mutex
	events     map[string]*swPendingEvent // component id -> events not yet measured
	reload     bool                       // the manifest changed under the watcher
	cfg        swModuleConfig
	inv        *swInventory
	gapOpen    bool
	gapStartMs int64
	fullRescan bool
	refused    bool
}

func newSWModule(cfg swModuleConfig) *swModule {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	m := &swModule{cfg: cfg}
	m.inv = newSWInventory(swInventoryConfig{RobotID: cfg.RobotID, BootID: cfg.BootID, ManifestPath: cfg.ManifestPath,
		ReadbackDir: cfg.ReadbackDir, Now: cfg.Now, Readback: cfg.Readback, Emit: m.push,
		Refused: func() bool { return m.refused }, Reloaded: cfg.Reloaded,
		Outside: func(fn func()) { m.mu.Unlock(); defer m.mu.Lock(); fn() }})
	return m
}

// begin and end enclose an operation that may read files.
func (m *swModule) begin() { m.work.Lock(); m.mu.Lock() }
func (m *swModule) end()   { m.mu.Unlock(); m.work.Unlock() }

// yield lets a waiting operation go first; yieldLoop also lets the run loop take the changes seen meanwhile.
func (m *swModule) yield() { m.work.Unlock(); m.work.Lock() }
func (m *swModule) yieldLoop() {
	m.yield()
	if m.interrupt != nil {
		m.interrupt()
	}
}

// push queues one record. When the queue is full, the record's seq carries a queue_full gap instead (no
// hole in the numbers), measuring stops, and the inventory keeps its last reported state so the full
// rescan after the drain reports the change again.
func (m *swModule) push(b []byte) {
	m.refused = false
	// an observation the Issuer would refuse for its size never enters the queue (0.2.11, list row 145)
	var c bytes.Buffer
	if json.Compact(&c, b) == nil && c.Len() > swObservationMax {
		h, now := headOf(b), m.cfg.Now()
		// it cannot wait in the queue: when it cannot be kept either, the log line with its hash is what remains
		if err := swKeepRefused(m.cfg.StateDir, h.BootID, h.Seq, b, "oversize", "sent as a gap", now); err != nil {
			log.Printf("%v; it is over %d bytes and is sent as a gap", err, swObservationMax)
		}
		b = swGapFor(m.cfg.RobotID, h.BootID, h.Seq, b, "oversize", now)
	}
	var probe struct {
		Entry string `json:"entry"`
	}
	_ = json.Unmarshal(b, &probe)
	if probe.Entry == "gap" || probe.Entry == "agent" {
		_ = m.cfg.Queue.pushReserved(b)
		m.writeStatus()
		return
	}
	if err := m.cfg.Queue.Push(b); err != nil {
		m.refused = true
		if !m.gapOpen {
			var rec map[string]any
			_ = json.Unmarshal(b, &rec)
			m.gapOpen, m.gapStartMs = true, m.cfg.Now().UnixMilli()
			comps := []any{}
			if id, ok := rec["component_id"].(string); ok {
				comps = append(comps, id)
			}
			gap := map[string]any{"v": 1, "entry": "gap", "robot_id": rec["robot_id"], "boot_id": rec["boot_id"], "seq": rec["seq"],
				"measured_at_ms": m.gapStartMs, "gap": map[string]any{"start_ms": m.gapStartMs, "end_ms": 0, "reason": "queue_full", "components": comps}}
			gb, _ := json.Marshal(gap)
			_ = m.cfg.Queue.pushReserved(gb)
		} else {
			m.inv.seq-- // nothing took this number
		}
	}
	m.writeStatus()
}

func (m *swModule) aliveFile() string { return filepath.Join(m.cfg.StateDir, "software_alive") }

// Start starts the inventory. With a manifest it first reports the time nothing was observed (from the last alive mark
// to now). Without one the module is off: it offers no status files, removes those of an earlier run (nobody would
// update them), and leaves the alive mark, so the time it was off is reported when it is on again.
func (m *swModule) Start() {
	m.open()
	m.measureFirst()
}

// open is the part of Start that reads no component: the build record, then the gap, or the one record of a module that
// is off.
func (m *swModule) open() {
	m.mu.Lock()
	defer m.mu.Unlock()
	// The build of this agent, once per start and first, with or without a manifest. It is what the build put into the
	// program (internal/buildinfo): nothing is read or hashed for it, and it is the agent's own word.
	m.inv.emitEntry(map[string]any{"entry": "agent", "agent": map[string]any{"build_info": buildinfo.String("robot_agent")}})
	if !swModuleEnabled(m.cfg.ManifestPath) {
		m.inv.Start() // the one "disabled" record
		if m.cfg.StatusDir != "" {
			for _, n := range []string{swStatusFile, swLocalFile} {
				_ = os.Remove(filepath.Join(m.cfg.StatusDir, n))
			}
		}
		return
	}
	if b, err := os.ReadFile(m.aliveFile()); err == nil {
		var last int64
		if _, err := fmt.Sscan(string(b), &last); err == nil && last > 0 {
			now := m.cfg.Now().UnixMilli()
			m.inv.emitEntry(map[string]any{"entry": "gap", "measured_at_ms": now,
				"gap": map[string]any{"start_ms": last, "end_ms": now, "reason": "agent_down", "components": []any{}}})
		}
	}
	m.alive()
	m.writeStatus()
}

// measureFirst is the rest of Start: the manifest and the first measurement of every component.
func (m *swModule) measureFirst() {
	if !swModuleEnabled(m.cfg.ManifestPath) {
		return
	}
	m.begin()
	defer m.end()
	m.inv.start(m.yieldLoop)
	m.writeStatus()
}

// The robot-local files of the module (PAIL_SOFTWARE_STATUS_DIR).
const (
	swStatusFile = "software_status.json"
	swLocalFile  = "software_local.json"
)

// Declare passes a socket declaration to the inventory (refused while the queue is full: nothing could be
// recorded).
func (m *swModule) Declare(d swDecl) (map[string]any, bool) {
	m.begin()
	defer m.end()
	if m.gapOpen {
		return nil, false
	}
	out, ok := m.inv.declare(d, m.yield)
	m.writeStatus()
	return out, ok
}

// Scan measures again unless the queue is full.
func (m *swModule) Scan(full bool) {
	m.begin()
	defer m.end()
	m.scan(full)
}

func (m *swModule) scan(full bool) {
	if m.gapOpen {
		return
	}
	if full {
		m.fullRescan = false
	}
	m.inv.scan(full, m.yieldLoop)
}

// AfterDrain closes a queue_full gap once the queue is below half its cap and asks for a full rescan.
func (m *swModule) AfterDrain() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.gapOpen && m.cfg.Queue.Bytes() < m.cfg.Queue.cap/2 {
		now := m.cfg.Now().UnixMilli()
		m.gapOpen = false
		m.inv.emitEntry(map[string]any{"entry": "gap", "measured_at_ms": now,
			"gap": map[string]any{"start_ms": m.gapStartMs, "end_ms": now, "reason": "queue_full", "components": []any{}}})
		m.fullRescan = true
	}
	m.writeStatus()
}

func (m *swModule) GapOpen() bool           { m.mu.Lock(); defer m.mu.Unlock(); return m.gapOpen }
func (m *swModule) FullRescanPending() bool { m.mu.Lock(); defer m.mu.Unlock(); return m.fullRescan }

// Alive marks the agent alive (every minute); the next start reads it to open an agent_down gap.
func (m *swModule) Alive() { m.mu.Lock(); defer m.mu.Unlock(); m.alive() }

func (m *swModule) alive() {
	_ = os.MkdirAll(m.cfg.StateDir, 0o700)
	_ = os.WriteFile(m.aliveFile(), []byte(fmt.Sprint(m.cfg.Now().UnixMilli())), 0o600)
}

// Heartbeat reports, every 15 minutes, each component's last measurement and the queue's state.
func (m *swModule) Heartbeat() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.inv.enabled || m.gapOpen {
		return
	}
	var lm []any
	for _, k := range m.inv.measuredKeys() {
		lm = append(lm, map[string]any{"id": k.id, "measured_at_ms": k.at})
	}
	m.inv.emitEntry(map[string]any{"entry": "heartbeat", "heartbeat": map[string]any{"components": len(lm),
		"queue_len": m.cfg.Queue.Len(), "pending_evidence": m.cfg.Queue.Len(), "last_measured": lm}})
}

// WriteStatus writes the robot-local status files (the run loop, every second).
func (m *swModule) WriteStatus() { m.mu.Lock(); defer m.mu.Unlock(); m.writeStatus() }

// writeStatus is the robot-local state an OEM can tie to its operating conditions (function LLD §3.9):
// software_status.json; and the robot-local view for the HMI, software_local.json. Never sent anywhere.
func (m *swModule) writeStatus() {
	if m.cfg.StatusDir == "" {
		return
	}
	recs := m.cfg.Queue.All()
	oldest := int64(0)
	if len(recs) > 0 {
		oldest = headOf(recs[0]).MeasuredAtMs
	}
	st, _ := json.Marshal(map[string]any{"pending_evidence": len(recs), "oldest_pending_ms": oldest, "gap_open": m.gapOpen})
	writeAtomic(filepath.Join(m.cfg.StatusDir, swStatusFile), st)
	local, _ := json.Marshal(map[string]any{"components": m.inv.localView(), "blackbox_unconfirmed": len(recs) > 0,
		"gap_open": m.gapOpen, "written_at_ms": m.cfg.Now().UnixMilli()})
	writeAtomic(filepath.Join(m.cfg.StatusDir, swLocalFile), local)
}

// swPendingEvent: watch events for one component waiting to be measured.
type swPendingEvent struct {
	count int
	atMs  int64
	comp  swComponent
}

// WatchDirs are the directories the watcher should follow (they change with the manifest).
func (m *swModule) WatchDirs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.inv.enabled {
		return nil
	}
	return m.inv.watchDirs()
}

// Event is one watch event measured at once (function LLD v3 §3.2): a short A→B→A change leaves two records
// that periodic scans alone would miss.
func (m *swModule) Event(path string, atMs int64) {
	m.begin()
	defer m.end()
	m.queue(path, atMs)
	m.flush()
}

// Queue notes a watch event without measuring; Flush measures every component with queued events once,
// counting the events merged into that measurement (coalesced).
func (m *swModule) Queue(path string, atMs int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.queue(path, atMs)
}
func (m *swModule) Flush() { m.begin(); defer m.end(); m.flush() }

// Waiting: events were noted that no measurement has covered yet.
func (m *swModule) Waiting() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return !m.gapOpen && (m.reload || len(m.events) > 0)
}

// swSmall is the largest component measured in the middle of reading another one.
const swSmall = 16 << 20

// FlushSmall measures the small components with noted events while the run loop is reading a file (it is called from
// that read, which holds work). The component being read, large ones and the manifest wait for the read to end.
func (m *swModule) FlushSmall() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.gapOpen {
		return
	}
	for _, k := range sortedKeys(m.events) {
		e := m.events[k]
		var size int64
		for _, p := range e.comp.Paths {
			if st, err := os.Stat(p); err == nil {
				size += st.Size()
			}
		}
		if e.comp.ID == m.inv.reading || size > swSmall {
			continue
		}
		delete(m.events, k)
		if c, ok := m.current(k, e.comp); ok {
			m.inv.measureOne(c, e.count-1, e.atMs, nil)
		}
	}
}

func sortedKeys(events map[string]*swPendingEvent) []string {
	keys := make([]string, 0, len(events))
	for k := range events {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (m *swModule) queue(path string, atMs int64) {
	if !m.inv.enabled {
		return
	}
	if filepath.Clean(path) == filepath.Clean(m.cfg.ManifestPath) {
		m.reload = true
		return
	}
	for _, c := range m.inv.componentsFor(path) {
		if m.events == nil {
			m.events = map[string]*swPendingEvent{}
		}
		e := m.events[swKey(c)]
		if e == nil {
			e = &swPendingEvent{comp: c}
			m.events[swKey(c)] = e
		}
		e.count++
		if atMs > e.atMs {
			e.atMs = atMs
		}
	}
}

func (m *swModule) flush() {
	events, reload := m.events, m.reload
	m.events, m.reload = nil, false
	if m.gapOpen { // the full rescan after the queue_full gap covers these
		return
	}
	if reload {
		m.inv.scan(false, m.yieldLoop)
	}
	for _, k := range sortedKeys(events) {
		e := events[k]
		if c, ok := m.current(k, e.comp); ok { // as the manifest now names it; gone after a reload: skip
			m.inv.reading = c.ID
			m.inv.measureOne(c, e.count-1, e.atMs, m.yieldLoop)
			m.inv.reading = ""
		}
	}
	m.writeStatus()
}

// current finds the component with key k in the manifest as it is now.
func (m *swModule) current(k string, was swComponent) (swComponent, bool) {
	for _, p := range was.Paths {
		for _, c := range m.inv.componentsFor(p) {
			if swKey(c) == k {
				return c, true
			}
		}
	}
	return swComponent{}, false
}

// Overflow: the kernel dropped watch events. Changes may have been missed, so it is a gap (watch_overflow)
// and every component is measured again at once.
func (m *swModule) Overflow() {
	m.begin()
	defer m.end()
	if !m.inv.enabled {
		return
	}
	m.events, m.reload = nil, false
	now := m.cfg.Now().UnixMilli()
	comps := []any{}
	if m.inv.manifest != nil {
		for _, c := range m.inv.manifest.Components {
			comps = append(comps, c.ID)
		}
	}
	m.inv.emitEntry(map[string]any{"entry": "gap", "measured_at_ms": now,
		"gap": map[string]any{"start_ms": now, "end_ms": now, "reason": "watch_overflow", "components": comps}})
	if m.gapOpen {
		m.fullRescan = true
		return
	}
	m.inv.scan(true, m.yieldLoop)
	m.writeStatus()
}

func writeAtomic(path string, b []byte) {
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	tmp := path + ".tmp"
	if os.WriteFile(tmp, b, 0o644) == nil {
		_ = os.Rename(tmp, path)
	}
}
