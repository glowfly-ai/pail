// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// The queue of the action records: its own file, apart from the decision reports. One line is one record together with
// the observer's number for it, written and synced before the observer is told "ok". So a record that is stored is also
// known, and the same record sent again is not stored twice, whatever stopped in between.

var errACFull = errors.New("the queue is full")

const (
	acQueueReserve = 64 << 10 // room above the cap for the agent's own records, so a full queue can say that it is full
	acSeenKept     = 1024
)

type acLine struct {
	Seq  uint64          `json:"seq,omitempty"`
	Boot string          `json:"boot,omitempty"`
	Run  string          `json:"run,omitempty"` // the observer's run and number; empty for the agent's own records
	N    uint64          `json:"n,omitempty"`
	H    string          `json:"h,omitempty"`
	Told bool            `json:"told,omitempty"` // a conflict on this number has been recorded
	Rec  json.RawMessage `json:"rec,omitempty"`  // absent: recorded by the issuer, kept only to know it again
}

type acQueue struct {
	mu    sync.Mutex
	path  string
	cap   int
	f     *os.File
	wait  []acLine // not yet recorded by the issuer
	bytes int
	seen  []acLine // the last acSeenKept numbers of the observer, without their records
}

// acQueueAppend is a test seam (a full disk).
var acQueueAppend = acAppendSync

func acAppendSync(f *os.File, b []byte) error {
	if _, err := f.Write(b); err != nil {
		return err
	}
	return f.Sync()
}

func openACQueue(path string, capBytes int) (q *acQueue, existed bool, err error) {
	q = &acQueue{path: path, cap: capBytes}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false, err
	}
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	existed = err == nil
	for _, l := range bytes.Split(b, []byte("\n")) {
		var x acLine
		if len(l) == 0 || json.Unmarshal(l, &x) != nil {
			continue // a torn last line of a power cut: nobody was told that it is stored
		}
		if len(x.Rec) > 0 {
			q.wait = append(q.wait, x)
			q.bytes += len(x.Rec)
		}
		q.know(x)
	}
	return q, existed, q.rewrite()
}

func (q *acQueue) know(x acLine) {
	if x.Run == "" {
		return
	}
	x.Rec = nil
	for i := range q.seen {
		if q.seen[i].Run == x.Run && q.seen[i].N == x.N {
			q.seen[i] = x
			return
		}
	}
	q.seen = append(q.seen, x)
	if len(q.seen) > acSeenKept {
		q.seen = append([]acLine(nil), q.seen[len(q.seen)-acSeenKept:]...)
	}
}

func acEncode(x acLine) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false) // the observer's bytes stay as they are
	_ = e.Encode(x)
	return b.Bytes()
}

// rewrite puts the queue file in order (after a delivery, at the start): temporary file, sync, rename.
func (q *acQueue) rewrite() error {
	tmp, err := os.CreateTemp(filepath.Dir(q.path), ".queue-*")
	if err != nil {
		return err
	}
	w := bufio.NewWriter(tmp)
	waiting := map[string]map[uint64]bool{}
	for _, x := range q.wait {
		if x.Run != "" {
			if waiting[x.Run] == nil {
				waiting[x.Run] = map[uint64]bool{}
			}
			waiting[x.Run][x.N] = true
		}
	}
	for _, x := range q.seen {
		if !waiting[x.Run][x.N] {
			w.Write(acEncode(x))
		}
	}
	for _, x := range q.wait {
		w.Write(acEncode(x))
	}
	if err = w.Flush(); err == nil {
		err = tmp.Sync()
	}
	if err == nil {
		err = os.Rename(tmp.Name(), q.path)
	}
	if err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if d, err := os.Open(filepath.Dir(q.path)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	if q.f != nil {
		q.f.Close()
	}
	q.f = tmp // appended to from here on
	return nil
}

func acHash(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func (q *acQueue) append(x acLine, limit int) error {
	if q.bytes+len(x.Rec) > limit {
		return errACFull
	}
	end, err := q.f.Seek(0, 1)
	if err != nil {
		return err
	}
	if err := acQueueAppend(q.f, acEncode(x)); err != nil {
		_ = q.f.Truncate(end) // half a line must not stand before the next one
		_, _ = q.f.Seek(end, 0)
		return err
	}
	q.wait = append(q.wait, x)
	q.bytes += len(x.Rec)
	q.know(x)
	return nil
}

// batch is the oldest records of one agent start, at most 64.
func (q *acQueue) batch() (boot string, out []acLine) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, x := range q.wait {
		if len(out) == 0 {
			boot = x.Boot
		}
		if x.Boot != boot || len(out) == 64 {
			break
		}
		out = append(out, x)
	}
	return boot, out
}

// recorded: the issuer has every record of boot up to seq. It says how many left the queue.
func (q *acQueue) recorded(boot string, seq uint64) (int, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	keep, n := q.wait[:0:0], 0
	for _, x := range q.wait {
		if x.Boot == boot && x.Seq <= seq {
			q.bytes -= len(x.Rec)
			n++
			continue
		}
		keep = append(keep, x)
	}
	q.wait = keep
	return n, q.rewrite()
}

// replace puts rec in place of the record of boot with number seq; the observer's run, number and hash stay, so a
// resend of the first content is still known (0.2.11, list row 145).
func (q *acQueue) replace(boot string, seq uint64, rec json.RawMessage) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i, x := range q.wait {
		if x.Boot == boot && x.Seq == seq {
			q.bytes += len(rec) - len(x.Rec)
			q.wait[i].Rec = append(json.RawMessage(nil), rec...)
			if err := q.rewrite(); err != nil { // the record is not given up while its replacement is not on the disk
				q.bytes -= len(rec) - len(x.Rec)
				q.wait[i] = x
				return err
			}
			return nil
		}
	}
	return fmt.Errorf("no record %d of boot %s in the queue", seq, boot)
}

// remove takes the record of boot with number seq out of the queue.
func (q *acQueue) remove(boot string, seq uint64) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i, x := range q.wait {
		if x.Boot == boot && x.Seq == seq {
			was := q.wait
			q.bytes -= len(x.Rec)
			q.wait = append(q.wait[:i:i], q.wait[i+1:]...)
			if err := q.rewrite(); err != nil {
				q.bytes += len(x.Rec)
				q.wait = was
				return err
			}
			return nil
		}
	}
	return fmt.Errorf("no record %d of boot %s in the queue", seq, boot)
}

func (q *acQueue) Len() int { q.mu.Lock(); defer q.mu.Unlock(); return len(q.wait) }

func (q *acQueue) Close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.f != nil {
		q.f.Close()
		q.f = nil
	}
}
