// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// startSoftwareInventory runs the software_inventory module inside the agent (1.1.9 supplement, function
// LLD v3 v3 A). No new process, certificate or connection: it reports over the agent's issuer connection
// and keeps its own queue file under the agent's state directory. Without a manifest it sends one
// "disabled" record and leaves nothing running.

const (
	swQueueCap      = 8 << 20
	swHeartbeatEach = 15 * time.Minute
	swAliveEach     = time.Minute
	swStatusEach    = time.Second
)

type swRunConfig struct {
	RobotID, ManifestPath, ReadbackDir string
	StateDir, StatusDir, SockPath      string
	SockGID                            int // the group that may declare work; -1: no such group (swGroupID)
	Client                             swReportClient
	DrainEvery                         time.Duration
	IntervalOverride                   time.Duration // tests
	ReadBytesPerSec                    int64         // 0: the default (swReadRateSetting)
}

// swReadRateSetting reads PAIL_SOFTWARE_READ_RATE: whole MiB/s from 1 to 1024; empty is the default 20.
func swReadRateSetting(v string) (int64, error) {
	if v == "" {
		return 20 << 20, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 1024 {
		return 0, fmt.Errorf("PAIL_SOFTWARE_READ_RATE: invalid value %q (whole MiB/s, 1 to 1024)", v)
	}
	return int64(n) << 20, nil
}

type swRunner struct {
	wg   sync.WaitGroup
	mu   sync.Mutex
	idle bool
}

func (r *swRunner) Wait() { r.wg.Wait() }

// Idle: nothing of the module is running any more (a disabled module after its one record was sent).
func (r *swRunner) Idle() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.idle }

func newBootID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func startSoftwareInventory(ctx context.Context, cfg swRunConfig) *swRunner {
	r := &swRunner{}
	if cfg.DrainEvery <= 0 {
		cfg.DrainEvery = 5 * time.Second
	}
	if cfg.ReadBytesPerSec > 0 {
		swReadBytesPerSec = cfg.ReadBytesPerSec
	}
	if cfg.ReadbackDir == "" {
		cfg.ReadbackDir = "/opt/oem/bin"
	}
	q, err := openSWQueue(filepath.Join(cfg.StateDir, "software_queue"), swQueueCap)
	if err != nil {
		log.Printf("software inventory: queue %s unusable: %v — module not started", cfg.StateDir, err)
		r.idle = true
		return r
	}
	// change watcher (Linux): events are measured at once; without it the periodic scans still measure
	var w *swWatcher
	var wch <-chan swWatchEvent
	if swModuleEnabled(cfg.ManifestPath) {
		var werr error
		if w, werr = startSWWatcher(); werr != nil {
			log.Printf("software inventory: no change watcher (%v) — periodic scans only", werr)
			w = nil
		} else {
			wch = w.Events()
		}
	}
	m := newSWModule(swModuleConfig{RobotID: cfg.RobotID, BootID: newBootID(), ManifestPath: cfg.ManifestPath,
		ReadbackDir: cfg.ReadbackDir, StateDir: cfg.StateDir, StatusDir: cfg.StatusDir, Queue: q, Readback: swExecReadback,
		Reloaded: func(dirs []string) {
			if w != nil {
				w.Set(dirs)
			}
		}})
	m.open()
	if !swModuleEnabled(cfg.ManifestPath) {
		log.Printf("software inventory: no manifest at %s — module off (one disabled record)", cfg.ManifestPath)
		if w != nil {
			w.Close()
		}
		r.wg.Add(1)
		go func() { // send the one record, then end
			defer r.wg.Done()
			defer func() { r.mu.Lock(); r.idle = true; r.mu.Unlock() }()
			for q.Len() > 0 {
				if swDrain(ctx, cfg.Client, cfg.RobotID, q) == nil && q.Len() == 0 {
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(cfg.DrainEvery):
				}
			}
		}()
		return r
	}
	var sock *swSocket
	if cfg.SockPath != "" {
		if gid := cfg.SockGID; gid >= 0 {
			_ = os.MkdirAll(filepath.Dir(cfg.SockPath), 0o750)
			if s, err := startSWSocket(cfg.SockPath, gid, m); err == nil {
				sock = s
			} else {
				log.Printf("software inventory: declaration socket %s: %v", cfg.SockPath, err)
			}
		} else {
			log.Printf("software inventory: the group of PAIL_SOFTWARE_GROUP (default pail-oem) was not found — no declaration socket")
		}
	}
	// Events seen while the loop reads a file: small components are measured at once, the rest after the read.
	overflow := false
	note := func(ev swWatchEvent) {
		if ev.Overflow {
			overflow = true
		} else {
			m.Queue(ev.Path, ev.AtMs)
		}
	}
	noteAll := func() { // events already waiting are merged into one measurement per component (coalesced)
		for {
			select {
			case ev := <-wch:
				note(ev)
			default:
				return
			}
		}
	}
	m.interrupt = func() { noteAll(); m.FlushSmall() }
	settle := func() {
		for ctx.Err() == nil {
			switch {
			case overflow:
				overflow = false
				m.Overflow()
			case m.Waiting():
				m.Flush()
			default:
				return
			}
		}
	}
	r.wg.Add(2)
	go func() { // reports and status files: never behind a file being read
		defer r.wg.Done()
		drain, alive := time.NewTicker(cfg.DrainEvery), time.NewTicker(swAliveEach)
		status, beat := time.NewTicker(swStatusEach), time.NewTicker(swHeartbeatEach)
		defer drain.Stop()
		defer alive.Stop()
		defer status.Stop()
		defer beat.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-drain.C:
				if err := swDrain(ctx, cfg.Client, cfg.RobotID, q); err != nil && ctx.Err() == nil {
					log.Printf("software inventory: report: %v (kept %d)", err, q.Len())
				}
				m.AfterDrain()
			case <-alive.C:
				m.Alive()
			case <-status.C:
				m.WriteStatus()
			case <-beat.C:
				m.Heartbeat()
			}
		}
	}()
	go func() {
		defer r.wg.Done()
		// measuring runs on its own thread at nice 19 / I/O idle; the thread ends with this goroutine, so the
		// lowered priority never reaches the decision path (function LLD v3 §6)
		if err := swLowPriority(); err != nil {
			log.Printf("software inventory: low priority not set: %v", err)
		}
		if sock != nil {
			defer sock.Close()
		}
		if w != nil {
			defer w.Close()
		}
		m.measureFirst()
		interval, full := m.intervals()
		if cfg.IntervalOverride > 0 {
			interval = cfg.IntervalOverride
		}
		log.Printf("software inventory: on (manifest %s, interval %s, full rescan %s, read cap %d MiB/s)", cfg.ManifestPath, interval, full, swReadBytesPerSec>>20)
		scan := time.NewTicker(interval)
		defer scan.Stop()
		lastFull := time.Now()
		for {
			settle()
			select {
			case <-ctx.Done():
				return
			case <-scan.C:
				if m.FullRescanPending() || time.Since(lastFull) >= full {
					m.Scan(true)
					lastFull = time.Now()
				} else {
					m.Scan(false)
				}
			case ev := <-wch:
				note(ev)
				noteAll()
			}
		}
	}()
	return r
}

// intervals are the manifest's, or the defaults: a refused manifest has none (those of a manifest that becomes valid
// later take effect at the next start).
func (m *swModule) intervals() (interval, full time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	interval, full = time.Minute, 24*time.Hour
	if mf := m.inv.manifest; mf != nil {
		if mf.IntervalS > 0 {
			interval = time.Duration(mf.IntervalS) * time.Second
		}
		if mf.FullRescanH > 0 {
			full = time.Duration(mf.FullRescanH) * time.Hour
		}
	}
	return interval, full
}

// swOr is v, or def when v is empty (optional settings).
func swOr(v, def string) string {
	if v != "" {
		return v
	}
	return def
}

// swGroupID is the group of PAIL_SOFTWARE_GROUP: a name of this system, or a number where the name is unknown (a
// container). -1: there is no such group.
func swGroupID(v string) int {
	if n, err := strconv.Atoi(v); err == nil {
		if n < 0 {
			return -1
		}
		return n
	}
	if g, err := user.LookupGroup(v); err == nil {
		if n, err := strconv.Atoi(g.Gid); err == nil {
			return n
		}
	}
	return -1
}
