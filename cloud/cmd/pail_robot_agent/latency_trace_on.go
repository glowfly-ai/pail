//go:build pail_latency_trace

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// G61 (0.2.8): the robot agent's side of the latency breakdown, in measurement builds only
// (go build -tags pail_generated,pail_latency_trace). Each GetActiveToken the gate makes is recorded with its
// entry and return times on CLOCK_MONOTONIC (comparable with the gate's trace in the same machine) and whether
// the answer came from the kept window or from the Issuer. Records go through a buffered channel; a goroutine
// writes them every 200 ms. A full channel drops the record and counts it.

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

type latencyRecord struct {
	in, out, inWall int64
	served, status  string
}

var (
	latencyCh      = make(chan latencyRecord, 65536)
	latencyDropped atomic.Int64
	latencyOnce    sync.Once
)

func latencyMonoNs() int64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return ts.Nano()
}

func latencyTraceBegin() (int64, int64) {
	latencyOnce.Do(func() { go latencyTraceWriter() })
	return latencyMonoNs(), time.Now().UnixNano()
}

func latencyTraceAgent(in, inWall int64, served string, err error) {
	st := "OK"
	if err != nil {
		st = "ERROR"
	}
	select {
	case latencyCh <- latencyRecord{in: in, out: latencyMonoNs(), inWall: inWall, served: served, status: st}:
	default:
		latencyDropped.Add(1)
	}
}

func latencyTraceWriter() {
	path := os.Getenv("PAIL_LATENCY_TRACE_AGENT_FILE")
	if path == "" {
		path = "/var/log/pail_blackbox/lat/agent.csv"
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o777)
	f, err := os.Create(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "PAIL_LATENCY_TRACE: cannot open %s: %v — agent trace off\n", path, err)
		return
	}
	w := bufio.NewWriter(f)
	fmt.Fprintf(w, "# clock_pair %d %d\nt_in,t_out,t_in_wall_ns,served,status\n", latencyMonoNs(), time.Now().UnixNano())
	t := time.NewTicker(200 * time.Millisecond)
	for range t.C {
		for drained := false; !drained; {
			select {
			case r := <-latencyCh:
				fmt.Fprintf(w, "%d,%d,%d,%s,%s\n", r.in, r.out, r.inWall, r.served, r.status)
			default:
				drained = true
			}
		}
		fmt.Fprintf(w, "# dropped %d\n", latencyDropped.Load())
		_ = w.Flush()
	}
}
