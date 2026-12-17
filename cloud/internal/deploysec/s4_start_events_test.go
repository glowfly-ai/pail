// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package deploysec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The start-up refusal tests judge on events (exit, a "listening" line), not on time.
// These controls pin the two events with stand-in executables.

func h05Script(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "stand-in")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// S6: an executable that opens a listener instead of refusing is failed at once, not after the bound.
func TestH05StartFailsAtOnceOnAListener(t *testing.T) {
	began := time.Now()
	_, out, err := h05Run(h05Script(t, "printf 'northbound listening on 127.0.0.1:9\\n'; sleep 30"), nil, t.TempDir(), 60*time.Second)
	if err == nil || !strings.Contains(err.Error(), "listener") {
		t.Fatalf("want a listener failure, got err=%v out=%q", err, out)
	}
	if took := time.Since(began); took > 10*time.Second {
		t.Fatalf("the listener was reported after %v, not at once", took)
	}
}

// A refusal is an exit: its code and output come back for the caller to judge.
func TestH05StartReturnsTheRefusalExit(t *testing.T) {
	rc, out, err := h05Run(h05Script(t, "echo 'PAIL PREFLIGHT FAIL: S41 stand-in'; exit 78"), nil, t.TempDir(), 60*time.Second)
	if err != nil || rc != 78 || !strings.Contains(out, "S41") {
		t.Fatalf("rc=%d err=%v out=%q", rc, err, out)
	}
}

// A start that neither exits nor listens is ended at the bound and reported.
func TestH05StartBoundsASilentStart(t *testing.T) {
	_, _, err := h05Run(h05Script(t, "sleep 30"), nil, t.TempDir(), time.Second)
	if err == nil || !strings.Contains(err.Error(), "neither refused nor listening") {
		t.Fatalf("want the bound error, got %v", err)
	}
}
