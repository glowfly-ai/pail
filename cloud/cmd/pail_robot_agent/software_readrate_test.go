// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// 1.1.9 supplement slice S6d setting (function LLD v3 §3.2 R-B13, §10): PAIL_SOFTWARE_READ_RATE sets the read
// cap in MiB/s (1..1024, default 20); a value outside that is a configuration refusal (exit 78), like the
// agent's other number settings.
package main

import (
	"context"
	"testing"
	"time"
)

func TestSWL_ReadRateSetting(t *testing.T) {
	for v, want := range map[string]int64{"": 20 << 20, "1": 1 << 20, "5": 5 << 20, "1024": 1024 << 20} {
		got, err := swReadRateSetting(v)
		if err != nil || got != want {
			t.Errorf("%q: %d, %v (want %d)", v, got, err, want)
		}
	}
	for _, v := range []string{"0", "-1", "fast", "1.5", "1025", " 5"} {
		if _, err := swReadRateSetting(v); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
}

func TestSWL_RunAppliesTheReadRate(t *testing.T) {
	old := swReadBytesPerSec
	defer func() { swReadBytesPerSec = old }()
	f := newSWFx(t)
	ctx, cancel := context.WithCancel(context.Background())
	r := startSoftwareInventory(ctx, swRunConfig{RobotID: "robot-01", ManifestPath: f.manifest, ReadbackDir: f.bin,
		StateDir: t.TempDir(), DrainEvery: 20 * time.Millisecond, IntervalOverride: time.Hour, Client: &fakeSWIssuer{},
		ReadBytesPerSec: 3 << 20})
	cancel()
	r.Wait()
	if swReadBytesPerSec != 3<<20 {
		t.Fatalf("read cap %d, want 3 MiB/s", swReadBytesPerSec)
	}
}

func TestSWL_MalformedReadRateIsRefused(t *testing.T) {
	f := completeStartFiles(t)
	wantRefused(t, runAgent(t, f.env(freePort(t), "PAIL_SOFTWARE_READ_RATE=fast"), 15*time.Second, nil), "PAIL_SOFTWARE_READ_RATE")
}
