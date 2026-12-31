// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// 1.1.9 supplement slice S6d run checks. A manifest that is there but refused (another robot, a bad readback)
// is recorded as manifest_rejected and the module keeps running on the default intervals, so a corrected
// manifest is picked up — the agent must not stop (found in S6d: the run read the refused manifest's interval
// and crashed). And the agent passes PAIL_SOFTWARE_READ_RATE through to the module.
package main

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSR_RejectedManifestKeepsRunning(t *testing.T) {
	f := newSWFx(t)
	f.setManifest(t, f.manifestText("robot-99", "plc-main", true))
	iss := &fakeSWIssuer{}
	ctx, cancel := context.WithCancel(context.Background())
	r := startSoftwareInventory(ctx, swRunConfig{RobotID: "robot-01", ManifestPath: f.manifest, ReadbackDir: f.bin,
		StateDir: t.TempDir(), DrainEvery: 20 * time.Millisecond, IntervalOverride: 30 * time.Millisecond, Client: iss})
	defer func() { cancel(); r.Wait() }()
	swWaitFor(t, "the rejection", func() bool {
		for _, e := range iss.entries() {
			if m, ok := e["module"].(map[string]any); ok && m["state"] == "manifest_rejected" {
				return true
			}
		}
		return false
	})
	f.setManifest(t, f.manifestText("robot-01", "plc-main", true))
	swWaitFor(t, "the corrected manifest", func() bool {
		for _, e := range iss.entries() {
			if e["component_id"] == "safety_plc_fw" && e["change"] == "initial" {
				return true
			}
		}
		return false
	})
}

func TestSWL_AgentPassesTheReadRate(t *testing.T) {
	f := completeStartFiles(t)
	d, _ := os.MkdirTemp("/tmp", "swrate")
	defer os.RemoveAll(d)
	man := filepath.Join(d, "oem_software.yaml")
	_ = os.WriteFile(man, []byte("version: 2\nrobot_id: someone-else\ncomponents: []\n"), 0o600)
	r := runAgent(t, f.env(freePort(t), "PAIL_SOFTWARE_READ_RATE=7", "PAIL_OEM_SOFTWARE_MANIFEST="+man,
		"PAIL_SOFTWARE_STATUS_DIR="+d, "PAIL_SOFTWARE_SOCK="+filepath.Join(d, "s.sock")), 4*time.Second, nil)
	if r.exitCode != -1 {
		t.Fatalf("the agent ended (exit %d)\n%s", r.exitCode, r.output)
	}
	if !strings.Contains(r.output, "software inventory: on") || !strings.Contains(r.output, "read cap 7 MiB/s") {
		t.Fatalf("no module line with the read cap\n%s", r.output)
	}
}

// The manifest's own intervals are used when it is valid.
func TestSR_ManifestIntervalsAreUsed(t *testing.T) {
	f := newSWFx(t)
	f.setManifest(t, strings.Replace(strings.Replace(f.manifestText("robot-01", "plc-main", true),
		"interval_s: 60", "interval_s: 7", 1), "full_rescan_h: 24", "full_rescan_h: 5", 1))
	var buf strings.Builder
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	ctx, cancel := context.WithCancel(context.Background())
	r := startSoftwareInventory(ctx, swRunConfig{RobotID: "robot-01", ManifestPath: f.manifest, ReadbackDir: f.bin,
		StateDir: t.TempDir(), DrainEvery: time.Hour, Client: &fakeSWIssuer{}})
	cancel()
	r.Wait()
	if !strings.Contains(buf.String(), "interval 7s, full rescan 5h0m0s") {
		t.Fatalf("log: %s", buf.String())
	}
}
