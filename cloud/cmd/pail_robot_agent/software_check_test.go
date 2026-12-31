// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// T-DP4: `pail_robot_agent --check-software` tells the manufacturer, before the agent is restarted, whether the
// manifest is right and whether the service can read what it names. It changes and sends nothing.
package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type checkFx struct {
	t             *testing.T
	dir, manifest string
}

func newCheckFx(t *testing.T, components string) *checkFx {
	t.Helper()
	f := &checkFx{t: t, dir: t.TempDir()}
	// on Linux the test's own folder is under /tmp, which the check rightly calls hidden; that one entry is left out
	// here (TestCheckSoftwarePlacesTheServiceCannotSee reads the list as it is)
	all := swHiddenDirs
	t.Cleanup(func() { swHiddenDirs = all })
	swHiddenDirs = nil
	for _, d := range all {
		if !strings.HasPrefix(f.dir, d+"/") {
			swHiddenDirs = append(swHiddenDirs, d)
		}
	}
	f.manifest = filepath.Join(f.dir, "oem_software.yaml")
	body := "version: 2\nrobot_id: robot-01\nmachine_serial: AMR-1\ncomponents:\n" + strings.ReplaceAll(components, "@", f.dir)
	if err := os.WriteFile(f.manifest, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *checkFx) file(name, body string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, name), []byte(body), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *checkFx) run(robot string) (int, string) {
	var out bytes.Buffer
	rc := checkSoftware(&out, f.manifest, robot, "/opt/oem/bin", func(swComponent) swRunning { return swRunning{State: "reported", Version: "3.2.1"} })
	return rc, out.String()
}

const checkFw = "  - {id: fw, kind: software, required: true, paths: [\"@/fw.bin\"]}\n"

func wantCheck(t *testing.T, name string, rc, want int, out string, must ...string) {
	t.Helper()
	if rc != want {
		t.Errorf("%s: exit %d, want %d\n%s", name, rc, want, out)
	}
	for _, m := range must {
		if !strings.Contains(out, m) {
			t.Errorf("%s: no %q in\n%s", name, m, out)
		}
	}
}

func TestCheckSoftware(t *testing.T) {
	f := newCheckFx(t, checkFw)
	f.file("fw.bin", "firmware")
	rc, out := f.run("robot-01")
	wantCheck(t, "good", rc, 0, out, "OK fw: ", sha([]byte("firmware")), "machine AMR-1")

	f = newCheckFx(t, checkFw)
	rc, out = f.run("robot-01")
	wantCheck(t, "required file missing", rc, 1, out, "FAIL fw: ", "fw.bin does not exist")

	f = newCheckFx(t, "  - {id: notes, kind: config, required: false, paths: [\"@/notes.txt\"]}\n")
	rc, out = f.run("robot-01")
	wantCheck(t, "optional file missing", rc, 0, out, "WARN notes: ")

	f = newCheckFx(t, checkFw)
	f.file("fw.bin", "firmware")
	if os.Geteuid() != 0 {
		if err := os.Chmod(filepath.Join(f.dir, "fw.bin"), 0); err != nil {
			t.Fatal(err)
		}
		rc, out = f.run("robot-01")
		wantCheck(t, "unreadable", rc, 1, out, "FAIL fw: ", "fw.bin cannot be read")
	}

	// of several files, each problem is named
	f = newCheckFx(t, "  - {id: fw, kind: software, required: true, paths: [\"@/a\", \"@/b\", \"@/c\"]}\n")
	f.file("b", "x")
	rc, out = f.run("robot-01")
	wantCheck(t, "several files", rc, 1, out, "/a does not exist", "/c does not exist")
}

func TestCheckSoftwarePlacesTheServiceCannotSee(t *testing.T) {
	all := swHiddenDirs
	for _, p := range []string{"/home/robot/fw.bin", "/root/fw.bin", "/run/user/1000/fw", "/tmp/fw.bin", "/var/tmp/fw.bin"} {
		f := newCheckFx(t, "  - {id: fw, kind: software, required: true, paths: [\""+p+"\"]}\n")
		swHiddenDirs = all
		rc, out := f.run("robot-01")
		wantCheck(t, p, rc, 1, out, "FAIL fw: "+p+" is in a folder the service cannot see")
	}
	f := newCheckFx(t, "  - {id: fw, kind: software, required: true, paths: [\"/homestead/fw.bin\"]}\n")
	if _, out := f.run("robot-01"); strings.Contains(out, "cannot see") {
		t.Errorf("/homestead is not /home:\n%s", out)
	}
}

func TestCheckSoftwareManifestItself(t *testing.T) {
	f := newCheckFx(t, checkFw)
	f.file("fw.bin", "firmware")
	rc, out := f.run("robot-02")
	wantCheck(t, "another robot", rc, 2, out, "REFUSED", "robot-01", "robot-02")
	rc, out = f.run("")
	wantCheck(t, "robot name unknown", rc, 0, out, "OK fw: ", "robot name was not compared")
	f = newCheckFx(t, "  - {id: fw, kind: gadget, required: true, paths: [\"/x\"]}\n")
	rc, out = f.run("robot-01")
	wantCheck(t, "bad kind", rc, 2, out, "REFUSED", "gadget")
	f.manifest = filepath.Join(f.dir, "none.yaml")
	rc, out = f.run("robot-01")
	wantCheck(t, "no manifest", rc, 2, out, "REFUSED", "none.yaml")
}

func TestCheckSoftwareRunningVersion(t *testing.T) {
	f := newCheckFx(t, "  - {id: fw, kind: software, required: true, paths: [\"@/fw.bin\"], readback: {exec: /opt/oem/bin/v}}\n")
	f.file("fw.bin", "firmware")
	rc, out := f.run("robot-01")
	wantCheck(t, "version read", rc, 0, out, "OK fw: ", "running version 3.2.1")
	var b bytes.Buffer
	rc = checkSoftware(&b, f.manifest, "robot-01", "/opt/oem/bin", func(swComponent) swRunning { return swRunning{State: "unavailable"} })
	wantCheck(t, "version not read", rc, 0, b.String(), "WARN fw: ", "/opt/oem/bin/v")
}

// The command line: the word is taken before anything of the service starts, and a wrong line is 64.
func TestCheckSoftwareCommandLine(t *testing.T) {
	f := newCheckFx(t, checkFw)
	f.file("fw.bin", "firmware")
	var b bytes.Buffer
	if rc, taken := softwareCheckCommand([]string{"--check-software", f.manifest}, &b, func(string) string { return "" }); !taken || rc != 0 {
		t.Errorf("rc=%d taken=%v\n%s", rc, taken, b.String())
	}
	if rc, taken := softwareCheckCommand([]string{"--check-software", "a", "b"}, &b, func(string) string { return "" }); !taken || rc != 64 {
		t.Errorf("two manifests: rc=%d taken=%v", rc, taken)
	}
	for _, args := range [][]string{nil, {"other"}} {
		if _, taken := softwareCheckCommand(args, &b, func(string) string { return "" }); taken {
			t.Errorf("%v taken", args)
		}
	}
}

// PAIL_SOFTWARE_GROUP: a name of this system, or a number where names are unknown (a container).
func TestSoftwareGroup(t *testing.T) {
	if g := swGroupID("4321"); g != 4321 {
		t.Errorf("number: %d", g)
	}
	for _, v := range []string{"no-such-group-here", "-5", ""} {
		if g := swGroupID(v); g != -1 {
			t.Errorf("%q: %d, want -1", v, g)
		}
	}
}

// Without a manifest the module offers no status files: a file nobody updates would tell the manufacturer's programs a
// state that is long past. Files left by an earlier run, when the module was on, go too.
func TestNoStatusFilesWithoutAManifest(t *testing.T) {
	dir := t.TempDir()
	status := filepath.Join(dir, "status")
	if err := os.MkdirAll(status, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"software_local.json", "software_status.json", "other.txt"} {
		if err := os.WriteFile(filepath.Join(status, n), []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := startSoftwareInventory(ctx, swRunConfig{RobotID: "robot-01", ManifestPath: filepath.Join(dir, "none.yaml"), StateDir: dir, StatusDir: status,
		SockGID: -1, Client: &fakeSWIssuer{}, DrainEvery: 10 * time.Millisecond})
	r.Wait()
	left, _ := os.ReadDir(status)
	if len(left) != 1 || left[0].Name() != "other.txt" {
		t.Fatalf("left in the status folder: %v", left)
	}
}

// While the module is off there is nothing it fails to observe, so a restart reports no gap. When it was on, went off
// and comes back, one gap covers the whole time since it last observed.
func TestGapsAreReportedOnlyWhileTheModuleIsOn(t *testing.T) {
	f := newSWFx(t)
	state := t.TempDir()
	start := func(manifest string) []map[string]any {
		iss := &fakeSWIssuer{}
		ctx, cancel := context.WithCancel(context.Background())
		r := startSoftwareInventory(ctx, swRunConfig{RobotID: "robot-01", ManifestPath: manifest, ReadbackDir: f.bin, StateDir: state, SockGID: -1, Client: iss,
			DrainEvery: 10 * time.Millisecond, IntervalOverride: time.Hour})
		swWaitFor(t, "the module record", func() bool {
			for _, e := range iss.entries() {
				if e["entry"] == "module" {
					return true
				}
			}
			return false
		})
		cancel()
		r.Wait()
		var gaps []map[string]any
		for _, e := range iss.entries() {
			if e["entry"] == "gap" {
				gaps = append(gaps, e)
			}
		}
		return gaps
	}
	off, on := filepath.Join(state, "none.yaml"), f.manifest
	if g := append(start(off), start(off)...); len(g) != 0 {
		t.Fatalf("off, restarted: %v", g)
	}
	if g := start(on); len(g) != 0 {
		t.Fatalf("on for the first time: %v", g)
	}
	last, err := os.ReadFile(filepath.Join(state, "software_alive"))
	if err != nil {
		t.Fatal(err)
	}
	if g := start(off); len(g) != 0 {
		t.Fatalf("switched off: %v", g)
	}
	g := start(on)
	if len(g) != 1 || fmt.Sprintf("%.0f", g[0]["gap"].(map[string]any)["start_ms"]) != strings.TrimSpace(string(last)) {
		t.Fatalf("on again: %v, want one gap from %s", g, last)
	}
}
