// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// 1.1.9 supplement slice S6a (function LLD v3 §3.1-3.6, v3 A; test LLD T-B1, T-B2, T-B7-2, T-I1, T-M1 core):
// the optional software_inventory module of the robot agent — manifest checks, measurement, change classes and
// the observations it hands to the report queue. The issuer judges; the module only measures and reports.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type swFx struct {
	dir, bin, manifest string
	clock              time.Time
	got                []map[string]any
	inv                *swInventory
	readback           map[string]swRunning
}

func newSWFx(t *testing.T) *swFx {
	t.Helper()
	d := t.TempDir()
	f := &swFx{dir: d, bin: filepath.Join(d, "oem", "bin"), clock: time.UnixMilli(1804000000000), readback: map[string]swRunning{}}
	_ = os.MkdirAll(f.bin, 0o755)
	_ = os.MkdirAll(filepath.Join(d, "opt"), 0o755)
	f.write("fw.bin", strings.Repeat("A", 1<<20))
	f.write("params.json", `{"speed":1}`)
	f.write("cfg/a.conf", "a=1")
	f.write("cfg/b.conf", "b=2")
	f.manifest = filepath.Join(d, "oem_software.yaml")
	f.setManifest(t, f.manifestText("robot-01", "plc-main", true))
	return f
}

func (f *swFx) path(rel string) string { return filepath.Join(f.dir, "opt", rel) }

func (f *swFx) write(rel, body string) {
	p := f.path(rel)
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	_ = os.WriteFile(p, []byte(body), 0o644)
}

func (f *swFx) manifestText(robot, controller string, withParams bool) string {
	s := "version: 2\nrobot_id: " + robot + "\nmachine_serial: \"AMR-2027-000123\"\ncontrollers:\n  - id: plc-main\n    model: \"Acme SafePLC 4\"\n  - id: plc-b\n    model: \"Acme SafePLC 5\"\ncomponents:\n" +
		"  - id: safety_plc_fw\n    name: \"Safety PLC firmware\"\n    kind: software\n    required: true\n    controller: " + controller + "\n    paths: [\"" + f.path("fw.bin") + "\"]\n" +
		"    readback:\n      exec: \"" + filepath.Join(f.bin, "plc_version") + "\"\n      args: [\"--json\"]\n      timeout_ms: 2000\n" +
		"  - id: cfg\n    kind: config\n    required: true\n    paths: [\"" + f.path("cfg/a.conf") + "\", \"" + f.path("cfg/b.conf") + "\"]\n"
	if withParams {
		s += "  - id: params\n    kind: config\n    required: false\n    paths: [\"" + f.path("params.json") + "\"]\n"
	}
	return s + "interval_s: 60\nfull_rescan_h: 24\n"
}

func (f *swFx) setManifest(t *testing.T, text string) {
	t.Helper()
	if err := os.WriteFile(f.manifest, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f *swFx) start(t *testing.T) {
	t.Helper()
	f.inv = newSWInventory(swInventoryConfig{
		RobotID: "robot-01", BootID: "boot-1", ManifestPath: f.manifest, ReadbackDir: f.bin,
		Now: func() time.Time { return f.clock },
		Readback: func(c swComponent) swRunning {
			if r, ok := f.readback[c.ID]; ok {
				return r
			}
			return swRunning{State: "unavailable"}
		},
		Emit: func(b []byte) {
			var m map[string]any
			if err := json.Unmarshal(b, &m); err != nil {
				t.Fatalf("emitted %q: %v", b, err)
			}
			f.got = append(f.got, m)
		},
	})
	f.inv.Start()
}

func (f *swFx) take() []map[string]any { g := f.got; f.got = nil; return g }

func obsOf(t *testing.T, recs []map[string]any, entry string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, r := range recs {
		if r["entry"] == entry {
			out = append(out, r)
		}
	}
	return out
}

func byID(t *testing.T, recs []map[string]any, id string) map[string]any {
	t.Helper()
	for _, r := range recs {
		if r["component_id"] == id {
			return r
		}
	}
	t.Fatalf("no observation for %s in %v", id, recs)
	return nil
}

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func layer(r map[string]any, k, f string) any { return r[k].(map[string]any)[f] }

// T-B2 start: the module entry, then one initial observation per component plus the manifest itself.
func TestSI_B2_StartEmitsModuleAndInitials(t *testing.T) {
	f := newSWFx(t)
	f.start(t)
	got := f.take()
	if len(got) == 0 || got[0]["entry"] != "module" || layer(got[0], "module", "state") != "enabled" {
		t.Fatalf("first record must be the module entry: %v", got)
	}
	comps := layer(got[0], "module", "components").([]any)
	if len(comps) != 3 {
		t.Fatalf("manifest components: %v", comps)
	}
	obs := obsOf(t, got, "observation")
	if len(obs) != 4 { // safety_plc_fw, cfg, params, oem_manifest
		t.Fatalf("initial observations: %d %v", len(obs), obs)
	}
	for _, o := range obs {
		if o["change"] != "initial" || o["robot_id"] != "robot-01" || o["boot_id"] != "boot-1" || o["machine_serial"] != "AMR-2027-000123" {
			t.Fatalf("initial: %v", o)
		}
	}
	fw := byID(t, obs, "safety_plc_fw")
	if layer(fw, "deployed", "state") != "present" || layer(fw, "deployed", "sha256") != sha([]byte(strings.Repeat("A", 1<<20))) {
		t.Fatalf("single-path component hashes the file: %v", fw)
	}
	// component hash rule: sorted "<path> NUL <file sha> LF" lines
	want := sha([]byte(f.path("cfg/a.conf") + "\x00" + sha([]byte("a=1")) + "\n" + f.path("cfg/b.conf") + "\x00" + sha([]byte("b=2")) + "\n"))
	if h := layer(byID(t, obs, "cfg"), "deployed", "sha256"); h != want {
		t.Fatalf("multi-path component hash %v, want %s", h, want)
	}
	mf, _ := os.ReadFile(f.manifest)
	if layer(byID(t, obs, "oem_manifest"), "deployed", "sha256") != sha(mf) {
		t.Fatal("the manifest itself is measured as oem_manifest")
	}
	var seqs []float64
	for _, r := range got {
		seqs = append(seqs, r["seq"].(float64))
	}
	for i, s := range seqs {
		if s != float64(i+1) {
			t.Fatalf("seq from 1 without holes: %v", seqs)
		}
	}
}

// T-B2 steady state: rescans without change emit nothing; a one-byte change emits one modified.
func TestSI_B2_RescansAndOneChange(t *testing.T) {
	f := newSWFx(t)
	f.start(t)
	f.take()
	for i := 0; i < 3; i++ {
		f.clock = f.clock.Add(time.Minute)
		f.inv.Scan(false)
	}
	f.clock = f.clock.Add(24 * time.Hour)
	f.inv.Scan(true)
	if got := f.take(); len(got) != 0 {
		t.Fatalf("no change, no records: %v", got)
	}
	f.write("fw.bin", strings.Repeat("A", 1<<20-1)+"B")
	f.inv.Scan(false)
	got := f.take()
	if len(got) != 1 || got[0]["change"] != "modified" || got[0]["component_id"] != "safety_plc_fw" {
		t.Fatalf("one byte: %v", got)
	}
	if layer(got[0], "deployed", "prev_sha256") != sha([]byte(strings.Repeat("A", 1<<20))) {
		t.Fatalf("prev hash: %v", got[0])
	}
	// T-B7-2: the same bytes written again is no change
	f.write("fw.bin", strings.Repeat("A", 1<<20-1)+"B")
	f.inv.Scan(true)
	if got := f.take(); len(got) != 0 {
		t.Fatalf("same bytes again: %v", got)
	}
}

// T-I1: change classes and the running layer.
func TestSI_I1_ChangeClassesAndRunning(t *testing.T) {
	f := newSWFx(t)
	orig := strings.Repeat("A", 1<<20)
	f.readback["safety_plc_fw"] = swRunning{State: "reported", Version: "3.1.0", SHA256: sha([]byte(orig))}
	f.start(t)
	if layer(byID(t, obsOf(t, f.take(), "observation"), "safety_plc_fw"), "running", "state") != "confirmed" {
		t.Fatal("running hash equal to deployed is confirmed")
	}
	f.write("fw.bin", "partial")
	f.inv.Scan(false)
	f.write("fw.bin", orig)
	f.inv.Scan(false)
	got := f.take()
	if len(got) != 2 || got[0]["change"] != "modified" || got[1]["change"] != "restored" {
		t.Fatalf("partial write then revert: %v", got)
	}
	if layer(got[0], "running", "state") != "mismatch" {
		t.Fatalf("running old version under new files: %v", got[0])
	}
	f.readback["safety_plc_fw"] = swRunning{State: "unavailable"}
	f.write("fw.bin", "v3.2.1")
	f.inv.Scan(false)
	if o := f.take()[0]; layer(o, "running", "state") != "unavailable" {
		t.Fatalf("readback failing (before reboot): %v", o)
	}
	_ = os.Remove(f.path("params.json"))
	f.inv.Scan(false)
	if o := f.take()[0]; o["change"] != "removed" || layer(o, "deployed", "state") != "absent" {
		t.Fatalf("removed: %v", o)
	}
}

// T-I1 last row and T-C3-3: a controller swap is a new target (initial) and the old one retired; a component
// dropped from the manifest is retired. The manifest change itself is a modified oem_manifest.
func TestSI_I1_ControllerSwapAndRetired(t *testing.T) {
	f := newSWFx(t)
	f.start(t)
	f.take()
	f.setManifest(t, f.manifestText("robot-01", "plc-b", false))
	f.inv.Scan(false)
	got := f.take()
	if obsOf(t, got, "module") == nil {
		t.Fatalf("a manifest change reports the module again: %v", got)
	}
	obs := obsOf(t, got, "observation")
	if byID(t, obs, "oem_manifest")["change"] != "modified" {
		t.Fatalf("manifest change: %v", obs)
	}
	var fwNew, fwOld, params map[string]any
	for _, o := range obs {
		switch {
		case o["component_id"] == "safety_plc_fw" && o["controller"] == "plc-b":
			fwNew = o
		case o["component_id"] == "safety_plc_fw" && o["controller"] == "plc-main":
			fwOld = o
		case o["component_id"] == "params":
			params = o
		}
	}
	if fwNew == nil || fwNew["change"] != "initial" || fwOld == nil || fwOld["retired"] != true || params == nil || params["retired"] != true {
		t.Fatalf("swap/retire: new=%v old=%v params=%v", fwNew, fwOld, params)
	}
}

// T-B1: a manifest that names another robot, repeats an id, runs a readback outside the allowed directory or
// through a shell is refused with its reason; nothing of it is measured except the manifest file itself.
func TestSI_B1_ManifestRefusals(t *testing.T) {
	cases := map[string]func(f *swFx) string{
		"other robot": func(f *swFx) string { return f.manifestText("robot-02", "plc-main", true) },
		"duplicate id": func(f *swFx) string {
			return strings.Replace(f.manifestText("robot-01", "plc-main", true), "id: params", "id: cfg", 1)
		},
		"outside bin": func(f *swFx) string {
			return strings.Replace(f.manifestText("robot-01", "plc-main", true), filepath.Join(f.bin, "plc_version"), "/usr/bin/plc_version", 1)
		},
		"shell string": func(f *swFx) string {
			return strings.Replace(f.manifestText("robot-01", "plc-main", true), "plc_version\"", "plc_version; reboot\"", 1)
		},
		"version": func(f *swFx) string {
			return strings.Replace(f.manifestText("robot-01", "plc-main", true), "version: 2", "version: 1", 1)
		},
		"no such ctrl": func(f *swFx) string { return f.manifestText("robot-01", "plc-zzz", true) },
		"not yaml":     func(*swFx) string { return "[[[" },
	}
	for name, mk := range cases {
		f := newSWFx(t)
		f.setManifest(t, mk(f))
		f.start(t)
		got := f.take()
		mods := obsOf(t, got, "module")
		if len(mods) != 1 || layer(mods[0], "module", "state") != "manifest_rejected" || layer(mods[0], "module", "reason") == "" {
			t.Errorf("%s: module %v", name, mods)
			continue
		}
		obs := obsOf(t, got, "observation")
		if len(obs) != 1 || obs[0]["component_id"] != "oem_manifest" {
			t.Errorf("%s: only the manifest is measured: %v", name, obs)
		}
		if obsOf(t, got, "gap") != nil {
			t.Errorf("%s: a refusal is not a read gap", name)
		}
	}
}

// T-M1 (core): no manifest file — one module entry with state disabled, nothing else, and Scan stays quiet.
func TestSI_M1_NoManifestIsDisabled(t *testing.T) {
	f := newSWFx(t)
	_ = os.Remove(f.manifest)
	f.start(t)
	got := f.take()
	if len(got) != 1 || got[0]["entry"] != "module" || layer(got[0], "module", "state") != "disabled" {
		t.Fatalf("disabled: %v", got)
	}
	f.inv.Scan(true)
	if got := f.take(); len(got) != 0 {
		t.Fatalf("a disabled module measures nothing: %v", got)
	}
	if swModuleEnabled(f.manifest) {
		t.Fatal("swModuleEnabled must be false without a manifest file")
	}
}
