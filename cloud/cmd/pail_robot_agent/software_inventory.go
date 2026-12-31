// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// software_inventory is the robot agent's optional OEM software module (1.1.9 supplement, function LLD v4
// §3.1-3.6 and v3 A; the manifest format is the struct below). It is on only when the manifest file exists.
// It measures the files of each manifest component, reads the running version where the manifest says how,
// classifies the change since the last measurement and hands one observation per change to the report
// queue. It judges nothing: whether a change was authorized is for the machine manufacturer.

// swManifestComponentID is the manifest file itself, measured as a component.
const swManifestComponentID = "oem_manifest"

type swReadback struct {
	Exec      string   `yaml:"exec"`
	Args      []string `yaml:"args"`
	TimeoutMs int      `yaml:"timeout_ms"`
}

type swComponent struct {
	ID         string      `yaml:"id"`
	Name       string      `yaml:"name"`
	Kind       string      `yaml:"kind"`
	Required   bool        `yaml:"required"`
	Controller string      `yaml:"controller"`
	Paths      []string    `yaml:"paths"`
	Readback   *swReadback `yaml:"readback"`
}

type swManifest struct {
	Version       int    `yaml:"version"`
	RobotID       string `yaml:"robot_id"`
	MachineSerial string `yaml:"machine_serial"`
	Controllers   []struct {
		ID    string `yaml:"id"`
		Model string `yaml:"model"`
	} `yaml:"controllers"`
	Components  []swComponent `yaml:"components"`
	IntervalS   int           `yaml:"interval_s"`
	FullRescanH int           `yaml:"full_rescan_h"`
}

// swRunning is what a readback said: State "reported" (with Version and, when the controller gives it, the
// running hash) or "unavailable".
type swRunning struct{ State, Version, SHA256 string }

type swInventoryConfig struct {
	RobotID, BootID, ManifestPath, ReadbackDir string
	Now                                        func() time.Time
	Readback                                   func(swComponent) swRunning
	Emit                                       func([]byte)
	// Refused (optional) says whether the record just emitted was refused (a full queue); the inventory then
	// keeps its last reported state, so the next scan reports the change again.
	Refused func() bool
	// Outside (optional) runs slow work, reading a file or a readback program, with the module's lock released.
	Outside func(func())
	// Reloaded (optional) is told the directories to watch after every look at the manifest.
	Reloaded func(dirs []string)
}

type swState struct {
	comp          swComponent
	deployedState string
	sha           string
	running       swRunning // as reported: confirmed, mismatch or unavailable
}

// same: nothing to report between the two measurements.
func (s *swState) same(o *swState) bool {
	return s.deployedState == o.deployedState && s.sha == o.sha && s.running == o.running
}

// swRead is a file's hash with the identity the file had when it was read (swFileID).
type swRead struct{ id, sha string }

type swInventory struct {
	cfg      swInventoryConfig
	seq      uint64
	enabled  bool
	manifest *swManifest
	serial   string
	mfState  *swState
	last     map[string]*swState // key: id + "\x00" + controller
	seen     map[string]map[string]bool
	measured map[string]int64 // component id -> last measurement time
	reported map[string]map[string]any
	pending  map[string]*swDecl // component id -> open declaration
	files    map[string]swRead  // path -> last read
	gen      map[string]uint64  // key -> measurements taken over so far (record)
	reading  string             // component id being read by the run loop, "" when none
}

// swDecl is a declaration from the socket: before opens it, after closes it with one measurement.
type swDecl struct {
	component, phase, actor, reason, newVersion string
	atMs                                        int64
	base                                        *swState // the value before the work; nil: none known
}

// swDeclExpiry: a before without an after ends after 30 minutes; the change stays declared.
const swDeclExpiry = 30 * time.Minute

func newSWInventory(cfg swInventoryConfig) *swInventory {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &swInventory{cfg: cfg, last: map[string]*swState{}, seen: map[string]map[string]bool{}, measured: map[string]int64{},
		reported: map[string]map[string]any{}, pending: map[string]*swDecl{}, files: map[string]swRead{}, gen: map[string]uint64{}}
}

func (inv *swInventory) outside(fn func()) {
	if inv.cfg.Outside == nil {
		fn()
		return
	}
	inv.cfg.Outside(fn)
}

// swModuleEnabled: the module runs only when the manifest file is there.
func swModuleEnabled(path string) bool {
	if path == "" {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}

func swKey(c swComponent) string { return c.ID + "\x00" + c.Controller }

func (inv *swInventory) nextSeq() uint64 { inv.seq++; return inv.seq }

func (inv *swInventory) emit(m map[string]any) {
	m["v"], m["robot_id"], m["boot_id"], m["seq"] = 1, inv.cfg.RobotID, inv.cfg.BootID, inv.nextSeq()
	if _, ok := m["measured_at_ms"]; !ok {
		m["measured_at_ms"] = inv.cfg.Now().UnixMilli()
	}
	b, _ := json.Marshal(m)
	inv.cfg.Emit(b)
}

// emitEntry emits a gap or heartbeat with the inventory's own seq numbers.
func (inv *swInventory) emitEntry(m map[string]any) { inv.emit(m) }

func (inv *swInventory) refused() bool { return inv.cfg.Refused != nil && inv.cfg.Refused() }

type swMeasured struct {
	id string
	at int64
}

// measuredKeys lists each component's last measurement time, by id.
func (inv *swInventory) measuredKeys() []swMeasured {
	ids := make([]string, 0, len(inv.measured))
	for id := range inv.measured {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]swMeasured, 0, len(ids))
	for _, id := range ids {
		out = append(out, swMeasured{id, inv.measured[id]})
	}
	return out
}

// localView is the last reported observation per component, for the robot-local HMI file.
func (inv *swInventory) localView() []any {
	ids := make([]string, 0, len(inv.reported))
	for id := range inv.reported {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]any, 0, len(ids))
	for _, id := range ids {
		out = append(out, inv.reported[id])
	}
	return out
}

func (inv *swInventory) emitModule(state, reason string) {
	mod := map[string]any{"state": state, "reason": reason, "machine_serial": inv.serial, "manifest_sha256": "", "components": []any{}}
	if inv.mfState != nil {
		mod["manifest_sha256"] = inv.mfState.sha
	}
	if inv.manifest != nil {
		var cs []any
		for _, c := range inv.manifest.Components {
			cs = append(cs, map[string]any{"id": c.ID, "required": c.Required, "controller": c.Controller, "kind": c.Kind})
		}
		mod["components"] = cs
	}
	inv.emit(map[string]any{"entry": "module", "module": mod})
}

// Start reports the module state and the first measurement of everything it is told to measure.
func (inv *swInventory) Start() { inv.start(nil) }

// start is Start; yield is called between the pieces of a file being read (swHashFile).
func (inv *swInventory) start(yield func()) {
	if !swModuleEnabled(inv.cfg.ManifestPath) {
		inv.emitModule("disabled", "no manifest at "+inv.cfg.ManifestPath)
		return
	}
	inv.enabled = true
	inv.reloadManifest(true)
	inv.measureAll(true, yield)
}

// Scan measures again. A changed manifest is reported first (module entry, the manifest's own change,
// retired and new targets); then every component whose state, hash or running version changed gets one
// observation. A periodic scan reads only the files whose size, times or inode changed since they were last read
// (function LLD v3 §3.2); a full one reads every file.
func (inv *swInventory) Scan(full bool) { inv.scan(full, nil) }

func (inv *swInventory) scan(full bool, yield func()) {
	if !inv.enabled {
		return
	}
	inv.reloadManifest(false)
	inv.measureAll(full, yield)
}

func (inv *swInventory) reloadManifest(first bool) {
	defer func() { // also when nothing changed: a directory that was missing may be there now
		if inv.cfg.Reloaded != nil {
			inv.cfg.Reloaded(inv.watchDirs())
		}
	}()
	mc := swComponent{ID: swManifestComponentID, Kind: "config", Required: true, Paths: []string{inv.cfg.ManifestPath}}
	st := measure(mc)
	inv.measured[mc.ID] = inv.cfg.Now().UnixMilli()
	if !first && inv.mfState != nil && st.deployedState == inv.mfState.deployedState && st.sha == inv.mfState.sha {
		return
	}
	prev := inv.mfState
	inv.mfState = st
	raw, _ := os.ReadFile(inv.cfg.ManifestPath)
	m, err := parseSWManifest(raw, inv.cfg.RobotID, inv.cfg.ReadbackDir)
	oldComps := map[string]swComponent{}
	if inv.manifest != nil {
		for _, c := range inv.manifest.Components {
			oldComps[swKey(c)] = c
		}
	}
	if err != nil {
		inv.manifest, inv.serial = nil, ""
		inv.emitModule("manifest_rejected", err.Error())
	} else {
		inv.manifest, inv.serial = m, m.MachineSerial
		inv.emitModule("enabled", "")
	}
	inv.observe(st, prev, false)
	// targets that left: a component dropped from the manifest or moved to another controller
	newKeys := map[string]bool{}
	if inv.manifest != nil {
		for _, c := range inv.manifest.Components {
			newKeys[swKey(c)] = true
		}
	}
	keys := make([]string, 0, len(oldComps))
	for k := range oldComps {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if newKeys[k] {
			continue
		}
		if last := inv.last[k]; last != nil {
			inv.observe(last, last, true)
			delete(inv.last, k)
			inv.gen[k]++
		}
	}
}

// find is the manifest's component with this id.
func (inv *swInventory) find(id string) (swComponent, bool) {
	if inv.manifest != nil {
		for _, c := range inv.manifest.Components {
			if c.ID == id {
				return c, true
			}
		}
	}
	return swComponent{}, false
}

// declare records a declaration. before opens it and remembers the value the work starts from; after measures the
// component at once, reports that measurement as the declared change since that value and closes the declaration.
func (inv *swInventory) declare(d swDecl, yield func()) (map[string]any, bool) {
	c, ok := inv.find(d.component)
	if !ok {
		return nil, false
	}
	d.atMs = inv.cfg.Now().UnixMilli()
	if open := inv.pending[c.ID]; open != nil {
		d.base = open.base // the same work goes on
	} else {
		d.base = inv.last[swKey(c)]
	}
	inv.pending[c.ID] = &d
	if d.phase == "before" {
		st := inv.take(c, false, yield)
		return map[string]any{"component_id": c.ID, "state": st.deployedState, "sha256": st.sha}, true
	}
	st := inv.settle(c, false, yield, func(st, _ *swState) bool { return inv.observe(st, d.base, false) })
	if inv.pending[c.ID] == &d {
		delete(inv.pending, c.ID)
	}
	if st == nil {
		return nil, false
	}
	return map[string]any{"component_id": c.ID, "state": st.deployedState, "sha256": st.sha}, true
}

// settle measures c and hands the result to record. Reading may run beside other work (Outside, yield): when another
// measurement of c was taken over meanwhile, this one may be the older of the two, so it is taken again. nil: the
// component left the manifest meanwhile, or kept changing hands (the next scan measures it).
func (inv *swInventory) settle(c swComponent, force bool, yield func(), record func(st, prev *swState) bool) *swState {
	k := swKey(c)
	for range 5 {
		gen := inv.gen[k]
		st := inv.take(c, force, yield)
		if now, ok := inv.find(c.ID); !ok || swKey(now) != k {
			return nil
		}
		if inv.gen[k] != gen {
			continue
		}
		if record(st, inv.last[k]) {
			inv.last[k] = st
			inv.gen[k]++
		}
		return st
	}
	return nil
}

// take measures the installed files and the running version of c.
func (inv *swInventory) take(c swComponent, force bool, yield func()) *swState {
	st := measureWith(c, func(p string) (string, error) { return inv.hash(p, force, yield) })
	inv.measured[c.ID] = inv.cfg.Now().UnixMilli()
	st.running = swRunning{State: "unavailable"}
	if c.Readback != nil && inv.cfg.Readback != nil {
		var r swRunning
		inv.outside(func() { r = inv.cfg.Readback(c) })
		st.running.Version, st.running.SHA256 = r.Version, r.SHA256
		if r.State != "unavailable" && r.SHA256 != "" {
			st.running.State = "mismatch"
			if r.SHA256 == st.sha {
				st.running.State = "confirmed"
			}
		}
	}
	return st
}

// swSettled: a file touched this recently may change again within the resolution of its time stamps, so its identity
// does not yet prove its content.
const swSettled = 2 * time.Second

// hash is the SHA-256 of p. Unless force is set (a full scan), a file whose identity has not changed since it was read
// is not read again. A large file touched a moment ago is read once it has settled, so that this one read can be
// trusted and the several events of one change do not each cost a read; a small one is read at once, and again.
func (inv *swInventory) hash(p string, force bool, yield func()) (string, error) {
	id, touched := swFileID(p)
	if r, ok := inv.files[p]; ok && !force && id != "" && r.id == id {
		return r.sha, nil
	}
	if st, err := os.Stat(p); err == nil && st.Size() > swSmall {
		for age := time.Since(touched); id != "" && age >= 0 && age <= swSettled; age = time.Since(touched) {
			inv.outside(func() {
				time.Sleep(50 * time.Millisecond)
				if yield != nil {
					yield()
				}
			})
		}
		id, touched = swFileID(p)
	}
	var sum string
	var err error
	start := time.Now()
	inv.outside(func() { sum, err = swHashFileYield(p, yield) })
	delete(inv.files, p)
	if err == nil && id != "" && start.Sub(touched) > swSettled { // id is from before the read: a change during it differs
		inv.files[p] = swRead{id, sum}
	}
	return sum, err
}

// componentsFor names the components one of whose paths is p.
func (inv *swInventory) componentsFor(p string) []swComponent {
	if inv.manifest == nil {
		return nil
	}
	var out []swComponent
	for _, c := range inv.manifest.Components {
		for _, cp := range c.Paths {
			if filepath.Clean(cp) == filepath.Clean(p) {
				out = append(out, c)
				break
			}
		}
	}
	return out
}

// measureOne measures one component after watch events; an unchanged state makes no record.
func (inv *swInventory) measureOne(c swComponent, coalesced int, atMs int64, yield func()) {
	inv.settle(c, false, yield, func(st, prev *swState) bool {
		return prev != nil && prev.same(st) || inv.observeEv(st, prev, false, coalesced, atMs)
	})
}

// watchDirs are the directories holding the manifest and every component path (sorted, no repeats).
func (inv *swInventory) watchDirs() []string {
	set := map[string]bool{filepath.Dir(filepath.Clean(inv.cfg.ManifestPath)): true}
	if inv.manifest != nil {
		for _, c := range inv.manifest.Components {
			for _, p := range c.Paths {
				set[filepath.Dir(filepath.Clean(p))] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for d := range set {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

func (inv *swInventory) measureAll(full bool, yield func()) {
	if inv.manifest == nil {
		return
	}
	for _, c := range inv.manifest.Components {
		inv.reading = c.ID
		inv.settle(c, full, yield, func(st, prev *swState) bool {
			return prev != nil && prev.same(st) || inv.observe(st, prev, false)
		})
	}
	inv.reading = ""
}

// observe emits one observation of st against prev (retired: the target left the manifest). It reports
// whether the record was accepted.
func (inv *swInventory) observe(st, prev *swState, retired bool) bool {
	return inv.observeEv(st, prev, retired, 0, 0)
}

// observeEv is observe for a change the watcher saw: coalesced is how many more events for the component
// were merged into this measurement, atMs the time of the last of them (0: not from an event).
func (inv *swInventory) observeEv(st, prev *swState, retired bool, coalesced int, atMs int64) bool {
	c := st.comp
	change := "initial"
	prevSHA := ""
	if prev != nil {
		prevSHA = prev.sha
	}
	switch {
	case retired:
		change = "none"
	case prev == nil:
	case prev.deployedState == st.deployedState && prev.sha == st.sha:
		change = "none" // only the running version differs, or work was declared that changed nothing
	case st.deployedState == "absent":
		change = "removed"
	case inv.seen[swKey(c)][st.sha] && st.sha != prev.sha:
		change = "restored"
	default:
		change = "modified"
	}
	if inv.seen[swKey(c)] == nil {
		inv.seen[swKey(c)] = map[string]bool{}
	}
	// a value seen only in the middle of declared work is not yet one the component can be restored to
	if d := inv.pending[c.ID]; st.sha != "" && (d == nil || d.phase != "before") {
		inv.seen[swKey(c)][st.sha] = true
	}
	running := map[string]any{"state": "unavailable", "version": "", "sha256": ""}
	if st.running.State != "" && !retired {
		running = map[string]any{"state": st.running.State, "version": st.running.Version, "sha256": st.running.SHA256}
	}
	declared := false
	declare := map[string]any{"phase": "", "actor": "", "reason": "", "new_version": ""}
	if d := inv.pending[c.ID]; d != nil && !retired {
		declared = true
		declare = map[string]any{"phase": d.phase, "actor": d.actor, "reason": d.reason, "new_version": d.newVersion}
		if d.phase == "before" {
			declare["phase"] = "pending"
		}
		if d.phase == "before" && inv.cfg.Now().UnixMilli()-d.atMs > swDeclExpiry.Milliseconds() {
			declare["phase"] = "" // expired: declared, no longer pending
			delete(inv.pending, c.ID)
		}
	}
	obs := map[string]any{"entry": "observation", "machine_serial": inv.serial, "controller": c.Controller,
		"component_id": c.ID, "kind": c.Kind, "required": c.Required,
		"deployed": map[string]any{"state": st.deployedState, "sha256": st.sha, "prev_sha256": prevSHA},
		"change":   change, "coalesced": coalesced, "running": running, "declared": declared,
		"declare": declare, "retired": retired}
	if atMs > 0 {
		obs["observed_change_at_ms"] = atMs
	}
	inv.emit(obs)
	if inv.refused() {
		return false
	}
	inv.reported[c.ID] = obs
	return true
}

// measure hashes a component's files. One path: the file's SHA-256. Several paths:
// the SHA-256 of the sorted "path NUL hash LF" lines, "absent" for a missing file.
func measure(c swComponent) *swState { return measureWith(c, swHashFile) }

func measureWith(c swComponent, hash func(string) (string, error)) *swState {
	st := &swState{comp: c}
	paths := append([]string(nil), c.Paths...)
	sort.Strings(paths)
	var lines bytes.Buffer
	present, absent := 0, 0
	single := ""
	for _, p := range paths {
		sum, err := hash(p)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			absent++
			fmt.Fprintf(&lines, "%s\x00absent\n", p)
		case err != nil:
			st.deployedState = "unreadable"
			return st
		default:
			present++
			single = sum
			fmt.Fprintf(&lines, "%s\x00%s\n", p, single)
		}
	}
	if present == 0 {
		st.deployedState = "absent"
		return st
	}
	st.deployedState = "present"
	if len(paths) == 1 {
		st.sha = single
	} else {
		sum := sha256.Sum256(lines.Bytes())
		st.sha = hex.EncodeToString(sum[:])
	}
	return st
}

// swReadBytesPerSec caps how fast measuring reads (function LLD v3 §3.2 R-B13): one file at a time, 20 MiB/s.
var swReadBytesPerSec int64 = 20 << 20

// swHashFile is the file's SHA-256, read no faster than swReadBytesPerSec.
func swHashFile(p string) (string, error) { return swHashFileYield(p, nil) }

// swHashFileYield is swHashFile; yield (optional) is called after each piece of 256 KiB. Each piece takes its own
// time at the cap, so the time spent in yield is not made up for by reading faster afterwards.
func swHashFileYield(p string, yield func()) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 256<<10)
	for {
		start := time.Now()
		k, err := f.Read(buf)
		if k > 0 {
			h.Write(buf[:k])
			if lim := swReadBytesPerSec; lim > 0 {
				time.Sleep(time.Duration(int64(k)*int64(time.Second)/lim) - time.Since(start))
			}
			if yield != nil {
				yield()
			}
		}
		if err == io.EOF {
			return hex.EncodeToString(h.Sum(nil)), nil
		}
		if err != nil {
			return "", err
		}
	}
}

// parseSWManifest refuses what the module must not run: another robot's manifest, repeated or reserved ids,
// unknown kinds or controllers, and a readback outside the allowed directory or through a shell.
func parseSWManifest(raw []byte, robotID, readbackDir string) (*swManifest, error) {
	var m swManifest
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("manifest: %v", err)
	}
	if m.Version != 2 {
		return nil, fmt.Errorf("manifest version %d, want 2", m.Version)
	}
	if m.RobotID != robotID {
		return nil, fmt.Errorf("manifest names robot %q, this agent is %q", m.RobotID, robotID)
	}
	ctrls := map[string]bool{}
	for _, c := range m.Controllers {
		ctrls[c.ID] = true
	}
	ids := map[string]bool{}
	dir := filepath.Clean(readbackDir)
	for _, c := range m.Components {
		switch {
		case c.ID == "" || c.ID == swManifestComponentID:
			return nil, fmt.Errorf("component id %q is empty or reserved", c.ID)
		case ids[c.ID]:
			return nil, fmt.Errorf("component id %q listed twice", c.ID)
		case c.Kind != "software" && c.Kind != "config":
			return nil, fmt.Errorf("component %s: kind %q", c.ID, c.Kind)
		case c.Controller != "" && !ctrls[c.Controller]:
			return nil, fmt.Errorf("component %s: controller %q is not in controllers", c.ID, c.Controller)
		case len(c.Paths) == 0:
			return nil, fmt.Errorf("component %s: no paths", c.ID)
		}
		ids[c.ID] = true
		for _, p := range c.Paths {
			if !filepath.IsAbs(p) {
				return nil, fmt.Errorf("component %s: path %q is not absolute", c.ID, p)
			}
		}
		if rb := c.Readback; rb != nil {
			if strings.ContainsAny(rb.Exec, " \t;|&$`<>(){}*?!'\"\\") || !filepath.IsAbs(rb.Exec) ||
				filepath.Clean(rb.Exec) != rb.Exec || filepath.Dir(rb.Exec) != dir {
				return nil, fmt.Errorf("component %s: readback %q must be a program directly inside %s, run without a shell", c.ID, rb.Exec, dir)
			}
		}
	}
	return &m, nil
}

// swManifestRobot is the robot a manifest names, "" when it cannot be read.
func swManifestRobot(raw []byte) string {
	var m struct {
		RobotID string `yaml:"robot_id"`
	}
	_ = yaml.Unmarshal(raw, &m)
	return m.RobotID
}
