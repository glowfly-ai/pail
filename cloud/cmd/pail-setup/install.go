// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// `install`: copy the operator's folder to a root-only staging place, check the copied bytes, build the final layout
// there, stop the services, exchange /etc/pail with the staging place in one step, place the keyring bundle, and start.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/glowfly/pail/services/internal/crypto"
)

const (
	stateFile  = "keyring_state.json"
	bundleFile = "keyring_bundle.json"
)

// stageNames are the deployment steps --fail-at can name.
var stageNames = []string{
	"build the final layout in the staging directory",
	"place the two PAIL enclaves and the public part only",
	"write the four environment files into the staging directory",
	"stop the three services in stop order",
	"exchange /etc/pail and the staging directory in one step",
	"place the bundle under /var/lib/pail/keyring and create the floor when absent",
	"remove the old configuration",
	"enable the target, start the services, run check",
}

// stopOrder is the order the services are stopped in; they are started through pail.target.
var stopOrder = []string{"pail-gate.service", "pail-bridge.service", "pail-robot-agent.service"}

type system struct {
	root   string // "" on a real system
	stdout io.Writer
	uid    map[string]int
	gid    map[string]int
}

func (s *system) at(abs string) string {
	if s.root == "" {
		return abs
	}
	return filepath.Join(s.root, filepath.FromSlash(strings.TrimPrefix(abs, "/")))
}

func (s *system) record(format string, a ...interface{}) {
	fmt.Fprintf(s.stdout, "pail-setup[root]: "+format+"\n", a...)
}

// chown sets the owner of p, shown as abs; under --root it records the change instead.
func (s *system) chown(p, abs, owner string) error {
	if s.root != "" {
		s.record("chown %s %s", owner, abs)
		return nil
	}
	u, g, _ := strings.Cut(owner, ":")
	return os.Lchown(p, s.uid[u], s.gid[g])
}

func (s *system) systemctl(args ...string) error {
	if s.root != "" {
		s.record("systemctl %s", strings.Join(args, " "))
		return nil
	}
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func serviceActive(unit string) bool {
	return exec.Command("systemctl", "is-active", "--quiet", unit).Run() == nil
}

func portUser(port int) string {
	out, err := exec.Command("ss", "-H", "-ltnp", "sport = :"+strconv.Itoa(port)).Output()
	if err != nil || len(strings.TrimSpace(string(out))) == 0 {
		return ""
	}
	return " (" + strings.Join(strings.Fields(string(out)), " ") + ")"
}

// tracker remembers the directories this run created, so that a refusal or a failure can leave the system as it was.
type tracker struct{ created []string }

func (t *tracker) mkdirAll(p string, mode os.FileMode) error {
	if _, err := os.Lstat(p); err == nil {
		return nil
	}
	if err := t.mkdirAll(filepath.Dir(p), mode); err != nil {
		return err
	}
	if err := os.Mkdir(p, mode); err != nil {
		return err
	}
	t.created = append(t.created, p)
	return os.Chmod(p, mode)
}

func (t *tracker) undo() {
	for i := len(t.created) - 1; i >= 0; i-- {
		os.Remove(t.created[i]) // only when empty: a directory that holds something now is not ours to delete
	}
	t.created = nil
}

// Upper bounds of the copy of the operator's folder, about 100 times the folder the operator tool writes: measured
// 2026-12-10, `issuer_host.sh robot-config` for one robot with nine enclaves wrote 94 entries and 78 593 bytes
// (27 links, all to files). 10 000 entries is 106 times that, 8 MiB is 107 times.
const (
	maxCopyEntries = 10000
	maxCopyBytes   = 8 << 20
)

// copyTree copies the operator's folder (walkCopy: through descriptors, links only to plain files inside the folder,
// bounded). A special file is refused. Modes of the files are kept so that SC-3 judges the operator's modes.
func copyTree(src, dst string) *refused {
	srcAbs, err := filepath.Abs(src)
	if err != nil {
		return refuse("SC-1", "--config %s: %v", src, err)
	}
	srcReal, err := filepath.EvalSymlinks(srcAbs)
	if err != nil {
		return refuse("SC-1", "--config %s: %v", src, err)
	}
	if st, err := os.Stat(srcReal); err != nil || !st.IsDir() {
		return refuse("SC-1", "--config %s is not a folder", src)
	}
	return walkCopy(srcReal, dst)
}

type stageFailure struct {
	stage int
	err   error
}

func (f *stageFailure) Error() string {
	return fmt.Sprintf("step %d (%s): %v", f.stage, stageNames[f.stage-1], f.err)
}

func runInstall(o *installOptions, stdout, stderr io.Writer) int {
	s := &system{root: o.root, stdout: stdout}
	if s.root == "" {
		if os.Geteuid() != 0 {
			fmt.Fprintln(stderr, "pail-setup install: run as root")
			return exitFailure
		}
		s.uid, s.gid = map[string]int{"root": 0}, map[string]int{"root": 0}
		u, err := user.Lookup("pail")
		if err != nil {
			fmt.Fprintln(stderr, "pail-setup install: the user pail does not exist; install the package pail-robot-agent first")
			return exitFailure
		}
		s.uid["pail"], _ = strconv.Atoi(u.Uid)
		s.gid["pail"], _ = strconv.Atoi(u.Gid)
	} else if st, err := os.Stat(s.root); err != nil || !st.IsDir() {
		fmt.Fprintf(stderr, "pail-setup install: --root %s is not a folder\n", s.root)
		return exitUsageC
	}
	etc, staging, keyring := s.at("/etc/pail"), s.at("/etc/pail.staging"), s.at("/var/lib/pail/keyring")
	t := &tracker{}
	// the mode of the installation this run replaces, read before anything is exchanged (to-do row 130)
	_, placedErr := os.Lstat(filepath.Join(etc, "policy.yaml"))
	wasPlaced, wasObserve := placedErr == nil, policyObserve(filepath.Join(etc, "policy.yaml"))

	// copy, then check the copied bytes; only the installing user can change the copy (safeParent, copyDir makes 0700)
	if err := safeParent(filepath.Dir(staging), "/etc"); err != nil {
		fmt.Fprintf(stderr, "pail-setup install: %v\n", err)
		return exitFailure
	}
	// A staging place left by an earlier run is either a half copy or, when that run was stopped between the exchange
	// and the end of the start, the last configuration that worked. The two cannot be told apart, so it is never deleted.
	if _, err := os.Lstat(staging); err == nil {
		fmt.Fprintf(stderr, "pail-setup install: an earlier run did not finish: %s exists and may hold the previous working "+
			"configuration; nothing was changed. Do one of these, then run pail-setup install again if needed:\n"+
			"  restore: systemctl stop %s && mv %s %s && mv %s %s && systemctl start pail.target\n"+
			"  discard: rm -rf %s\n",
			s.show(staging), strings.Join(stopOrder, " "), s.show(etc), s.show(etc)+".failed", s.show(staging), s.show(etc), s.show(staging))
		return exitFailure
	} else if !os.IsNotExist(err) {
		fmt.Fprintf(stderr, "pail-setup install: %v\n", err)
		return exitFailure
	}
	if err := t.mkdirAll(filepath.Dir(staging), 0o755); err != nil {
		fmt.Fprintf(stderr, "pail-setup install: %v\n", err)
		return exitFailure
	}
	refuseNow := func(r *refused) int {
		os.RemoveAll(staging)
		t.undo()
		fmt.Fprintf(stdout, "%s%s %s\n", refusedLine, r.id, r.msg)
		return exitRefuseC
	}
	// copyDir creates every folder of the copy, the top one included, with mode 0700 from the start (no later chmod)
	if r := copyTree(o.config, staging); r != nil {
		return refuseNow(r)
	}
	if o.afterCopy != "" {
		if out, err := runShellHook(o.afterCopy); err != nil {
			os.RemoveAll(staging)
			t.undo()
			fmt.Fprintf(stderr, "pail-setup install: --test-after-copy: %v: %s\n", err, out)
			return exitFailure
		}
	}
	ctx := &checkContext{o: o, staged: staging, etc: etc, keyring: keyring, now: time.Now()}
	ok, r := ctx.run()
	if r != nil {
		return refuseNow(r)
	}

	if err := deploy(s, o, ok, etc, staging, t); err != nil {
		fmt.Fprintf(stderr, "pail-setup install: %v\n", err)
		return exitFailure
	}
	if len(ok.enclaves) > 0 {
		fmt.Fprintf(stdout, "not placed (other ROS nodes' enclaves; see `pail-setup export-enclaves`): %s\n", strings.Join(ok.enclaves, ", "))
	}
	if wasPlaced && wasObserve != ok.observe {
		fmt.Fprintf(stdout, "MODE CHANGE: %s -> %s\n", modeName(wasObserve), modeName(ok.observe))
	}
	fmt.Fprintf(stdout, "installed: robot %s, class %s, keyring bundle version %d\n", ok.robot, ok.class, ok.bundle.BundleVersion)
	if ok.observe {
		fmt.Fprintln(stdout, "mode: observe — THIS ROBOT DOES NOT GATE COMMANDS (gate_mode: observe in /etc/pail/policy.yaml)")
	} else {
		fmt.Fprintln(stdout, "mode: enforce")
	}
	if names := splitNames(o.commandReaders); len(names) > 0 {
		fmt.Fprintf(stdout, "command readers allowed besides the gate: %s (they receive the commands unfiltered)\n", strings.Join(names, ", "))
	}
	if o.noStart || (s.root != "" && o.testJournal == "") {
		v8, t8 := clockCheck(s) // the start is not checked here, the clock still is
		fmt.Fprintf(stdout, "CK-8 %s %s\n", v8, t8)
		return exitOK
	}
	// step 8 ends with check. Its FAIL lines do not roll back: the start check above decided that the new configuration
	// starts; a line such as an Issuer not reached yet is no reason to put the old configuration back.
	args := []string{"--wait", "30"}
	if s.root != "" {
		args = []string{"--root", s.root, "--test-journal", o.testJournal, "--wait", "0"}
	}
	var buf strings.Builder
	code := runCheck(args, io.MultiWriter(stdout, &buf), stderr)
	if code == exitOK {
		return exitOK
	}
	var failed []string
	for _, line := range strings.Split(buf.String(), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && strings.HasPrefix(f[0], "CK-") && f[1] == "FAIL" {
			failed = append(failed, f[0])
		}
	}
	fmt.Fprintf(stdout, "pail-setup install: installed and started, but check found problems: %s. Nothing was rolled back, and the "+
		"previous configuration was already removed; to go back, run pail-setup install again with the previous configuration "+
		"folder. Run pail-setup check after fixing the cause.\n", strings.Join(failed, ", "))
	return exitCheckFailed
}

func failAt(o *installOptions, stage int) error {
	if o.failAt == stage {
		return errors.New("failure injected by --fail-at")
	}
	return nil
}

// layout builds the final shape in the staging place (steps 1 to 3).
func layout(s *system, o *installOptions, ok *checked, staging string) error {
	// step 1: owners and modes; the bundle moves to /var/lib/pail/keyring in step 6
	if err := failAt(o, 1); err != nil {
		return &stageFailure{1, err}
	}
	if err := os.Remove(filepath.Join(staging, "keys", bundleFile)); err != nil {
		return &stageFailure{1, err}
	}
	// step 2: only the two PAIL enclaves and the public part
	if err := failAt(o, 2); err != nil {
		return &stageFailure{2, err}
	}
	for _, name := range ok.enclaves {
		if err := os.RemoveAll(filepath.Join(staging, "sros2_keystore", "enclaves", name)); err != nil {
			return &stageFailure{2, err}
		}
	}
	// step 3: the environment files
	if err := failAt(o, 3); err != nil {
		return &stageFailure{3, err}
	}
	if o.ddsProfile != "" && o.ddsProfile != "none" {
		b, err := os.ReadFile(o.ddsProfile)
		if err != nil {
			return &stageFailure{3, err}
		}
		if err := os.WriteFile(filepath.Join(staging, "dds_profile.xml"), b, 0o640); err != nil {
			return &stageFailure{3, err}
		}
	}
	for name, body := range envFiles(o, ok) {
		if err := os.WriteFile(filepath.Join(staging, name), []byte(body), 0o600); err != nil {
			return &stageFailure{3, err}
		}
	}
	// owners and modes of everything in the final shape
	var paths []string
	err := filepath.WalkDir(staging, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		paths = append(paths, p)
		return nil
	})
	if err != nil {
		return &stageFailure{1, err}
	}
	sort.Strings(paths)
	for _, p := range paths {
		rel, _ := filepath.Rel(staging, p)
		rel = filepath.ToSlash(rel)
		abs := "/etc/pail"
		if rel != "." {
			abs += "/" + rel
		}
		st, err := os.Lstat(p)
		if err != nil {
			return &stageFailure{1, err}
		}
		mode, owner := os.FileMode(0o640), "root:pail"
		switch {
		case st.IsDir():
			mode = 0o750
		case isPrivateKeyPath(rel, ok.robot):
			mode, owner = 0o600, "pail:pail"
		case rel == "ros.env":
			mode = 0o644
		}
		if err := s.chown(p, abs, owner); err != nil {
			return &stageFailure{1, err}
		}
		if err := os.Chmod(p, mode); err != nil {
			return &stageFailure{1, err}
		}
	}
	return nil
}

// envFiles are the four environment files.
func envFiles(o *installOptions, ok *checked) map[string]string {
	r := ok.robot
	certs := "/etc/pail/grpc_certs/"
	state := "/var/lib/pail/keyring/" + stateFile
	bundle := "/var/lib/pail/keyring/" + bundleFile
	lines := func(kv ...string) string {
		var b strings.Builder
		b.WriteString("# Written by pail-setup install. Paths and addresses only; run pail-setup install again to change it.\n")
		for _, line := range kv {
			b.WriteString(line + "\n")
		}
		return b.String()
	}
	ros := []string{"ROS_DOMAIN_ID=" + strconv.Itoa(o.domain), "RMW_IMPLEMENTATION=rmw_fastrtps_cpp", "ROS_SECURITY_ENABLE=true",
		"ROS_SECURITY_STRATEGY=Enforce", "ROS_SECURITY_KEYSTORE=/etc/pail/sros2_keystore"}
	switch o.ddsProfile {
	case "":
		ros = append(ros, "FASTRTPS_DEFAULT_PROFILES_FILE=/usr/share/pail/fastdds_loopback.xml")
	case "none":
	default:
		ros = append(ros, "FASTRTPS_DEFAULT_PROFILES_FILE=/etc/pail/dds_profile.xml")
	}
	gateNote := []string{}
	if names := splitNames(o.commandReaders); len(names) > 0 {
		gateNote = append(gateNote, readersNote+strings.Join(names, ","))
	}
	return map[string]string{
		"ros.env": lines(ros...),
		"gate.env": lines(append(gateNote, "PAIL_PROFILE=production", "PAIL_ROBOT_ID="+r, "PAIL_ROBOT_CLASS="+ok.class, "PAIL_TOKEN_PROVIDER_MODE=grpc",
			"PAIL_TOKEN_SERVICE_ADDR=127.0.0.1:50051", "PAIL_GRPC_TLS=on", "PAIL_GRPC_CA="+certs+"ca.crt",
			"PAIL_GRPC_CERT="+certs+r+"/client.crt", "PAIL_GRPC_KEY="+certs+r+"/client.key", "PAIL_KEYRING_MODE=bundle",
			"PAIL_ROOT_PUBKEY_FILE=/etc/pail/keys/root_pub.b64", "PAIL_KEYRING_BUNDLE="+bundle, "PAIL_KEYRING_STATE="+state,
			"PAIL_KEYRING_MAX_LIFETIME_SEC="+strconv.FormatInt(o.maxLifetime, 10), "PAIL_POLICY_FILE=/etc/pail/policy.yaml")...),
		// the bridge judges the same wall-clock floor as the gate before its participant exists
		// and reads the gate's policy file: it stands down when that file says gate_mode: observe (to-do row 130)
		"bridge.env": lines("PAIL_PROFILE=production", "PAIL_ROBOT_ID="+r, "PAIL_KEYRING_STATE="+state, "PAIL_POLICY_FILE=/etc/pail/policy.yaml"),
		"agent.env": lines("PAIL_PROFILE=production", "PAIL_ROBOT_ID="+r, "PAIL_CLOUD_ADDR="+o.issuer, "PAIL_GRPC_TLS=on",
			"PAIL_NORTHBOUND_PORT=50051", "PAIL_NORTHBOUND_ADDR=127.0.0.1", "PAIL_BURST_ADDR=127.0.0.1:46000", "PAIL_TOKEN_MIRROR_MS=200",
			"PAIL_GRPC_UDS_PATH=/run/pail/agent.sock", "PAIL_GRPC_CA="+certs+"ca.crt",
			"PAIL_GRPC_CLIENT_CERT="+certs+r+"/client.crt", "PAIL_GRPC_CLIENT_KEY="+certs+r+"/client.key",
			"PAIL_GRPC_CERT="+certs+r+"/server.crt", "PAIL_GRPC_KEY="+certs+r+"/server.key",
			"PAIL_AGENT_KEY=/etc/pail/keys/agent_ed25519.json", "PAIL_ROBOT_REGISTRY=/etc/pail/robot_registry.yaml",
			"PAIL_REPORT_QUEUE_DIR=/var/lib/pail/agent/report_queue", "PAIL_ROOT_PUBKEY_FILE=/etc/pail/keys/root_pub.b64",
			"PAIL_KEYRING_POLL_SEC="+strconv.FormatInt(o.pollSec, 10), "PAIL_KEYRING_BUNDLE="+bundle, "PAIL_KEYRING_STATE="+state),
	}
}

// deploy runs steps 1 to 8. A failure before the exchange leaves the system as it was; a failure from step 5 on
// puts back the old configuration, the old bundle and floor, and starts again the services that were running.
func deploy(s *system, o *installOptions, ok *checked, etc, staging string, t *tracker) error {
	cleanStaging := func() { os.RemoveAll(staging); t.undo() }
	if err := inspectKeyringPlace(s); err != nil {
		cleanStaging()
		return err
	}
	if err := layout(s, o, ok, staging); err != nil {
		cleanStaging()
		return err
	}
	_, statErr := os.Lstat(etc)
	etcExists := statErr == nil // the package creates an empty /etc/pail; it is exchanged like a configuration
	active := activeUnits(s, etc)
	enabled := targetEnabled(s, etc)

	// the bundle and the floor (step 6) are read and written through descriptors of the keyring place that do not follow links
	var k *keyringPlace
	var oldBundle, oldState fileState
	placedBundle, createdFloor, chownedDir := false, false, false
	dirUID, dirGID := -1, -1
	// on the real system the owner is set on the open temporary file; under --root it is recorded by chownAt
	fileOwner := func(uid, gid int) (int, int) {
		if s.root != "" {
			return -1, -1
		}
		return uid, gid
	}
	undoKeyring := func() {
		if k == nil {
			return
		}
		if chownedDir {
			// the keyring folder gets back the owner it had, recorded as numbers under --root
			s.chownAt(k.dir, "", "/var/lib/pail/keyring", dirUID, dirGID, fmt.Sprintf("%d:%d", dirUID, dirGID))
		}
		if createdFloor {
			removeAt(k.dir, stateFile)
		}
		if placedBundle {
			if oldBundle.exists {
				u, g := fileOwner(oldBundle.uid, oldBundle.gid)
				if err := writeAt(k.dir, bundleFile, oldBundle.data, oldBundle.mode, u, g); err == nil && s.root != "" {
					// the owner it had, recorded as numbers under --root; on the system writeAt set it on the open file
					s.chownAt(k.dir, bundleFile, "/var/lib/pail/keyring/"+bundleFile, oldBundle.uid, oldBundle.gid, fmt.Sprintf("%d:%d", oldBundle.uid, oldBundle.gid))
				}
			} else {
				removeAt(k.dir, bundleFile)
			}
		}
		k.removeCreated()
		k.close()
	}
	// step 4: stop the three services in stop order (stopping a stopped unit does nothing)
	if err := failAt(o, 4); err != nil {
		cleanStaging()
		return &stageFailure{4, err}
	}
	if err := stopAll(s); err != nil {
		cleanStaging()
		restart(s, active)
		return &stageFailure{4, err}
	}

	// the keyring place is read again now that the services are stopped: the agent may have placed a newer bundle and
	// the gate may have raised the floor since the checks. A failure here leaves /etc/pail as it was.
	beforeExchange := func(stage int, err error) error {
		undoKeyring()
		cleanStaging()
		restart(s, active)
		return &stageFailure{stage, fmt.Errorf("%w (found before the exchange: /etc/pail and the keyring place were not changed; "+
			"the services that ran before were started again)", err)}
	}
	if o.beforeExchange != "" {
		if out, err := runShellHook(o.beforeExchange); err != nil {
			return beforeExchange(5, fmt.Errorf("--test-before-exchange: %v: %s", err, out))
		}
	}
	var err error
	if k, err = openKeyringPlace(s, t); err != nil {
		k = nil
		return beforeExchange(6, err)
	}
	if oldBundle, err = readState(k.dir, bundleFile); err != nil {
		return beforeExchange(6, err)
	}
	if oldState, err = readState(k.dir, stateFile); err != nil {
		return beforeExchange(6, err)
	}
	if oldState.exists { // SC-11 again: the running gate may have raised the floor after the checks
		var st struct {
			LastVersion uint64 `json:"last_version"`
		}
		if err := json.Unmarshal(oldState.data, &st); err != nil {
			return beforeExchange(6, fmt.Errorf("the version floor does not read: %v", err))
		}
		if ok.bundle.BundleVersion < st.LastVersion {
			return beforeExchange(6, fmt.Errorf("the bundle version %d is below the floor %d the gate wrote after the checks", ok.bundle.BundleVersion, st.LastVersion))
		}
	}
	// a bundle in place that this root key signed and that is newer than this one was fetched by the agent after the
	// checks; an older bundle must not replace it. A bundle another root key signed is replaced as before.
	if oldBundle.exists {
		if p, _, err := crypto.VerifyBundle(oldBundle.data, ok.rootPub); err == nil && p.BundleVersion > ok.bundle.BundleVersion {
			return beforeExchange(6, fmt.Errorf("the keyring bundle in place has version %d, newer than the version %d being installed; "+
				"install a bundle of version %d or later", p.BundleVersion, ok.bundle.BundleVersion, p.BundleVersion))
		}
	}
	// step 5: the exchange
	if err := failAt(o, 5); err != nil {
		return beforeExchange(5, err)
	}
	if etcExists {
		if err := exchange(staging, etc); err != nil {
			return beforeExchange(5, err)
		}
	} else if err := os.Rename(staging, etc); err != nil {
		return beforeExchange(5, err)
	}
	// undoExchange puts the old /etc/pail back. When that fails both folders are kept and named, and nothing is started.
	undoExchange := func() error {
		if !etcExists {
			return os.RemoveAll(etc)
		}
		if err := exchange(staging, etc); err != nil {
			return fmt.Errorf("the old configuration could not be put back (%v): the new one is at %s and the old one at %s; "+
				"nothing was started", err, s.show(etc), s.show(staging))
		}
		os.RemoveAll(staging)
		return nil
	}

	rollback := func(stage int, err error) error {
		if stage == 8 {
			stopAll(s) // what the failed start left running
			if !enabled {
				s.systemctl("disable", "pail.target")
			}
		}
		// the configuration goes back first: when it cannot, the new bundle stays with the new configuration, so that
		// the two that are in place still belong together
		if uerr := undoExchange(); uerr != nil {
			if k != nil {
				k.close()
			}
			t.undo()
			return &stageFailure{stage, fmt.Errorf("%v; %v; the new keyring bundle stays in /var/lib/pail/keyring with the new configuration", err, uerr)}
		}
		undoKeyring()
		t.undo()
		restart(s, active)
		return &stageFailure{stage, err}
	}
	// step 6: the bundle and the floor
	removeStale(k.dir)
	if u, g, err := dirOwner(k.dir); err == nil {
		dirUID, dirGID = u, g
	} else {
		return rollback(6, err)
	}
	u, g := fileOwner(s.uid["pail"], s.gid["pail"])
	if err := writeAt(k.dir, bundleFile, ok.bundleRaw, 0o640, u, g); err != nil {
		return rollback(6, err)
	}
	placedBundle = true
	if err := failAt(o, 6); err != nil {
		return rollback(6, err)
	}
	if !oldState.exists {
		u, g := fileOwner(s.uid["pail"], s.gid["pail"])
		if err := createFloor(k.dir, ok.bundle.BundleVersion, u, g); err != nil {
			return rollback(6, err)
		}
		createdFloor = true
	}
	for _, p := range []struct{ name, abs string }{{"", "/var/lib/pail/keyring"}, {bundleFile, "/var/lib/pail/keyring/" + bundleFile},
		{stateFile, "/var/lib/pail/keyring/" + stateFile}} {
		if p.name != "" && s.root == "" {
			continue // the two files were given their owner through their open descriptors; no name is chowned
		}
		if err := s.chownAt(k.dir, p.name, p.abs, s.uid["pail"], s.gid["pail"], "pail:pail"); err != nil {
			return rollback(6, err)
		}
		if p.name == "" {
			chownedDir = true
		}
	}
	// a /var/lib/pail this run created gets the owner the package's tmpfiles gives it
	if d := k.createdState(); d != nil {
		if err := s.chownAt(d, "", "/var/lib/pail", s.uid["pail"], s.gid["pail"], "pail:pail"); err != nil {
			return rollback(6, err)
		}
	}

	// step 7: the old configuration goes only after the new one has started (step 8), so that a failed start can be
	// put back; with --no-start it goes now
	if err := failAt(o, 7); err != nil {
		return rollback(7, err)
	}
	if !o.noStart {
		if err := failAt(o, 8); err != nil {
			return rollback(8, err)
		}
		if err := s.systemctl("enable", "pail.target"); err != nil {
			return rollback(8, err)
		}
		since := time.Now()
		if err := s.systemctl("start", "pail.target"); err != nil {
			return rollback(8, err)
		}
		if err := waitStarted(s, o, since, ok.observe); err != nil {
			return rollback(8, err)
		}
	}
	k.close()
	if etcExists {
		if err := os.RemoveAll(staging); err != nil {
			fmt.Fprintf(s.stdout, "pail-setup install: warning: the old configuration at %s could not be removed: %v\n", s.show(staging), err)
		}
	}
	return nil
}

// show is how a path is named to the operator.
func (s *system) show(p string) string { return p }

// activeUnits are the services running before the installation. Under --root an installation (gate.env) counts as
// running.
func activeUnits(s *system, etc string) []string {
	var out []string
	if s.root != "" {
		if _, err := os.Lstat(filepath.Join(etc, "gate.env")); err == nil {
			out = append(out, stopOrder...)
		}
		return out
	}
	for _, unit := range stopOrder {
		if serviceActive(unit) {
			out = append(out, unit)
		}
	}
	return out
}

// targetEnabled tells whether pail.target was enabled before this run (under --root: when an installation is there).
func targetEnabled(s *system, etc string) bool {
	if s.root != "" {
		_, err := os.Lstat(filepath.Join(etc, "gate.env"))
		return err == nil
	}
	return exec.Command("systemctl", "is-enabled", "--quiet", "pail.target").Run() == nil
}

func stopAll(s *system) error {
	for _, unit := range stopOrder {
		if err := s.systemctl("stop", unit); err != nil {
			return err
		}
	}
	return nil
}

// startTimeout is how long step 8 waits for the gate to report ready.
const startTimeout = 45 * time.Second

// waitStarted checks that the start held: the gate logged PAIL_GATE_READY after since, and the services that run in
// this mode are still active a moment later (in observe the bridge stands down with status 0 and is not waited for;
// `check`, which runs next, fails CK-2 if it runs there). `systemctl start pail.target` alone returns before a service
// of Type=simple can fail.
func waitStarted(s *system, o *installOptions, since time.Time, observe bool) error {
	if s.root != "" {
		if o.testStartFails != "" {
			return fmt.Errorf("not active after the start: %s", o.testStartFails)
		}
		return nil
	}
	if _, err := exec.LookPath("journalctl"); err != nil {
		return fmt.Errorf("the start cannot be checked: journalctl is not on this system (%v)", err)
	}
	deadline := time.Now().Add(startTimeout)
	ready := false
	for !ready && time.Now().Before(deadline) {
		// the journal of this start of the gate only, by its invocation id: a clock that steps (NTP on a robot that
		// has just booted) neither brings in an older start nor hides this one
		id, _ := exec.Command("systemctl", "show", "-p", "InvocationID", "--value", "pail-gate.service").Output()
		args := []string{"--no-pager", "-o", "cat", "-u", "pail-gate.service", "--since", "@" + strconv.FormatInt(since.Unix(), 10)}
		if inv := strings.TrimSpace(string(id)); inv != "" {
			args = []string{"--no-pager", "-o", "cat", "_SYSTEMD_INVOCATION_ID=" + inv}
		}
		out, _ := exec.Command("journalctl", args...).Output()
		ready = strings.Contains(string(out), "PAIL_GATE_READY")
		if !ready {
			if !serviceActive("pail-gate.service") && exec.Command("systemctl", "is-failed", "--quiet", "pail-gate.service").Run() == nil {
				break
			}
			time.Sleep(time.Second)
		}
	}
	time.Sleep(2 * time.Second) // a service that dies right after the gate is ready
	var down []string
	for _, unit := range unitsThatRun(observe) {
		if !serviceActive(unit) {
			down = append(down, unit)
		}
	}
	switch {
	case len(down) > 0:
		return fmt.Errorf("not active after the start: %s (see journalctl -u %s)", strings.Join(down, ", "), down[0])
	case !ready:
		return fmt.Errorf("pail-gate.service did not report PAIL_GATE_READY within %v (see journalctl -u pail-gate.service)", startTimeout)
	}
	return nil
}

// restart starts again the services that were running before the installation.
func restart(s *system, active []string) {
	if len(active) == 0 {
		return
	}
	var err error
	if len(active) == len(stopOrder) {
		err = s.systemctl("start", "pail.target")
	} else {
		err = s.systemctl(append([]string{"start"}, active...)...)
	}
	if err != nil {
		fmt.Fprintf(s.stdout, "pail-setup install: the old services did not start again: %v\n", err)
		return
	}
	fmt.Fprintln(s.stdout, "pail-setup install: the old configuration is back and its services were started again")
}
