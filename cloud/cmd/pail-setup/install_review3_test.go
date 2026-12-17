// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// More cases of `install`: the keyring place is read again after the services stop
// and before the configuration is exchanged. A test changes the keyring place at that moment through the hidden option
// --test-before-exchange (only with --root): a newer bundle the agent fetched, a floor the gate raised, or a link
// planted after the first look. Each is caught before /etc/pail is exchanged, and nothing is written through a link.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// keyringAt is the keyring place under an installation root.
func keyringAt(root, name string) string {
	return filepath.Join(root, "var", "lib", "pail", "keyring", name)
}

// bundleBytes are the bytes of a bundle signed by the material's root key, without touching its configuration folder.
func bundleBytes(t *testing.T, m *material, version uint64) []byte {
	t.Helper()
	keep, err := os.ReadFile(m.path("keys/" + bundleFile))
	if err != nil {
		t.Fatal(err)
	}
	m.writeBundle(t, m.defaultBundle(version))
	b, err := os.ReadFile(m.path("keys/" + bundleFile))
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, m.path("keys/"+bundleFile), keep, 0o644)
	return b
}

// notExchanged requires that /etc/pail is the configuration it was before the run and that no staging place is left.
func notExchanged(t *testing.T, root string, before []string) {
	t.Helper()
	if same, diff := sameRows(before, snapshot(t, filepath.Join(root, "etc", "pail"))); !same {
		t.Errorf("/etc/pail changed:\n%s", diff)
	}
	if _, err := os.Lstat(filepath.Join(root, "etc", "pail.staging")); !os.IsNotExist(err) {
		t.Errorf("the staging folder is left behind (%v)", err)
	}
}

// The services that were running are started again after a failure before the exchange.
func restarted(t *testing.T, out string) {
	t.Helper()
	if !regexp.MustCompile(`(?m)^pail-setup\[root\]: systemctl start `).MatchString(out) {
		t.Errorf("no record that the old services were started again:\n%s", out)
	}
}

// A bundle newer than the one being installed, placed by the agent after the checks, is not replaced by an older one.
func TestReview3NewerBundleInPlaceIsKept(t *testing.T) {
	config, root, m := freshPair(t)
	preinstall(t, root, testRobot, 5)
	m.writeBundle(t, m.defaultBundle(6))
	newer := filepath.Join(t.TempDir(), "newer.json")
	mustWrite(t, newer, bundleBytes(t, m, 7), 0o644)
	before := snapshot(t, filepath.Join(root, "etc", "pail"))
	code, out := install(t, root, config, "--test-before-exchange", fmt.Sprintf("cp '%s' '%s'", newer, keyringAt(root, bundleFile)))
	if code != exitOther {
		t.Errorf("exit %d, want %d\n%s", code, exitOther, out)
	}
	if !regexp.MustCompile(`version 7\b.*\bversion 6\b`).MatchString(out) {
		t.Errorf("the failure does not name the version in place (7) and the version being installed (6):\n%s", out)
	}
	// the hook ran after the stop: the services were stopped before the keyring place was read again
	if n := countRecords(out, `systemctl stop `); n == 0 {
		t.Errorf("no stop before the keyring place was read again:\n%s", out)
	}
	notExchanged(t, root, before)
	restarted(t, out)
	got, _ := os.ReadFile(keyringAt(root, bundleFile))
	want, _ := os.ReadFile(newer)
	if string(got) != string(want) {
		t.Error("the newer bundle in place was replaced")
	}
}

// A bundle in place that does not verify with the new root key is not a reason to stop: it is replaced as before.
func TestReview3UnverifiedBundleInPlaceIsReplaced(t *testing.T) {
	config, root, m := freshPair(t)
	preinstall(t, root, testRobot, 5) // signed by another root key
	m.writeBundle(t, m.defaultBundle(6))
	code, out := install(t, root, config, "--no-start", "--test-before-exchange", "true")
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	got, _ := os.ReadFile(keyringAt(root, bundleFile))
	want, _ := os.ReadFile(m.path("keys/" + bundleFile))
	if string(got) != string(want) {
		t.Error("the bundle in place is not the new one")
	}
}

// A floor the gate raised after the checks stops the installation before the exchange.
func TestReview3RaisedFloorIsSeenBeforeTheExchange(t *testing.T) {
	config, root, m := freshPair(t)
	preinstall(t, root, testRobot, 5)
	m.writeBundle(t, m.defaultBundle(6))
	before := snapshot(t, filepath.Join(root, "etc", "pail"))
	floor := keyringAt(root, stateFile)
	code, out := install(t, root, config, "--test-before-exchange", fmt.Sprintf("printf '{\"last_version\":7}\\n' > '%s'", floor))
	if code != exitOther {
		t.Errorf("exit %d, want %d\n%s", code, exitOther, out)
	}
	notExchanged(t, root, before)
	restarted(t, out)
	if v := floorVersion(t, floor); v != 7 {
		t.Errorf("floor %d after the run, want 7 (the gate's)", v)
	}
}

// A link planted in the keyring place after the first look is caught before the exchange; its target keeps its bytes.
func TestReview3LinkPlantedAfterTheFirstLook(t *testing.T) {
	for _, c := range []struct{ name, link string }{
		{"keyring folder", "var/lib/pail/keyring"},
		{"bundle", "var/lib/pail/keyring/" + bundleFile},
		{"floor", "var/lib/pail/keyring/" + stateFile},
	} {
		c := c
		t.Run(c.name, func(t *testing.T) {
			config, root, m := freshPair(t)
			preinstall(t, root, testRobot, 5)
			m.writeBundle(t, m.defaultBundle(6))
			at := filepath.Join(root, filepath.FromSlash(c.link))
			victimDir := t.TempDir()
			victim := filepath.Join(victimDir, "victim")
			before := snapshot(t, filepath.Join(root, "etc", "pail"))
			// what the target must still hold afterwards: a copy of the same thing, named victim
			refDir := t.TempDir()
			if out, err := exec.Command("cp", "-Rp", at, filepath.Join(refDir, "victim")).CombinedOutput(); err != nil {
				t.Fatalf("cp: %v %s", err, out)
			}
			want := snapshot(t, refDir)
			hook := fmt.Sprintf("mv '%s' '%s' && ln -s '%s' '%s'", at, victim, victim, at)
			code, out := install(t, root, config, "--test-before-exchange", hook)
			if code == 0 {
				t.Fatalf("exit 0 with a link planted at /%s\n%s", c.link, out)
			}
			if fi, err := os.Lstat(at); err != nil || fi.Mode()&os.ModeSymlink == 0 {
				t.Fatalf("precondition: the hook did not plant the link (%v)", err)
			}
			if same, diff := sameRows(want, snapshot(t, victimDir)); !same {
				t.Errorf("the target of the link changed:\n%s", diff)
			}
			notExchanged(t, root, before)
			restarted(t, out)
		})
	}
}

// The hook that runs nothing harmful does not change the result; the option is hidden and needs --root.
func TestReview3HookIsATestOption(t *testing.T) {
	config, root, _ := freshPair(t)
	if code, out := install(t, root, config, "--no-start", "--test-before-exchange", "true"); code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	for _, args := range [][]string{
		{"install", "--config", config, "--issuer", testIssuer, "--test-before-exchange", "true"},
		{"install", "--root", "/tmp/..", "--config", config, "--issuer", testIssuer, "--no-start", "--test-before-exchange", "true"},
	} {
		if code, out := runSetup(t, args...); code != exitUsage {
			t.Errorf("%v: exit %d, want %d\n%s", args, code, exitUsage, out)
		}
	}
	_, help := runSetup(t, "install", "-h")
	if strings.Contains(help, "test-before-exchange") {
		t.Error("the help shows the hidden option --test-before-exchange")
	}
}

// A failing hook stops the installation before the exchange and starts again what was running.
func TestReview3FailingHookStopsBeforeTheExchange(t *testing.T) {
	config, root, m := freshPair(t)
	preinstall(t, root, testRobot, 5)
	m.writeBundle(t, m.defaultBundle(6))
	before := snapshot(t, root)
	code, out := install(t, root, config, "--test-before-exchange", "false")
	if code != exitOther {
		t.Errorf("exit %d, want %d\n%s", code, exitOther, out)
	}
	if same, diff := sameRows(before, snapshot(t, root)); !same {
		t.Errorf("the end state is not the start state:\n%s", diff)
	}
	restarted(t, out)
}

// The staging place is only the installing user's from its creation: at the moment the checks start, it and every
// folder in it are 0700, and as root on Linux every entry belongs to root. The checks and steps 1 to 3 read it by path;
// this is what keeps another user from changing it between the copy and the exchange.
func TestReview3StagingIsOnlyTheInstallersFromTheStart(t *testing.T) {
	config, root, _ := freshPair(t)
	staging := filepath.Join(root, "etc", "pail.staging")
	list := filepath.Join(t.TempDir(), "staging.txt")
	// one line per entry: mode bits in octal, owner uid, type, path
	hook := fmt.Sprintf("cd '%s' && find . -exec stat -c '%%a %%u %%F %%n' {} + > '%s' 2>/dev/null || find . -exec stat -f '%%Lp %%u %%HT %%N' {} + > '%s'", staging, list, list)
	// under umask 022 (a usual root shell): the modes must not come from a strict umask of the test host
	cmd := exec.Command("/bin/sh", "-c", `umask 022 && exec "$0" "$@"`, builtSetup(t), "install", "--root", root, "--config", config,
		"--issuer", testIssuer, "--no-start", "--test-after-copy", hook)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	b, err := os.ReadFile(list)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) < 10 {
		t.Fatalf("precondition: the hook listed %d entries:\n%s", len(lines), b)
	}
	uid := fmt.Sprint(os.Geteuid())
	for _, line := range lines {
		f := strings.SplitN(line, " ", 4)
		if len(f) < 4 {
			t.Fatalf("listing line %q", line)
		}
		mode, owner, kind, name := f[0], f[1], strings.ToLower(f[2]), f[3]
		if strings.HasPrefix(kind, "directory") && mode != "700" {
			t.Errorf("folder %s in the staging place has mode %s, want 700", name, mode)
		}
		if owner != uid {
			t.Errorf("%s in the staging place belongs to uid %s, want the installing user %s", name, owner, uid)
		}
	}
}

// The folder that holds the staging place must belong to the installing user and be writable by nobody else; when it is
// not, the installation stops before anything is copied.
func TestReview3UnsafeParentOfTheStagingPlaceIsRefused(t *testing.T) {
	config, root, _ := freshPair(t)
	etc := filepath.Join(root, "etc")
	if err := os.MkdirAll(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(etc, 0o777); err != nil {
		t.Fatal(err)
	}
	code, out := install(t, root, config, "--no-start")
	if code != exitOther {
		t.Errorf("exit %d, want %d\n%s", code, exitOther, out)
	}
	if !strings.Contains(out, "/etc") {
		t.Errorf("the failure does not name /etc:\n%s", out)
	}
	if entries, _ := os.ReadDir(etc); len(entries) != 0 {
		t.Errorf("something was written into the unsafe folder: %v", entries)
	}
}

// A newer bundle that is already in place when the run starts is refused by the checks (SC-11, exit 78), before
// anything is stopped: the agent fetches bundles every few minutes, so this is the usual case on a running robot.
func TestReview3NewerBundleAlreadyInPlaceIsRefusedByTheChecks(t *testing.T) {
	config, root, m := freshPair(t)
	preinstall(t, root, testRobot, 5)
	mustWrite(t, keyringAt(root, bundleFile), bundleBytes(t, m, 7), 0o640)
	m.writeBundle(t, m.defaultBundle(6))
	out := installRefused(t, root, config, "SC-11")
	if !regexp.MustCompile(`version 7\b.*\bversion 6\b|\b6\b.*\bnewer\b.*\b7\b|\b7\b.*\b6\b`).MatchString(out) {
		t.Errorf("the refusal does not name the versions 7 and 6:\n%s", out)
	}
	if n := countRecords(out, `systemctl `); n != 0 {
		t.Errorf("%d systemctl records for a refusal by the checks:\n%s", n, out)
	}
}
