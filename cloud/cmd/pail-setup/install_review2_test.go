// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// More cases of `install`: links to folders inside the operator's folder (a graph of them is
// copied once per path through it), a copy without a bound, an empty --root, and the hidden test options with a root
// that is the real root.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func refusedWith(t *testing.T, id, out string) {
	t.Helper()
	if !regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(refusedPrefix+id) + `\b`).MatchString(out) {
		t.Errorf("no line starting with %q:\n%s", refusedPrefix+id, out)
	}
}

// installRefused runs install on the configuration and requires a quick refusal that leaves the root as it was.
func installRefused(t *testing.T, root, config, id string) string {
	t.Helper()
	before := snapshot(t, root)
	start := time.Now()
	code, out := install(t, root, config, "--no-start")
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("the refusal took %v", took)
	}
	if code != exitRefused {
		t.Errorf("exit %d, want %d\n%s", code, exitRefused, out)
	}
	refusedWith(t, id, out)
	if same, diff := sameRows(before, snapshot(t, root)); !same {
		t.Errorf("the refusal changed the installation root:\n%s", diff)
	}
	if _, err := os.Lstat(filepath.Join(root, "etc", "pail.staging")); !os.IsNotExist(err) {
		t.Errorf("the staging folder is left behind (%v)", err)
	}
	return out
}

// A link to a folder inside the operator's folder is refused (SC-2): only links to files are taken.
func TestReview2LinkToAFolderInsideIsRefused(t *testing.T) {
	config, root, _ := freshPair(t)
	// a folder without key material, so that no other rule refuses the copy
	if err := os.Mkdir(filepath.Join(config, "notes"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(config, "notes", "readme.txt"), []byte("notes\n"), 0o644)
	controlRoot := filepath.Join(t.TempDir(), "root")
	if err := os.Mkdir(controlRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if code, out := install(t, controlRoot, config, "--no-start"); code != 0 {
		t.Fatalf("control: the folder with notes/ and no link: exit %d, want 0\n%s", code, out)
	}
	if err := os.Symlink("notes", filepath.Join(config, "notes2")); err != nil {
		t.Fatal(err)
	}
	out := installRefused(t, root, config, "SC-2")
	if !strings.Contains(out, "notes2") {
		t.Errorf("the refusal does not name the link notes2:\n%s", out)
	}
}

// A graph of links to folders (three ways at each of three levels, no loop) is refused at once, not copied 27 times.
func TestReview2GraphOfFolderLinksIsRefused(t *testing.T) {
	config, root, _ := freshPair(t)
	d := filepath.Join(config, "x")
	for i := 0; i < 3; i++ {
		if err := os.MkdirAll(filepath.Join(d, "n"), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, l := range []string{"a", "b"} {
			if err := os.Symlink("n", filepath.Join(d, l)); err != nil {
				t.Fatal(err)
			}
		}
		d = filepath.Join(d, "n")
	}
	mustWrite(t, filepath.Join(d, "leaf.txt"), []byte("leaf\n"), 0o644)
	installRefused(t, root, config, "SC-2")
}

// A link to a file inside the folder, the shape ros2 security writes in every enclave, is still taken.
func TestReview2LinkToAFileInsideIsTaken(t *testing.T) {
	config, root, _ := freshPair(t)
	if err := os.Symlink("../policy.yaml", filepath.Join(config, "keys", "policy-link.yaml")); err != nil {
		t.Fatal(err)
	}
	if code, out := install(t, root, config, "--no-start"); code != 0 {
		t.Fatalf("install with a link to a file inside the tree: exit %d, want 0\n%s", code, out)
	}
}

// The copy has an upper bound on entries: a folder with more entries than the bound is refused (SC-2), and the
// refusal names the number found and the bound.
func TestReview2TooManyEntriesIsRefused(t *testing.T) {
	config, root, _ := freshPair(t)
	many := filepath.Join(config, "many")
	if err := os.Mkdir(many, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= maxCopyEntries; i++ {
		if err := os.WriteFile(filepath.Join(many, "f"+itoa(i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out := installRefused(t, root, config, "SC-2")
	if !strings.Contains(out, itoa(maxCopyEntries)) {
		t.Errorf("the refusal does not name the bound %d:\n%s", maxCopyEntries, out)
	}
}

// The copy has an upper bound on bytes: a file that takes the folder over the bound is refused (SC-2) before it is
// read, and the refusal names the bound.
func TestReview2TooManyBytesIsRefused(t *testing.T) {
	config, root, _ := freshPair(t)
	f, err := os.Create(filepath.Join(config, "big.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxCopyBytes + 1); err != nil { // sparse: no disk is used
		t.Fatal(err)
	}
	f.Close()
	out := installRefused(t, root, config, "SC-2")
	if !strings.Contains(out, itoa(maxCopyBytes)) {
		t.Errorf("the refusal does not name the bound %d:\n%s", maxCopyBytes, out)
	}
}

// A link whose target passes through a link that leaves the folder is refused, though its own text stays inside
// (sub -> a folder outside, chained -> sub/<file>).
func TestReview2ChainedLinkThatLeavesIsRefused(t *testing.T) {
	config, root, _ := freshPair(t)
	outside := t.TempDir()
	mustWrite(t, filepath.Join(outside, "secret.txt"), []byte("outside\n"), 0o644)
	if err := os.Symlink(outside, filepath.Join(config, "sub")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("sub/secret.txt", filepath.Join(config, "chained.txt")); err != nil {
		t.Fatal(err)
	}
	out := installRefused(t, root, config, "SC-2")
	if !strings.Contains(out, "sub") && !strings.Contains(out, "chained.txt") {
		t.Errorf("the refusal names neither link:\n%s", out)
	}
}

// After a failed step the keyring folder gets back the owner it had before the run (the chown of step 6 is undone).
func TestReview2KeyringFolderOwnerIsGivenBack(t *testing.T) {
	config, root, m := freshPair(t)
	preinstall(t, root, testRobot, 5)
	m.writeBundle(t, m.defaultBundle(6))
	fi, err := os.Lstat(filepath.Join(root, "var", "lib", "pail", "keyring"))
	if err != nil {
		t.Fatal(err)
	}
	want := ownerOf(t, fi)
	code, out := install(t, root, config, "--fail-at", "8")
	if code != exitOther {
		t.Fatalf("exit %d, want %d\n%s", code, exitOther, out)
	}
	if got := lastChown(out, "/var/lib/pail/keyring"); got != want {
		t.Errorf("last owner of the keyring folder %q, want the owner it had, %s:\n%s", got, want, out)
	}
}

// A temporary file that an earlier, interrupted run left in the keyring folder is removed by the next installation.
func TestReview2StaleTemporaryFileIsRemoved(t *testing.T) {
	config, root, _ := freshPair(t)
	preinstall(t, root, testRobot, 5)
	stale := filepath.Join(root, "var", "lib", "pail", "keyring", ".pail-setup-4242-"+bundleFile)
	mustWrite(t, stale, []byte("{}\n"), 0o600)
	if code, out := install(t, root, config, "--no-start"); code != 0 {
		t.Fatalf("install: exit %d\n%s", code, out)
	}
	if _, err := os.Lstat(stale); !os.IsNotExist(err) {
		t.Errorf("the temporary file of an earlier run is still there (%v)", err)
	}
}

// A /var/lib/pail that this run creates (the package's tmpfiles had not run) gets the owner tmpfiles gives it,
// pail:pail; one that was there is not touched.
func TestReview2CreatedStateFolderBelongsToPail(t *testing.T) {
	config, root, _ := freshPair(t)
	code, out := install(t, root, config, "--no-start")
	if code != 0 {
		t.Fatalf("install: exit %d\n%s", code, out)
	}
	if got := lastChown(out, "/var/lib/pail"); got != "pail:pail" {
		t.Errorf("owner of the /var/lib/pail this run created %q, want pail:pail:\n%s", got, out)
	}
	config, root, _ = freshPair(t)
	tmpfilesShape(t, root)
	code, out = install(t, root, config, "--no-start")
	if code != 0 {
		t.Fatalf("install over the package's folders: exit %d\n%s", code, out)
	}
	if got := lastChown(out, "/var/lib/pail"); got != "" {
		t.Errorf("the /var/lib/pail of the package was given the owner %q; it is not this run's to change:\n%s", got, out)
	}
}

// --root given with an empty value is a usage error, never an installation on the real system.
func TestReview2EmptyRootIsAUsageError(t *testing.T) {
	config, _, _ := freshPair(t)
	code, out := runSetup(t, "install", "--root", "", "--config", config, "--issuer", testIssuer, "--no-start")
	if code != exitUsage {
		t.Errorf("--root \"\": exit %d, want %d\n%s", code, exitUsage, out)
	}
}

// The hidden test options are refused with a root that resolves to the real root.
func TestReview2HiddenOptionsRefuseTheRealRoot(t *testing.T) {
	config, _, _ := freshPair(t)
	for _, hook := range [][]string{{"--test-after-copy", "true"}, {"--test-start-fails", "pail-gate.service"}, {"--fail-at", "6"}} {
		args := append([]string{"install", "--root", "/tmp/..", "--config", config, "--issuer", testIssuer, "--no-start"}, hook...)
		if code, out := runSetup(t, args...); code != exitUsage {
			t.Errorf("%v with --root /tmp/..: exit %d, want %d\n%s", hook, code, exitUsage, out)
		}
	}
}

func itoa(i int) string {
	const digits = "0123456789"
	if i == 0 {
		return "0"
	}
	s := ""
	for ; i > 0; i /= 10 {
		s = string(digits[i%10]) + s
	}
	return s
}

func regexpMatch(re, s string) bool { return regexp.MustCompile(re).MatchString(s) }
