// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// `pail-setup bundle FILE`: a newer keyring bundle goes into the keyring place; a lower
// version, an expired bundle, a wrong signature or a lifetime above the installed limit is refused (78) and the bundle
// in place stays as it is. The checks are the install checks SC-7 and SC-11 against the installed root key, limit and
// floor.

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// installed installs the test's own configuration (bundle version 5) without starting, so that the installed root key
// is the material's.
func installed(t *testing.T) (string, *material) {
	t.Helper()
	config, root, m := freshPair(t)
	if code, out := install(t, root, config, "--no-start"); code != exitOK {
		t.Fatalf("install: exit %d\n%s", code, out)
	}
	return root, m
}

// specBytes is the signed bundle of spec, written aside (the configuration folder keeps its own bundle).
func specBytes(t *testing.T, m *material, s bundleSpec) string {
	t.Helper()
	keep, err := os.ReadFile(m.path("keys/" + bundleFile))
	if err != nil {
		t.Fatal(err)
	}
	m.writeBundle(t, s)
	b, err := os.ReadFile(m.path("keys/" + bundleFile))
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, m.path("keys/"+bundleFile), keep, 0o644)
	p := filepath.Join(t.TempDir(), "new_bundle.json")
	mustWrite(t, p, b, 0o644)
	return p
}

func bundleCmd(t *testing.T, root, file string) (int, string) {
	t.Helper()
	return runSetup(t, "bundle", "--root", root, file)
}

func TestBundleNewerGoesIn(t *testing.T) {
	root, m := installed(t)
	floor, err := os.ReadFile(keyringAt(root, "keyring_state.json"))
	if err != nil {
		t.Fatal(err)
	}
	file := specBytes(t, m, m.defaultBundle(6))
	code, out := bundleCmd(t, root, file)
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	want, _ := os.ReadFile(file)
	got, err := os.ReadFile(keyringAt(root, bundleFile))
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("the keyring place does not hold the new bundle (err %v)", err)
	}
	if after, _ := os.ReadFile(keyringAt(root, "keyring_state.json")); !bytes.Equal(after, floor) {
		t.Errorf("the floor changed: %q -> %q (the gate raises it, not pail-setup)", floor, after)
	}
	if !strings.Contains(out, "version 6") {
		t.Errorf("the output does not name the version placed:\n%s", out)
	}
}

func TestBundleRefusals(t *testing.T) {
	cases := []struct {
		name, id string
		spec     func(m *material) bundleSpec
	}{
		{"lower version", "SC-11", func(m *material) bundleSpec { return m.defaultBundle(4) }},
		{"same version", "SC-11", func(m *material) bundleSpec { return m.defaultBundle(5) }},
		{"expired", "SC-7", func(m *material) bundleSpec {
			s := m.defaultBundle(6)
			s.issued, s.expires = m.now.Add(-10*time.Hour), m.now.Add(-time.Hour)
			return s
		}},
		{"wrong signature", "SC-7", func(m *material) bundleSpec {
			s := m.defaultBundle(6)
			s.signedBy = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, 32))
			return s
		}},
		{"lifetime above the installed limit", "SC-7", func(m *material) bundleSpec {
			s := m.defaultBundle(6)
			s.expires = m.now.Add(30 * time.Hour) // install's default limit is 86400 s
			return s
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root, m := installed(t)
			file := specBytes(t, m, c.spec(m))
			before := snapshot(t, root)
			code, out := bundleCmd(t, root, file)
			if code != exitRefuseC {
				t.Errorf("exit %d, want %d\n%s", code, exitRefuseC, out)
			}
			if !strings.Contains(out, refusedLine+c.id) {
				t.Errorf("the refusal does not start with %q:\n%s", refusedLine+c.id, out)
			}
			if same, diff := sameRows(before, snapshot(t, root)); !same {
				t.Errorf("the installation root changed:\n%s", diff)
			}
		})
	}
}

// Without an installation there is no root key to check against: the command stops (1) and changes nothing.
func TestBundleWithoutInstallation(t *testing.T) {
	_, root, m := freshPair(t)
	file := specBytes(t, m, m.defaultBundle(6))
	code, out := bundleCmd(t, root, file)
	if code != exitOther {
		t.Errorf("exit %d, want %d\n%s", code, exitOther, out)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Errorf("something was written: %v", entries)
	}
}

// The hidden --root is refused when it resolves to the real root, like install's.
func TestBundleRootIsNotTheRealRoot(t *testing.T) {
	code, out := runSetup(t, "bundle", "--root", "/", "/nonexistent.json")
	if code != exitUsageC {
		t.Errorf("exit %d, want %d\n%s", code, exitUsageC, out)
	}
	if !strings.Contains(out, "--root") {
		t.Errorf("the usage error does not name --root:\n%s", out)
	}
	hcode, help := runSetup(t, "bundle", "-h")
	if hcode != exitOK || !strings.Contains(help, "usage: pail-setup bundle FILE") {
		t.Errorf("bundle -h: exit %d, want the bundle usage:\n%s", hcode, help)
	}
	if strings.Contains(help, "--root") {
		t.Errorf("the help shows the hidden option --root:\n%s", help)
	}
}
