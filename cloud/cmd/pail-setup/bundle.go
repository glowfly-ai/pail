// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// `bundle`: put one keyring bundle into the keyring place by hand, after the install checks SC-7 and SC-11 against
// what is installed (the root key, the lifetime limit the gate uses, the version floor and the bundle in place).

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/glowfly/pail/services/internal/crypto"
)

const bundleUsage = `usage: pail-setup bundle FILE

Checks one keyring bundle against the installation (signature with the installed root key, expiry, the lifetime
limit the gate uses, the version floor, newer than the bundle in place) and puts it into /var/lib/pail/keyring.
Use it when the agent does not fetch bundles from the Issuer.
`

func runBundle(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bundle", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var root string
	fs.StringVar(&root, "root", "", "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, bundleUsage)
			return exitOK
		}
		fmt.Fprintf(stderr, "pail-setup bundle: %v\n%s", err, bundleUsage)
		return exitUsageC
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	switch {
	case set["root"] && root == "":
		fmt.Fprintf(stderr, "pail-setup bundle: --root needs a folder\n%s", bundleUsage)
		return exitUsageC
	case set["root"] && isRealRoot(root):
		fmt.Fprintf(stderr, "pail-setup bundle: --root %s is the real root; run without --root on this system\n%s", root, bundleUsage)
		return exitUsageC
	case fs.NArg() != 1:
		fmt.Fprintf(stderr, "pail-setup bundle: one bundle file is required\n%s", bundleUsage)
		return exitUsageC
	}
	file := fs.Arg(0)
	s := &system{root: root, stdout: stdout}
	if s.root == "" {
		if os.Geteuid() != 0 {
			fmt.Fprintln(stderr, "pail-setup bundle: run as root")
			return exitFailure
		}
		s.uid, s.gid = map[string]int{"root": 0}, map[string]int{"root": 0}
		u, err := user.Lookup("pail")
		if err != nil {
			fmt.Fprintln(stderr, "pail-setup bundle: the user pail does not exist; install the package pail-robot-agent first")
			return exitFailure
		}
		s.uid["pail"], _ = strconv.Atoi(u.Uid)
		s.gid["pail"], _ = strconv.Atoi(u.Gid)
	} else if st, err := os.Stat(s.root); err != nil || !st.IsDir() {
		fmt.Fprintf(stderr, "pail-setup bundle: --root %s is not a folder\n", s.root)
		return exitUsageC
	}
	refuse := func(id, format string, a ...interface{}) int {
		fmt.Fprintf(stdout, "%s%s %s\n", refusedLine, id, fmt.Sprintf(format, a...))
		return exitRefuseC
	}
	fail := func(format string, a ...interface{}) int {
		fmt.Fprintf(stderr, "pail-setup bundle: "+format+"\n", a...)
		return exitFailure
	}

	// what is installed: the root key and the lifetime limit the gate reads
	etc := s.at("/etc/pail")
	pubText, err := readRegularNoFollow(filepath.Join(etc, "keys", "root_pub.b64"))
	if err != nil {
		return fail("no installation to check against (run pail-setup install first): %v", err)
	}
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(pubText)))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fail("/etc/pail/keys/root_pub.b64 is not an Ed25519 public key")
	}
	limit, err := installedLimit(filepath.Join(etc, "gate.env"))
	if err != nil {
		return fail("%v", err)
	}

	raw, err := os.ReadFile(file)
	if err != nil {
		return fail("%v", err)
	}
	p, _, err := crypto.VerifyBundle(raw, ed25519.PublicKey(pub))
	if err != nil {
		return refuse("SC-7", "%s does not verify with the installed root key: %v", file, err)
	}
	now := time.Now()
	expires := time.Unix(p.ExpiresAtUnix, 0)
	if !now.Before(expires) {
		return refuse("SC-7", "the keyring bundle expired at %s", expires.UTC().Format(time.RFC3339))
	}
	if remaining := expires.Sub(now); remaining > time.Duration(limit)*time.Second {
		return refuse("SC-7", "the keyring bundle has %s left, above the installed limit of %d seconds", remaining.Round(time.Second), limit)
	}

	// the keyring place, read and written only through descriptors
	if err := inspectKeyringPlace(s); err != nil {
		return fail("%v", err)
	}
	t := &tracker{}
	k, err := openKeyringPlace(s, t)
	if err != nil {
		return fail("%v", err)
	}
	defer k.close()
	created := func() { k.removeCreated(); t.undo() }
	floor, err := readState(k.dir, stateFile)
	if err != nil {
		created()
		return fail("%v", err)
	}
	if floor.exists {
		var st struct {
			LastVersion uint64 `json:"last_version"`
		}
		if err := json.Unmarshal(floor.data, &st); err != nil {
			created()
			return fail("/var/lib/pail/keyring/%s does not read: %v", stateFile, err)
		}
		if p.BundleVersion < st.LastVersion {
			created()
			return refuse("SC-11", "the bundle version %d is below the installed floor %d", p.BundleVersion, st.LastVersion)
		}
	}
	inPlace, err := readState(k.dir, bundleFile)
	if err != nil {
		created()
		return fail("%v", err)
	}
	if inPlace.exists {
		if q, _, err := crypto.VerifyBundle(inPlace.data, ed25519.PublicKey(pub)); err == nil && p.BundleVersion <= q.BundleVersion {
			created()
			return refuse("SC-11", "the bundle version %d is not newer than the bundle in place (version %d)", p.BundleVersion, q.BundleVersion)
		}
	}
	u, g := s.uid["pail"], s.gid["pail"]
	if s.root != "" {
		u, g = -1, -1 // recorded by chownAt below
	}
	if err := writeAt(k.dir, bundleFile, raw, 0o640, u, g); err != nil {
		created()
		return fail("%v", err)
	}
	if s.root != "" {
		if err := s.chownAt(k.dir, bundleFile, "/var/lib/pail/keyring/"+bundleFile, s.uid["pail"], s.gid["pail"], "pail:pail"); err != nil {
			return fail("%v", err)
		}
	}
	fmt.Fprintf(stdout, "placed: keyring bundle version %d, expires %s; the gate reads it on its next poll\n",
		p.BundleVersion, expires.UTC().Format(time.RFC3339))
	return exitOK
}

// installedLimit reads PAIL_KEYRING_MAX_LIFETIME_SEC from the installed gate environment file.
func installedLimit(path string) (int64, error) {
	b, err := readRegularNoFollow(path)
	if err != nil {
		return 0, fmt.Errorf("no installation to check against (run pail-setup install first): %v", err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "PAIL_KEYRING_MAX_LIFETIME_SEC="); ok {
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil || n <= 0 {
				return 0, fmt.Errorf("/etc/pail/gate.env: PAIL_KEYRING_MAX_LIFETIME_SEC=%s is not a positive number", v)
			}
			return n, nil
		}
	}
	return 0, fmt.Errorf("/etc/pail/gate.env has no PAIL_KEYRING_MAX_LIFETIME_SEC")
}
