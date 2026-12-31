// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// `status` and `remove`.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/glowfly/pail/services/internal/crypto"
)

const statusUsage = `usage: pail-setup status

Shows the package version, the profile, the robot name, the state of the services, the remaining periods of the
certificates and the keyring bundle, and the number of reports left in the agent's queue.
`

const removeUsage = `usage: pail-setup remove --yes

Shows status, stops the services in the stop order, disables pail.target and deletes /etc/pail and /var/lib/pail.
`

// parseRootOnly parses a command whose only options are the hidden --root and the given booleans.
func parseRootOnly(name, usage string, args []string, bools map[string]*bool, stdout, stderr io.Writer) (*system, int) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var root string
	fs.StringVar(&root, "root", "", "")
	for k, v := range bools {
		fs.BoolVar(v, k, false, "")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usage)
			return nil, exitOK
		}
		fmt.Fprintf(stderr, "pail-setup %s: %v\n%s", name, err, usage)
		return nil, exitUsageC
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	bad := func(format string, a ...interface{}) (*system, int) {
		fmt.Fprintf(stderr, "pail-setup %s: "+format+"\n%s", append([]interface{}{name}, append(a, usage)...)...)
		return nil, exitUsageC
	}
	switch {
	case set["root"] && root == "":
		return bad("--root needs a folder")
	case set["root"] && isRealRoot(root):
		return bad("--root %s is the real root; run without --root on this system", root)
	case fs.NArg() != 0:
		return bad("unexpected argument %q", fs.Arg(0))
	}
	if root != "" {
		if st, err := os.Stat(root); err != nil || !st.IsDir() {
			return bad("--root %s is not a folder", root)
		}
	}
	return &system{root: root, stdout: stdout}, exitOK
}

func left(t time.Time) string {
	d := time.Until(t)
	if d <= 0 {
		return "expired"
	}
	return fmt.Sprintf("%dd %dh left", int(d/(24*time.Hour)), int(d%(24*time.Hour)/time.Hour))
}

// queuedReports counts the records of the agent's report log from the persisted head, the way the agent counts them
// when it opens the log (record: u32 BE length, bytes, u32 BE crc32; it stops at the first record that does not fit).
func queuedReports(dir string) (int, error) {
	b, err := os.ReadFile(filepath.Join(dir, "queue.log"))
	if os.IsNotExist(err) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	size := int64(len(b))
	off := int64(0)
	if h, err := os.ReadFile(filepath.Join(dir, "queue.head")); err == nil {
		if n, err := strconv.ParseInt(strings.TrimSpace(string(h)), 10, 64); err == nil && n >= 0 && n <= size {
			off = n
		}
	}
	count := 0
	for off+4 <= size {
		n := int64(binary.BigEndian.Uint32(b[off : off+4]))
		if n == 0 || n > 1<<20 || off+4+n+4 > size {
			break
		}
		off += 4 + n + 4
		count++
	}
	return count, nil
}

func showStatus(s *system, w io.Writer) {
	// to-do row 130: an observe robot says so before anything else
	if policyObserve(s.at("/etc/pail/policy.yaml")) {
		fmt.Fprintln(w, observeBanner)
	}
	version := readEnvFile(s.at("/usr/share/pail/build_info.env"))["PAIL_BUILD_VERSION"]
	if version == "" {
		version = "unknown (no /usr/share/pail/build_info.env)"
	}
	fmt.Fprintf(w, "version: %s\n", version)
	etc := s.at("/etc/pail")
	gate := readEnvFile(filepath.Join(etc, "gate.env"))
	if gate == nil {
		fmt.Fprintln(w, "profile: not installed")
		return
	}
	fmt.Fprintf(w, "profile: %s\n", gate["PAIL_PROFILE"])
	if names := allowedReaders(etc); len(names) > 0 {
		fmt.Fprintf(w, "command readers allowed besides the gate: %s (they receive the commands unfiltered)\n", strings.Join(names, ", "))
	}
	if id := gate["PAIL_ROBOT_ID"]; id != "" {
		fmt.Fprintf(w, "robot: %s\n", id)
	}
	if s.root != "" {
		fmt.Fprintln(w, "services: not queried (--root)")
	} else {
		var states []string
		for _, unit := range stopOrder {
			out, _ := exec.Command("systemctl", "is-active", unit).Output()
			states = append(states, unit+" "+strings.TrimSpace(string(out)))
		}
		fmt.Fprintf(w, "services: %s\n", strings.Join(states, ", "))
	}
	if gate["PAIL_PROFILE"] != "production" {
		return
	}
	agent := readEnvFile(filepath.Join(etc, "agent.env"))
	for _, c := range []struct{ name, path string }{{"client", gate["PAIL_GRPC_CERT"]}, {"server", agent["PAIL_GRPC_CERT"]}} {
		if c.path == "" {
			continue
		}
		cert, _, err := readCert(s.at(c.path))
		if err != nil {
			fmt.Fprintf(w, "%s certificate: does not read: %v\n", c.name, err)
			continue
		}
		fmt.Fprintf(w, "%s certificate: expires %s (%s)\n", c.name, cert.NotAfter.UTC().Format(time.RFC3339), left(cert.NotAfter))
	}
	pubText, err := os.ReadFile(s.at(gate["PAIL_ROOT_PUBKEY_FILE"]))
	pub, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(string(pubText)))
	raw, rerr := readRegularNoFollow(s.at(gate["PAIL_KEYRING_BUNDLE"]))
	switch {
	case err != nil || len(pub) != ed25519.PublicKeySize:
		fmt.Fprintln(w, "keyring bundle: the installed root key does not read")
	case rerr != nil:
		fmt.Fprintf(w, "keyring bundle: does not read: %v\n", rerr)
	default:
		if p, _, err := crypto.VerifyBundle(raw, ed25519.PublicKey(pub)); err != nil {
			fmt.Fprintf(w, "keyring bundle: does not verify with the installed root key: %v\n", err)
		} else {
			exp := time.Unix(p.ExpiresAtUnix, 0)
			fmt.Fprintf(w, "keyring bundle: version %d, expires %s (%s), verifies with the installed root key\n",
				p.BundleVersion, exp.UTC().Format(time.RFC3339), left(exp))
		}
	}
	if dir := agent["PAIL_REPORT_QUEUE_DIR"]; dir != "" {
		if n, err := queuedReports(s.at(dir)); err != nil {
			fmt.Fprintf(w, "report queue: does not read: %v\n", err)
		} else {
			fmt.Fprintf(w, "report queue: %d reports\n", n)
		}
	}
}

func runStatus(args []string, stdout, stderr io.Writer) int {
	s, code := parseRootOnly("status", statusUsage, args, nil, stdout, stderr)
	if s == nil {
		return code
	}
	showStatus(s, stdout)
	return exitOK
}

func runRemove(args []string, stdout, stderr io.Writer) int {
	var yes bool
	s, code := parseRootOnly("remove", removeUsage, args, map[string]*bool{"yes": &yes}, stdout, stderr)
	if s == nil {
		return code
	}
	if s.root == "" && os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "pail-setup remove: run as root")
		return exitFailure
	}
	showStatus(s, stdout)
	if !yes {
		fmt.Fprintln(stderr, "pail-setup remove: nothing was removed; run pail-setup remove --yes to remove the configuration above")
		return exitUsageC
	}
	for _, unit := range stopOrder {
		if err := s.systemctl("stop", unit); err != nil {
			fmt.Fprintf(stderr, "pail-setup remove: warning: %v\n", err)
		}
	}
	if err := s.systemctl("disable", "pail.target"); err != nil {
		fmt.Fprintf(stderr, "pail-setup remove: warning: %v\n", err)
	}
	for _, abs := range []string{"/etc/pail", "/var/lib/pail"} {
		if err := os.RemoveAll(s.at(abs)); err != nil {
			fmt.Fprintf(stderr, "pail-setup remove: %v\n", err)
			return exitFailure
		}
	}
	fmt.Fprintln(stdout, "removed: /etc/pail, /var/lib/pail; the services are stopped and pail.target is disabled")
	if _, err := os.Lstat(s.at("/etc/pail.staging")); err == nil {
		fmt.Fprintln(stdout, "kept: /etc/pail.staging, left by an earlier pail-setup install that did not finish; "+
			"delete it with `rm -rf /etc/pail.staging` when it is not needed")
	}
	return exitOK
}
