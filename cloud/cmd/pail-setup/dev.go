// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// `dev`: the development profile. No keys, no agent, no DDS security; the gate refuses every drive command because it
// has no token provider. Only the gate and the bridge are started, and pail.target is not enabled (nothing starts at
// boot).

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
)

const devUsage = `usage: pail-setup dev

Writes the development profile to /etc/pail (the example policy, no keys, DDS security off, ROS traffic on this
machine only) and starts the gate and the bridge. Not for production: the gate blocks every drive command. Refused
when a production configuration is installed; run pail-setup remove --yes first.
`

// devFiles are the only files the development profile writes; anything else under /etc/pail is an installation.
var devFiles = map[string]os.FileMode{"policy.yaml": 0o640, "ros.env": 0o644, "gate.env": 0o640, "bridge.env": 0o640}

func devEnv() map[string]string {
	head := "# Written by pail-setup dev. Development profile: not for production.\n"
	return map[string]string{
		"ros.env": head + "ROS_DOMAIN_ID=0\nRMW_IMPLEMENTATION=rmw_fastrtps_cpp\nFASTRTPS_DEFAULT_PROFILES_FILE=/usr/share/pail/fastdds_loopback.xml\n",
		"gate.env": head + "PAIL_PROFILE=dev\nPAIL_GRPC_TLS=off\nPAIL_GRPC_INSECURE_ACK=i-accept-plaintext\n" +
			"PAIL_TOKEN_PROVIDER_MODE=notoken\nPAIL_POLICY_FILE=/etc/pail/policy.yaml\n",
		"bridge.env": head + "PAIL_PROFILE=dev\n",
	}
}

func runDev(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dev", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var root string
	fs.StringVar(&root, "root", "", "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, devUsage)
			return exitOK
		}
		fmt.Fprintf(stderr, "pail-setup dev: %v\n%s", err, devUsage)
		return exitUsageC
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	switch {
	case set["root"] && root == "":
		fmt.Fprintf(stderr, "pail-setup dev: --root needs a folder\n%s", devUsage)
		return exitUsageC
	case set["root"] && isRealRoot(root):
		fmt.Fprintf(stderr, "pail-setup dev: --root %s is the real root; run without --root on this system\n%s", root, devUsage)
		return exitUsageC
	case fs.NArg() != 0:
		fmt.Fprintf(stderr, "pail-setup dev: unexpected argument %q\n%s", fs.Arg(0), devUsage)
		return exitUsageC
	}
	fail := func(format string, a ...interface{}) int {
		fmt.Fprintf(stderr, "pail-setup dev: "+format+"\n", a...)
		return exitFailure
	}
	s := &system{root: root, stdout: stdout}
	pailGID := -1
	if s.root == "" {
		if os.Geteuid() != 0 {
			return fail("run as root")
		}
		u, err := user.Lookup("pail")
		if err != nil {
			return fail("the user pail does not exist; install the package pail-robot-agent first")
		}
		pailGID, _ = strconv.Atoi(u.Gid)
	} else if st, err := os.Stat(s.root); err != nil || !st.IsDir() {
		fmt.Fprintf(stderr, "pail-setup dev: --root %s is not a folder\n", s.root)
		return exitUsageC
	}

	// refuse an installation: /etc/pail may hold only the files this command writes, with the development profile
	etc := s.at("/etc/pail")
	if st, err := os.Lstat(etc); err == nil {
		if !st.IsDir() {
			return fail("/etc/pail is not a folder")
		}
		entries, err := os.ReadDir(etc)
		if err != nil {
			return fail("%v", err)
		}
		for _, e := range entries {
			if _, ours := devFiles[e.Name()]; !ours {
				fmt.Fprintf(stdout, "%sSC-12 a configuration is installed in /etc/pail (%s); run `pail-setup remove --yes` first\n", refusedLine, e.Name())
				return exitRefuseC
			}
		}
		for _, name := range []string{"gate.env", "bridge.env"} {
			if env := readEnvFile(filepath.Join(etc, name)); env != nil && env["PAIL_PROFILE"] != "dev" {
				fmt.Fprintf(stdout, "%sSC-12 a production configuration is installed in /etc/pail; run `pail-setup remove --yes` first\n", refusedLine)
				return exitRefuseC
			}
		}
	} else if !os.IsNotExist(err) {
		return fail("%v", err)
	}

	policy, err := readRegularNoFollow(s.at("/usr/share/pail/examples/policy.yaml"))
	if err != nil {
		return fail("the example policy /usr/share/pail/examples/policy.yaml does not read (install the package pail-robot): %v", err)
	}
	contents := devEnv()
	contents["policy.yaml"] = string(policy)

	t := &tracker{}
	if err := t.mkdirAll(etc, 0o750); err != nil {
		return fail("%v", err)
	}
	if err := s.chownTo(etc, "/etc/pail", 0, pailGID, "root:pail"); err != nil {
		return fail("%v", err)
	}
	names := make([]string, 0, len(contents))
	for name := range contents {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		p := filepath.Join(etc, name)
		if err := replaceFile(p, []byte(contents[name]), devFiles[name]); err != nil {
			return fail("%v", err)
		}
		if err := s.chownTo(p, "/etc/pail/"+name, 0, pailGID, "root:pail"); err != nil {
			return fail("%v", err)
		}
	}
	if err := s.systemctl("start", "pail-gate.service", "pail-bridge.service"); err != nil {
		return fail("%v", err)
	}
	fmt.Fprint(stdout, "development profile written to /etc/pail; the gate and the bridge are started (not at boot).\n"+
		"  This is not for production.\n"+
		"  The gate has no token provider: it blocks every drive command.\n"+
		"  DDS security is off: another process on this robot can write to the drive topics directly.\n"+
		"  ROS traffic stays on this machine (UDP on 127.0.0.1, /usr/share/pail/fastdds_loopback.xml).\n"+
		"Run pail-setup remove --yes before pail-setup install.\n")
	return exitOK
}

// chownTo sets the owner of p, shown as abs; under --root it records the change instead.
func (s *system) chownTo(p, abs string, uid, gid int, shown string) error {
	if s.root != "" {
		s.record("chown %s %s", shown, abs)
		return nil
	}
	return os.Lchown(p, uid, gid)
}

// replaceFile writes b to p through a new file beside it and a rename; p is never followed when it is a link.
func replaceFile(p string, b []byte, mode os.FileMode) error {
	if st, err := os.Lstat(p); err == nil && !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a plain file", p)
	}
	f, err := os.CreateTemp(filepath.Dir(p), "."+filepath.Base(p)+".")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}
