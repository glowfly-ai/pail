// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// `export-enclaves`: copy the enclaves of other ROS nodes on the robot (never the two PAIL enclaves) and the public
// part of the keystore to a folder owned by the user those nodes run as. Folders 0750, key.pem 0600, other files 0640.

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
	"strings"
)

const exportUsage = `usage: pail-setup export-enclaves --config DIR --to DIR --owner USER[:GROUP] [--only NAME[,NAME...]]

Copies the enclaves in the configuration folder other than the two PAIL enclaves (or only the named ones) and the
public part of the keystore to DIR, owned by USER. The ROS nodes that run as USER set ROS_SECURITY_KEYSTORE=DIR.

options:
  --config DIR            configuration folder made by the operator
  --to DIR                new folder to create (absolute path; must not exist)
  --owner USER[:GROUP]    owner of the copy (default group: the user's primary group)
  --only NAME[,NAME...]   export these enclaves only
`

func runExport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("export-enclaves", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var config, to, owner, only, root string
	fs.StringVar(&config, "config", "", "")
	fs.StringVar(&to, "to", "", "")
	fs.StringVar(&owner, "owner", "", "")
	fs.StringVar(&only, "only", "", "")
	fs.StringVar(&root, "root", "", "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, exportUsage)
			return exitOK
		}
		fmt.Fprintf(stderr, "pail-setup export-enclaves: %v\n%s", err, exportUsage)
		return exitUsageC
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	bad := func(format string, a ...interface{}) int {
		fmt.Fprintf(stderr, "pail-setup export-enclaves: "+format+"\n%s", append(a, exportUsage)...)
		return exitUsageC
	}
	userName, groupName, hasGroup := strings.Cut(owner, ":")
	var chosen []string
	if only != "" {
		for _, name := range strings.Split(only, ",") {
			switch {
			case name == pailEnclaves[0] || name == pailEnclaves[1]:
				return bad("%s is a PAIL enclave; it stays under /etc/pail and is not exported", name)
			case !plainName(name):
				return bad("--only: %q is not an enclave name", name)
			}
			chosen = append(chosen, name)
		}
	}
	switch {
	case fs.NArg() != 0:
		return bad("unexpected argument %q", fs.Arg(0))
	case config == "":
		return bad("--config is required")
	case to == "":
		return bad("--to is required")
	case !filepath.IsAbs(to) || filepath.Clean(to) == "/":
		return bad("--to must be an absolute path to a new folder")
	case owner == "":
		return bad("--owner is required")
	case !plainName(userName) || (hasGroup && !plainName(groupName)):
		return bad("--owner %q is not USER or USER:GROUP", owner)
	case set["root"] && root == "":
		return bad("--root needs a folder")
	case set["root"] && isRealRoot(root):
		return bad("--root %s is the real root; run without --root on this system", root)
	}
	to = filepath.Clean(to)
	fail := func(format string, a ...interface{}) int {
		fmt.Fprintf(stderr, "pail-setup export-enclaves: "+format+"\n", a...)
		return exitFailure
	}

	s := &system{root: root, stdout: stdout}
	uid, gid := -1, -1
	if s.root == "" {
		if os.Geteuid() != 0 {
			return fail("run as root")
		}
		u, err := user.Lookup(userName)
		if err != nil {
			return fail("the user %s does not exist", userName)
		}
		uid, _ = strconv.Atoi(u.Uid)
		gid, _ = strconv.Atoi(u.Gid)
		if hasGroup {
			g, err := user.LookupGroup(groupName)
			if err != nil {
				return fail("the group %s does not exist", groupName)
			}
			gid, _ = strconv.Atoi(g.Gid)
		}
	} else if st, err := os.Stat(s.root); err != nil || !st.IsDir() {
		return bad("--root %s is not a folder", s.root)
	}
	if !hasGroup && s.root != "" {
		groupName = userName // recorded only; a real system uses the user's primary group
	}

	dst := s.at(to)
	if _, err := os.Lstat(dst); err == nil {
		return fail("%s exists; remove it first or choose another folder", to)
	} else if !os.IsNotExist(err) {
		return fail("%v", err)
	}
	parent := filepath.Dir(dst)
	if st, err := os.Lstat(parent); err != nil || !st.IsDir() {
		return fail("the folder %s does not exist", filepath.Dir(to))
	}
	tmp, err := os.MkdirTemp(parent, ".pail-export-") // 0700: only this run sees the copy until it is in place
	if err != nil {
		return fail("%v", err)
	}
	defer os.RemoveAll(tmp)

	copied := filepath.Join(tmp, "copy")
	if r := copyTree(config, copied); r != nil {
		fmt.Fprintf(stdout, "%s%s %s\n", refusedLine, r.id, r.msg)
		return exitRefuseC
	}
	keystore := filepath.Join(copied, "sros2_keystore")
	entries, err := os.ReadDir(filepath.Join(keystore, "enclaves"))
	if err != nil {
		return fail("the configuration folder has no sros2_keystore/enclaves: %v", err)
	}
	present := map[string]bool{}
	var others []string
	for _, e := range entries {
		if e.IsDir() && e.Name() != pailEnclaves[0] && e.Name() != pailEnclaves[1] {
			present[e.Name()] = true
			others = append(others, e.Name())
		}
	}
	if chosen == nil {
		chosen = others
	}
	for _, name := range chosen {
		if !present[name] {
			return fail("the configuration folder has no enclave %s (it has: %s)", name, strings.Join(others, ", "))
		}
	}
	if len(chosen) == 0 {
		return fail("the configuration folder has no enclave other than the two PAIL enclaves")
	}
	sort.Strings(chosen)

	out := filepath.Join(tmp, "out")
	if err := mkdirMode(out); err != nil {
		return fail("%v", err)
	}
	if err := plainCopy(filepath.Join(keystore, "public"), filepath.Join(out, "public")); err != nil {
		return fail("%v", err)
	}
	if err := mkdirMode(filepath.Join(out, "enclaves")); err != nil {
		return fail("%v", err)
	}
	for _, e := range entries { // governance documents beside the enclave folders
		if !e.IsDir() {
			if err := plainCopy(filepath.Join(keystore, "enclaves", e.Name()), filepath.Join(out, "enclaves", e.Name())); err != nil {
				return fail("%v", err)
			}
		}
	}
	for _, name := range chosen {
		if err := plainCopy(filepath.Join(keystore, "enclaves", name), filepath.Join(out, "enclaves", name)); err != nil {
			return fail("%v", err)
		}
	}
	shown := userName + ":" + groupName
	err = filepath.Walk(out, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(out, p)
		abs := filepath.ToSlash(filepath.Join(to, rel))
		if s.root != "" {
			s.record("chown %s %s", shown, abs)
			return nil
		}
		return os.Lchown(p, uid, gid)
	})
	if err != nil {
		return fail("%v", err)
	}
	if err := os.Rename(out, dst); err != nil {
		return fail("%v", err)
	}
	fmt.Fprintf(stdout, "exported: %s to %s, owned by %s; set ROS_SECURITY_KEYSTORE=%s for those nodes\n",
		strings.Join(chosen, ", "), to, owner, to)
	return exitOK
}

func mkdirMode(p string) error {
	if err := os.Mkdir(p, 0o700); err != nil {
		return err
	}
	return os.Chmod(p, 0o750)
}

// plainCopy copies src (a file or a folder of the installer's own checked copy) to dst as plain folders and files:
// links inside the copy are followed (copyTree took only links to files inside the folder), and every mode is set.
func plainCopy(src, dst string) error {
	st, err := os.Stat(src)
	if err != nil {
		return err
	}
	if st.IsDir() {
		if err := mkdirMode(dst); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := plainCopy(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
				return err
			}
		}
		return nil
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a plain file", src)
	}
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	mode := os.FileMode(0o640)
	if filepath.Base(dst) == "key.pem" {
		mode = 0o600
	}
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
