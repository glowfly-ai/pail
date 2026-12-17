// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

//go:build linux || darwin

package main

// The keyring place /var/lib/pail/keyring belongs to the user pail, so root works in it only through directory
// descriptors opened without following links: a link at /var/lib/pail, at the keyring folder or at one of its two files
// stops the installation instead of being written through.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type keyringPlace struct {
	dir     *os.File     // /var/lib/pail/keyring, opened without following a link
	created []createdDir // directories this run created, deepest last
	parents []*os.File
}

type createdDir struct {
	parent *os.File
	name   string
}

// fileState is what was at a name in the keyring folder before this run.
type fileState struct {
	exists   bool
	data     []byte
	mode     os.FileMode
	uid, gid int
}

func errLink(abs string) error {
	return fmt.Errorf("%s is a link or not a plain folder or file; pail-setup does not write through it", abs)
}

// openDirNoFollow opens name under parent as a directory; a link or another kind of file is an error.
func openDirNoFollow(parent *os.File, name, abs string) (*os.File, error) {
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, os.ErrNotExist
		}
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return nil, errLink(abs)
		}
		return nil, fmt.Errorf("%s: %v", abs, err)
	}
	return os.NewFile(uintptr(fd), abs), nil
}

// inspectKeyringPlace checks, before anything is stopped, that no part of the keyring place is a link.
func inspectKeyringPlace(s *system) error {
	varLib, err := os.Open(s.at("/var/lib"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer varLib.Close()
	pail, err := openDirNoFollow(varLib, "pail", "/var/lib/pail")
	if err == os.ErrNotExist {
		return nil
	} else if err != nil {
		return err
	}
	defer pail.Close()
	keyring, err := openDirNoFollow(pail, "keyring", "/var/lib/pail/keyring")
	if err == os.ErrNotExist {
		return nil
	} else if err != nil {
		return err
	}
	defer keyring.Close()
	for _, name := range []string{bundleFile, stateFile} {
		if _, err := readState(keyring, name); err != nil {
			return err
		}
	}
	return nil
}

// openKeyringPlace opens /var/lib/pail/keyring, creating /var/lib/pail and the folder when absent.
func openKeyringPlace(s *system, t *tracker) (*keyringPlace, error) {
	if err := t.mkdirAll(s.at("/var/lib"), 0o755); err != nil {
		return nil, err
	}
	varLib, err := os.Open(s.at("/var/lib"))
	if err != nil {
		return nil, err
	}
	k := &keyringPlace{parents: []*os.File{varLib}}
	parent := varLib
	for _, step := range []struct{ name, abs string }{{"pail", "/var/lib/pail"}, {"keyring", "/var/lib/pail/keyring"}} {
		d, err := openDirNoFollow(parent, step.name, step.abs)
		if err == os.ErrNotExist {
			if err := unix.Mkdirat(int(parent.Fd()), step.name, 0o750); err != nil {
				k.removeCreated()
				k.close()
				return nil, fmt.Errorf("%s: %v", step.abs, err)
			}
			k.created = append(k.created, createdDir{parent, step.name})
			d, err = openDirNoFollow(parent, step.name, step.abs)
			if err == nil {
				err = d.Chmod(0o750)
			}
		}
		if err != nil {
			k.removeCreated() // folders this run made go again; nothing above them was touched
			k.close()
			return nil, err
		}
		k.parents = append(k.parents, d)
		parent = d
	}
	k.dir = parent
	return k, nil
}

// createdState is the open /var/lib/pail when this run created it, else nil.
func (k *keyringPlace) createdState() *os.File {
	for _, c := range k.created {
		if c.name == "pail" && len(k.parents) > 1 {
			return k.parents[1]
		}
	}
	return nil
}

func (k *keyringPlace) close() {
	for i := len(k.parents) - 1; i >= 0; i-- {
		k.parents[i].Close()
	}
}

// removeCreated removes the directories this run created (only when empty).
func (k *keyringPlace) removeCreated() {
	for i := len(k.created) - 1; i >= 0; i-- {
		unix.Unlinkat(int(k.created[i].parent.Fd()), k.created[i].name, unix.AT_REMOVEDIR)
	}
}

// readState reads a plain file in dir without following a link.
func readState(dir *os.File, name string) (fileState, error) {
	abs := "/var/lib/pail/keyring/" + name
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return fileState{}, nil
		}
		if errors.Is(err, unix.ELOOP) {
			return fileState{}, errLink(abs)
		}
		return fileState{}, fmt.Errorf("%s: %v", abs, err)
	}
	f := os.NewFile(uintptr(fd), abs)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fileState{}, fmt.Errorf("%s: %v", abs, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fileState{}, errLink(abs)
	}
	b, err := io.ReadAll(f)
	if err != nil {
		return fileState{}, fmt.Errorf("%s: %v", abs, err)
	}
	return fileState{exists: true, data: b, mode: os.FileMode(st.Mode & 0o777), uid: int(st.Uid), gid: int(st.Gid)}, nil
}

// writeAt writes b to name in dir through a new temporary file (a name nobody can guess) and a rename inside the same
// folder. With uid >= 0 the owner is set on the open file before the rename, so no name is chowned afterwards.
func writeAt(dir *os.File, name string, b []byte, mode os.FileMode, uid, gid int) error {
	abs := "/var/lib/pail/keyring/" + name
	random := make([]byte, 8)
	if _, err := rand.Read(random); err != nil {
		return fmt.Errorf("%s: %v", abs, err)
	}
	tmp := tempPrefix + strconv.Itoa(os.Getpid()) + "-" + hex.EncodeToString(random) + "-" + name
	fd, err := unix.Openat(int(dir.Fd()), tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("%s: %v", abs, err)
	}
	f := os.NewFile(uintptr(fd), tmp)
	fail := func(err error) error {
		f.Close()
		unix.Unlinkat(int(dir.Fd()), tmp, 0)
		return fmt.Errorf("%s: %v", abs, err)
	}
	if _, err := f.Write(b); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Chmod(mode); err != nil {
		return fail(err)
	}
	if uid >= 0 {
		if err := f.Chown(uid, gid); err != nil {
			return fail(err)
		}
	}
	if err := f.Close(); err != nil {
		unix.Unlinkat(int(dir.Fd()), tmp, 0)
		return fmt.Errorf("%s: %v", abs, err)
	}
	if err := unix.Renameat(int(dir.Fd()), tmp, int(dir.Fd()), name); err != nil {
		unix.Unlinkat(int(dir.Fd()), tmp, 0)
		return fmt.Errorf("%s: %v", abs, err)
	}
	return nil
}

// createFloor creates the floor file once (the same bytes crypto.InitBundleFloor writes); an existing name is an error.
// With uid >= 0 the owner is set on the open file.
func createFloor(dir *os.File, version uint64, uid, gid int) error {
	b, err := json.Marshal(struct {
		LastVersion uint64 `json:"last_version"`
	}{version})
	if err != nil {
		return err
	}
	abs := "/var/lib/pail/keyring/" + stateFile
	fd, err := unix.Openat(int(dir.Fd()), stateFile, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("%s: %v", abs, err)
	}
	f := os.NewFile(uintptr(fd), abs)
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		unix.Unlinkat(int(dir.Fd()), stateFile, 0)
		return fmt.Errorf("%s: %v", abs, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		unix.Unlinkat(int(dir.Fd()), stateFile, 0)
		return fmt.Errorf("%s: %v", abs, err)
	}
	if uid >= 0 {
		if err := f.Chown(uid, gid); err != nil {
			f.Close()
			unix.Unlinkat(int(dir.Fd()), stateFile, 0)
			return fmt.Errorf("%s: %v", abs, err)
		}
	}
	return f.Close()
}

// tempPrefix starts the name of every temporary file writeAt makes.
const tempPrefix = ".pail-setup-"

// removeStale removes the temporary files an earlier, interrupted run left in dir.
func removeStale(dir *os.File) {
	dup, err := unix.Dup(int(dir.Fd()))
	if err != nil {
		return
	}
	d := os.NewFile(uintptr(dup), "")
	defer d.Close()
	list, err := d.Readdirnames(-1)
	if err != nil {
		return
	}
	for _, name := range list {
		if strings.HasPrefix(name, tempPrefix) {
			unix.Unlinkat(int(dir.Fd()), name, 0)
		}
	}
}

// dirOwner is the owner of the open folder dir.
func dirOwner(dir *os.File) (int, int, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &st); err != nil {
		return 0, 0, err
	}
	return int(st.Uid), int(st.Gid), nil
}

func removeAt(dir *os.File, name string) {
	unix.Unlinkat(int(dir.Fd()), name, 0)
}

// chownAt sets the owner of name in dir ("" = dir itself) without following a link; under --root it records the change.
func (s *system) chownAt(dir *os.File, name, abs string, uid, gid int, owner string) error {
	if s.root != "" {
		s.record("chown %s %s", owner, abs)
		return nil
	}
	if name == "" {
		return unix.Fchown(int(dir.Fd()), uid, gid)
	}
	return unix.Fchownat(int(dir.Fd()), name, uid, gid, unix.AT_SYMLINK_NOFOLLOW)
}

// readRegularNoFollow reads a plain file; a link or a special file put in its place after it was looked at is refused,
// and a named pipe does not block the read.
func readRegularNoFollow(p string) ([]byte, error) {
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, fmt.Errorf("not a plain file")
	}
	return io.ReadAll(f)
}
