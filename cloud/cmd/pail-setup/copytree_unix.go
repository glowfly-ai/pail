// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

//go:build linux || darwin

package main

// The copy of the operator's folder works through directory descriptors opened without following links, so a folder
// that is replaced by a link while it is copied is not followed. A link is taken only when it ends at a plain file
// inside the folder and passes through no other link on the way; a link to a folder is refused, so that the copy is
// never larger than the folder. The copy has an upper bound on entries and bytes.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

const maxLinkHops = 40

type copyWalk struct {
	root    string // the real path of the operator's folder (for absolute link targets)
	rootFd  int
	entries int
	bytes   int64
}

func walkCopy(srcReal, dst string) *refused {
	fd, err := unix.Open(srcReal, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return refuse("SC-1", "--config %s: %v", srcReal, err)
	}
	defer unix.Close(fd)
	w := &copyWalk{root: srcReal, rootFd: fd}
	return w.copyDir(fd, nil, dst)
}

func (w *copyWalk) count(rel string, size int64) *refused {
	w.entries++
	if w.entries > maxCopyEntries {
		return refuse("SC-2", "the configuration folder has more than %d entries (the bound); stopped at %s", maxCopyEntries, rel)
	}
	if size > 0 {
		w.bytes += size
		if w.bytes > maxCopyBytes {
			return refuse("SC-2", "the configuration folder holds more than %d bytes (the bound): %d bytes when %s is added", maxCopyBytes, w.bytes, rel)
		}
	}
	return nil
}

func names(dirFd int) ([]string, error) {
	dup, err := unix.Dup(dirFd)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(dup), "")
	defer f.Close()
	list, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	sort.Strings(list)
	return list, nil
}

func showRel(dir []string, name string) string {
	return filepath.Join(append(append([]string{}, dir...), name)...)
}

// copyDir copies the folder open at dirFd (its path in the operator's folder is dir) to the new folder to.
// The new folder stays 0700 (root only); SC-3 judges the modes of the files.
func (w *copyWalk) copyDir(dirFd int, dir []string, to string) *refused {
	if err := os.Mkdir(to, 0o700); err != nil {
		return refuse("SC-1", "%s: %v", showRel(dir, "."), err)
	}
	list, err := names(dirFd)
	if err != nil {
		return refuse("SC-1", "%s: %v", showRel(dir, "."), err)
	}
	for _, name := range list {
		rel := showRel(dir, name)
		var st unix.Stat_t
		if err := unix.Fstatat(dirFd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return refuse("SC-1", "%s: %v", rel, err)
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			if r := w.count(rel, 0); r != nil {
				return r
			}
			sub, err := unix.Openat(dirFd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				return refuse("SC-2", "%s: %v", rel, err)
			}
			r := w.copyDir(sub, append(append([]string{}, dir...), name), filepath.Join(to, name))
			unix.Close(sub)
			if r != nil {
				return r
			}
		case unix.S_IFREG:
			if r := w.copyFile(dirFd, name, rel, filepath.Join(to, name)); r != nil {
				return r
			}
		case unix.S_IFLNK:
			parent, base, r := w.resolve(dir, dirFd, name, rel)
			if r != nil {
				return r
			}
			r = w.copyFile(parent, base, rel, filepath.Join(to, name))
			unix.Close(parent) // always a descriptor of its own (opened or duplicated by resolve)
			if r != nil {
				return r
			}
		default:
			return refuse("SC-2", "%s is a special file", rel)
		}
	}
	return nil
}

// copyFile copies the plain file name in dirFd to `to`, keeping its mode; a file that is not plain when it is opened
// is refused, and the bound is checked before the file is read.
func (w *copyWalk) copyFile(dirFd int, name, rel, to string) *refused {
	fd, err := unix.Openat(dirFd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return refuse("SC-2", "%s: %v", rel, err)
	}
	f := os.NewFile(uintptr(fd), rel)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return refuse("SC-2", "%s: %v", rel, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return refuse("SC-2", "%s is a special file", rel)
	}
	if r := w.count(rel, st.Size); r != nil {
		return r
	}
	b, err := io.ReadAll(io.LimitReader(f, st.Size+1))
	if err != nil {
		return refuse("SC-2", "%s: %v", rel, err)
	}
	if int64(len(b)) != st.Size {
		return refuse("SC-2", "%s changed while it was copied", rel)
	}
	if err := os.WriteFile(to, b, 0o600); err != nil {
		return refuse("SC-1", "%s: %v", rel, err)
	}
	if err := os.Chmod(to, os.FileMode(st.Mode&0o777)); err != nil {
		return refuse("SC-1", "%s: %v", rel, err)
	}
	return nil
}

// resolve follows the link name in the folder dir (open at dirFd) to a plain file inside the operator's folder and
// returns the open folder that holds the file and the file's name. The target may itself be a link to a file (hops are
// bounded); every folder on the way is a real folder, never a link.
func (w *copyWalk) resolve(dir []string, dirFd int, name, rel string) (int, string, *refused) {
	for hop := 0; hop < maxLinkHops; hop++ {
		target, err := readlinkat(dirFd, name)
		if err != nil {
			return -1, "", refuse("SC-2", "%s: %v", rel, err)
		}
		var parts []string
		if filepath.IsAbs(target) {
			r, err := filepath.Rel(w.root, filepath.Clean(target))
			if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
				return -1, "", refuse("SC-2", "%s is a link that leaves the configuration folder", rel)
			}
			parts = strings.Split(r, string(filepath.Separator))
		} else {
			parts = append(append([]string{}, dir...), strings.Split(target, "/")...)
		}
		var clean []string
		for _, p := range parts {
			switch p {
			case "", ".":
			case "..":
				if len(clean) == 0 {
					return -1, "", refuse("SC-2", "%s is a link that leaves the configuration folder", rel)
				}
				clean = clean[:len(clean)-1]
			default:
				clean = append(clean, p)
			}
		}
		if len(clean) == 0 {
			return -1, "", refuse("SC-2", "%s is a link to a folder; only links to files are taken", rel)
		}
		if dirFd != w.rootFd && hop > 0 {
			unix.Close(dirFd)
		}
		dirFd = w.rootFd
		for _, p := range clean[:len(clean)-1] {
			sub, err := unix.Openat(dirFd, p, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if dirFd != w.rootFd {
				unix.Close(dirFd)
			}
			if err != nil {
				return -1, "", refuse("SC-2", "%s is a link whose target passes through a link or a missing folder (%v)", rel, err)
			}
			dirFd = sub
		}
		dir, name = clean[:len(clean)-1], clean[len(clean)-1]
		var st unix.Stat_t
		if err := unix.Fstatat(dirFd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if dirFd != w.rootFd {
				unix.Close(dirFd)
			}
			return -1, "", refuse("SC-2", "%s is a link to %s: %v", rel, strings.Join(clean, "/"), err)
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFREG:
			if dirFd == w.rootFd {
				dup, err := unix.Dup(dirFd)
				if err != nil {
					return -1, "", refuse("SC-1", "%s: %v", rel, err)
				}
				dirFd = dup
			}
			return dirFd, name, nil
		case unix.S_IFLNK:
			continue
		}
		if dirFd != w.rootFd {
			unix.Close(dirFd)
		}
		if st.Mode&unix.S_IFMT == unix.S_IFDIR {
			return -1, "", refuse("SC-2", "%s is a link to a folder; only links to files are taken", rel)
		}
		return -1, "", refuse("SC-2", "%s is a link to a special file", rel)
	}
	return -1, "", refuse("SC-2", "%s is a link that leads back into a folder above it or a chain of more than %d links", rel, maxLinkHops)
}

func readlinkat(dirFd int, name string) (string, error) {
	buf := make([]byte, 4096)
	n, err := unix.Readlinkat(dirFd, name, buf)
	if err != nil {
		return "", err
	}
	if n >= len(buf) {
		return "", fmt.Errorf("link target too long")
	}
	return string(buf[:n]), nil
}

// safeParent checks the folder that holds the staging place: a real folder (not a link) that belongs to the installing
// user and that no other user can write. The staging place is made 0700 inside it, so only that user can change the
// copy between the copy, the checks and the exchange. An absent folder is created later with mode 0755.
func safeParent(p, abs string) error {
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("%s: %v", abs, err)
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFDIR:
		return fmt.Errorf("%s is not a folder (a link or another file); it must be a folder that only root can write", abs)
	case int(st.Uid) != os.Geteuid():
		return fmt.Errorf("%s belongs to uid %d, not to the installing user %d; it must be a folder that only root can write", abs, st.Uid, os.Geteuid())
	case st.Mode&0o022 != 0:
		return fmt.Errorf("%s has mode %04o and other users can write it; it must be a folder that only root can write", abs, st.Mode&0o7777)
	}
	return nil
}
