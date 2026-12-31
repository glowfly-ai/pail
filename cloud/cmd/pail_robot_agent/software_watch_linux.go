// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

//go:build linux

package main

// The software_inventory change watcher on Linux (1.1.9 supplement, function LLD v3 §3.2). It follows the
// directories that hold the manifest and the component paths, so an atomic replace (rename over the file)
// and a removal are seen as well as a write. It reports paths; the module decides which belong to a
// component. IN_Q_OVERFLOW (the kernel dropped events) is reported as an overflow.

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const swWatchMask = unix.IN_CLOSE_WRITE | unix.IN_MOVED_TO | unix.IN_MOVED_FROM | unix.IN_DELETE |
	unix.IN_CREATE | unix.IN_ATTRIB | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF

type swWatchEvent struct {
	Path     string
	AtMs     int64
	Overflow bool
}

type swWatcher struct {
	f     *os.File
	mu    sync.Mutex
	byWD  map[int]string
	byDir map[string]int
	ch    chan swWatchEvent
	done  chan struct{}
}

// swFileID is what tells a changed file from an unchanged one without reading it (size, modification time, inode and
// the change time, which a program cannot set back), and the time it was last touched. "" when p is no readable file.
func swFileID(p string) (string, time.Time) {
	var st unix.Stat_t
	if unix.Stat(p, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return "", time.Time{}
	}
	return fmt.Sprint(st.Dev, st.Ino, st.Size, st.Mtim, st.Ctim), time.Unix(st.Ctim.Unix())
}

func startSWWatcher() (*swWatcher, error) {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, err
	}
	// a non-blocking descriptor goes through Go's poller, so Close ends a pending Read
	w := &swWatcher{f: os.NewFile(uintptr(fd), "inotify"), byWD: map[int]string{}, byDir: map[string]int{},
		ch: make(chan swWatchEvent, 256), done: make(chan struct{})}
	go w.read()
	return w, nil
}

func (w *swWatcher) Events() <-chan swWatchEvent { return w.ch }

// Set makes the watched directories exactly dirs. A directory that does not exist yet is skipped; the next
// Set (after the next scan) tries it again, and the periodic scans cover it meanwhile.
func (w *swWatcher) Set(dirs []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	want := map[string]bool{}
	for _, d := range dirs {
		want[filepath.Clean(d)] = true
	}
	for d, wd := range w.byDir {
		if !want[d] {
			_, _ = unix.InotifyRmWatch(int(w.f.Fd()), uint32(wd))
			delete(w.byDir, d)
			delete(w.byWD, wd)
		}
	}
	for d := range want {
		if _, ok := w.byDir[d]; ok {
			continue
		}
		wd, err := unix.InotifyAddWatch(int(w.f.Fd()), d, swWatchMask)
		if err != nil {
			continue
		}
		w.byDir[d], w.byWD[wd] = wd, d
	}
}

func (w *swWatcher) Close() {
	select {
	case <-w.done:
		return
	default:
	}
	close(w.done)
	_ = w.f.Close()
}

func (w *swWatcher) send(ev swWatchEvent) bool {
	select {
	case w.ch <- ev:
		return true
	case <-w.done:
		return false
	}
}

func (w *swWatcher) read() {
	buf := make([]byte, 64*(unix.SizeofInotifyEvent+unix.NAME_MAX+1))
	for {
		n, err := w.f.Read(buf)
		if err != nil {
			return // closed
		}
		now := time.Now().UnixMilli()
		for off := 0; off+unix.SizeofInotifyEvent <= n; {
			raw := (*unix.InotifyEvent)(unsafe.Pointer(&buf[off]))
			nameEnd := off + unix.SizeofInotifyEvent + int(raw.Len)
			if nameEnd > n {
				break
			}
			name := string(bytes.TrimRight(buf[off+unix.SizeofInotifyEvent:nameEnd], "\x00"))
			off = nameEnd
			if raw.Mask&unix.IN_Q_OVERFLOW != 0 {
				if !w.send(swWatchEvent{AtMs: now, Overflow: true}) {
					return
				}
				continue
			}
			w.mu.Lock()
			dir, ok := w.byWD[int(raw.Wd)]
			if raw.Mask&unix.IN_IGNORED != 0 && ok {
				delete(w.byWD, int(raw.Wd))
				delete(w.byDir, dir)
			}
			w.mu.Unlock()
			if !ok || name == "" {
				continue
			}
			if !w.send(swWatchEvent{Path: filepath.Join(dir, name), AtMs: now}) {
				return
			}
		}
	}
}
