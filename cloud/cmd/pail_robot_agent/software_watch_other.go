// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

//go:build !linux

package main

import (
	"errors"
	"fmt"
	"os"
	"time"
)

// Outside Linux there is no change watcher; the periodic scans alone measure (development hosts only: the
// agent ships for Linux).

type swWatchEvent struct {
	Path     string
	AtMs     int64
	Overflow bool
}

type swWatcher struct{}

// swFileID tells a changed file from an unchanged one by size and modification time, and when it was last touched.
func swFileID(p string) (string, time.Time) {
	st, err := os.Stat(p)
	if err != nil || !st.Mode().IsRegular() {
		return "", time.Time{}
	}
	return fmt.Sprint(st.Size(), st.ModTime().UnixNano()), st.ModTime()
}

func startSWWatcher() (*swWatcher, error) { return nil, errors.New("no change watcher on this system") }

func (w *swWatcher) Events() <-chan swWatchEvent { return nil }
func (w *swWatcher) Set([]string)                {}
func (w *swWatcher) Close()                      {}
