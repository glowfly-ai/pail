// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

//go:build !linux && !darwin

package main

import (
	"errors"
	"os"
)

var errNoKeyringPlace = errors.New("working in the keyring place without following links is not supported on this system")

type createdDir struct{}

type keyringPlace struct{ dir *os.File }

type fileState struct {
	exists   bool
	data     []byte
	mode     os.FileMode
	uid, gid int
}

func inspectKeyringPlace(s *system) error                           { return errNoKeyringPlace }
func openKeyringPlace(s *system, t *tracker) (*keyringPlace, error) { return nil, errNoKeyringPlace }
func (k *keyringPlace) close()                                      {}
func (k *keyringPlace) removeCreated()                              {}
func readState(dir *os.File, name string) (fileState, error)        { return fileState{}, errNoKeyringPlace }
func writeAt(dir *os.File, name string, b []byte, mode os.FileMode, uid, gid int) error {
	return errNoKeyringPlace
}
func createFloor(dir *os.File, version uint64, uid, gid int) error { return errNoKeyringPlace }
func removeAt(dir *os.File, name string)                           {}
func (s *system) chownAt(dir *os.File, name, abs string, uid, gid int, owner string) error {
	return errNoKeyringPlace
}

func readRegularNoFollow(p string) ([]byte, error) { return nil, errNoKeyringPlace }

func walkCopy(srcReal, dst string) *refused {
	return refuse("SC-1", "copying the configuration folder without following links is not supported on this system")
}

func removeStale(dir *os.File) {}

func dirOwner(dir *os.File) (int, int, error) { return 0, 0, errNoKeyringPlace }

func (k *keyringPlace) createdState() *os.File { return nil }

func safeParent(p, abs string) error { return errNoKeyringPlace }
