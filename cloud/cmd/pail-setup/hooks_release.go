// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

//go:build pail_release

package main

import (
	"errors"
	"flag"
)

// The build of the host package has no shell hook: the two test options are unknown options.
func registerShellHooks(*flag.FlagSet, *installOptions) {}

func runShellHook(string) ([]byte, error) {
	return nil, errors.New("this build has no test hooks")
}
