// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

//go:build !pail_release

package main

import (
	"flag"
	"os/exec"
)

// registerShellHooks adds the two hidden test options of install that run a shell command at a step. They work only
// with the hidden --root; the build of the host package (tag pail_release) leaves them out.
func registerShellHooks(fs *flag.FlagSet, o *installOptions) {
	fs.StringVar(&o.afterCopy, "test-after-copy", "", "")
	fs.StringVar(&o.beforeExchange, "test-before-exchange", "", "")
}

// runShellHook runs the command of a test option.
func runShellHook(command string) ([]byte, error) {
	return exec.Command("/bin/sh", "-c", command).CombinedOutput()
}
