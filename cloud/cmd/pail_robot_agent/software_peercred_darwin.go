// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

//go:build darwin

package main

import (
	"net"

	"golang.org/x/sys/unix"
)

// swPeerCred reads LOCAL_PEERCRED: the peer's uid and groups.
func swPeerCred(c *net.UnixConn) (int, []int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, nil, err
	}
	var cred *unix.Xucred
	var cerr error
	if err := raw.Control(func(fd uintptr) { cred, cerr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED) }); err != nil {
		return 0, nil, err
	}
	if cerr != nil {
		return 0, nil, cerr
	}
	gids := make([]int, 0, cred.Ngroups)
	for i := 0; i < int(cred.Ngroups); i++ {
		gids = append(gids, int(cred.Groups[i]))
	}
	return int(cred.Uid), gids, nil
}
