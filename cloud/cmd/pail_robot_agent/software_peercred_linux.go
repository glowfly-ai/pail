// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

//go:build linux

package main

import (
	"net"

	"golang.org/x/sys/unix"
)

// swPeerCred reads SO_PEERCRED: the peer's uid and primary gid.
func swPeerCred(c *net.UnixConn) (int, []int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, nil, err
	}
	var cred *unix.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) { cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil {
		return 0, nil, err
	}
	if cerr != nil {
		return 0, nil, cerr
	}
	return int(cred.Uid), []int{int(cred.Gid)}, nil
}
