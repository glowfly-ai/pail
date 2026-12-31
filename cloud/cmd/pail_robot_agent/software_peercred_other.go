// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

//go:build !linux && !darwin

package main

import (
	"errors"
	"net"
)

// swPeerCred: no peer credentials on this platform, so every peer is refused.
func swPeerCred(*net.UnixConn) (int, []int, error) {
	return 0, nil, errors.New("no peer credentials on this platform")
}
