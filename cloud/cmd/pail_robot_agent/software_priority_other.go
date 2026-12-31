// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

//go:build !linux

package main

// swLowPriority: thread priorities are only set on Linux, where the agent ships.
func swLowPriority() error { return nil }
