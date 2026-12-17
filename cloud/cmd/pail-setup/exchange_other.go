// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

//go:build !linux && !darwin

package main

import "errors"

func exchange(a, b string) error {
	return errors.New("exchanging two paths in one step is not supported on this system")
}
