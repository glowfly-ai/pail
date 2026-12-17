// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
//go:build !pail_test_ag1

package ag1

const TrialBuild = false

func permitRegistry() registry { r := standard(); return r }
