// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
//go:build pail_test_ag1

package ag1

import "crypto/mldsa"

const TrialBuild = true

func permitRegistry() registry {
	r := standard()
	r[2] = profile{3, mldsa.MLDSA44(), 2420}
	r[3] = profile{4, mldsa.MLDSA87(), 4627}
	return r
}
