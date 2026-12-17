// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package signer

// MessageVerifier checks exact bytes with a caller-selected trusted key.
type MessageVerifier func(msg, sig []byte) bool

// Verify rejects an absent verifier.
func (v MessageVerifier) Verify(msg, sig []byte) bool {
	return v != nil && v(msg, sig)
}
