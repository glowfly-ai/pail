// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package releaseverify

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"os"
)

// SignManifestDual returns detached .sig and .mldsa65 signatures over identical bytes.
func SignManifestDual(m []byte, k ed25519.PrivateKey, q *mldsa.PrivateKey) ([]byte, []byte, error) {
	if len(m) == 0 || len(k) != ed25519.PrivateKeySize || q == nil || q.PublicKey().Parameters() != mldsa.MLDSA65() {
		return nil, nil, errors.New("invalid manifest or signing key")
	}
	b, e := q.Sign(nil, m, nil)
	if e != nil {
		return nil, nil, e
	}
	return ed25519.Sign(k, m), b, nil
}

// VerifyManifestDual requires both externally trusted keys. It does not check archive contents.
func VerifyManifestDual(path string, p ed25519.PublicKey, q *mldsa.PublicKey) error {
	if len(p) != ed25519.PublicKeySize || q == nil || q.Parameters() != mldsa.MLDSA65() {
		return errors.New("invalid release key")
	}
	m, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	a, e := os.ReadFile(path + ".sig")
	if e != nil {
		return e
	}
	if len(m) == 0 || !ed25519.Verify(p, m, a) {
		return errors.New("invalid manifest signature")
	}
	b, e := os.ReadFile(path + ".mldsa65")
	if e != nil {
		return e
	}
	return mldsa.Verify(q, m, b, nil)
}
