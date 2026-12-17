// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package operator

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"maps"
	"time"
)

type commandKeys map[string]*mldsa.PublicKey

// NewDualGuard requires both signatures even if the key set is empty.
func NewDualGuard(active, revoked map[string]ed25519.PublicKey, pq map[string]*mldsa.PublicKey, window time.Duration) *Guard {
	g := NewGuard(active, revoked, window)
	g.quantum = make(commandKeys)
	maps.Copy(g.quantum, pq)
	return g
}
func commandInput(p ed25519.PublicKey, c []byte) []byte {
	return append(append([]byte("pail-operator-dual:v1:"), p...), c...)
}

// SignDualCommand accepts the existing UnlockCanon or RevokeCanon bytes.
func SignDualCommand(k ed25519.PrivateKey, q *mldsa.PrivateKey, c []byte) ([]byte, error) {
	if len(k) != ed25519.PrivateKeySize || q == nil || q.PublicKey().Parameters() != mldsa.MLDSA65() || len(c) == 0 {
		return nil, ErrBadSignature
	}
	s, e := q.Sign(nil, commandInput(k.Public().(ed25519.PublicKey), c), nil)
	if e != nil {
		return nil, e
	}
	return append(ed25519.Sign(k, c), s...), nil
}
func (g *Guard) verifyCommand(id string, p ed25519.PublicKey, c, s []byte) bool {
	if len(p) != ed25519.PublicKeySize {
		return false
	}
	if g.quantum == nil {
		return ed25519.Verify(p, c, s)
	}
	q := g.quantum[id]
	return q != nil && q.Parameters() == mldsa.MLDSA65() && len(s) == ed25519.SignatureSize+3309 && ed25519.Verify(p, c, s[:ed25519.SignatureSize]) && mldsa.Verify(q, commandInput(p, c), s[ed25519.SignatureSize:], nil) == nil
}
