// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package operator

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/json"
	"os"
	"time"
)

// SignConfigured uses legacy signing only when the seed setting is absent.
func SignConfigured(k ed25519.PrivateKey, c []byte, path string, configured bool) ([]byte, error) {
	if len(k) != ed25519.PrivateKeySize || len(c) == 0 {
		return nil, ErrBadSignature
	}
	if !configured {
		return ed25519.Sign(k, c), nil
	}
	b, e := os.ReadFile(path)
	defer clear(b)
	if e != nil {
		return nil, e
	}
	q, e := mldsa.NewPrivateKey(mldsa.MLDSA65(), b)
	if e != nil {
		return nil, e
	}
	return SignDualCommand(k, q, c)
}

// ConfiguredGuard reads trusted operator IDs mapped to base64 raw ML-DSA-65 public keys.
func ConfiguredGuard(a, r map[string]ed25519.PublicKey, w time.Duration, path string, configured bool) (*Guard, error) {
	if !configured {
		return NewGuard(a, r, w), nil
	}
	b, e := os.ReadFile(path)
	if e != nil {
		return nil, e
	}
	var keys map[string][]byte
	if e = json.Unmarshal(b, &keys); e != nil {
		return nil, e
	}
	if len(keys) == 0 {
		return nil, ErrBadSignature
	}
	pq := make(commandKeys)
	for id, raw := range keys {
		if id == "" {
			return nil, ErrBadSignature
		}
		q, e := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
		if e != nil {
			return nil, e
		}
		pq[id] = q
	}
	return NewDualGuard(a, r, pq, w), nil
}
