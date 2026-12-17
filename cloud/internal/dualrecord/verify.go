// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
// Package dualrecord verifies detached proofs against independently trusted keys.
package dualrecord

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"github.com/glowfly/pail/services/internal/blackbox"
)

func checkpointInput(p ed25519.PublicKey, b []byte) []byte {
	if len(p) != ed25519.PublicKeySize || len(b) != blackbox.CheckpointV2PayloadLen {
		return nil
	}
	n := len(b) - ed25519.SignatureSize
	if !ed25519.Verify(p, append([]byte(blackbox.CheckpointV2Prefix), b[:n]...), b[n:]) {
		return nil
	}
	return append([]byte("pail-dual-checkpoint:v1:"), b...)
}

func verify(q *mldsa.PublicKey, msg, s []byte) bool {
	return msg != nil && q != nil && q.Parameters() == mldsa.MLDSA65() && mldsa.Verify(q, msg, s, nil) == nil
}

func VerifyCheckpoint(p ed25519.PublicKey, q *mldsa.PublicKey, b, s []byte) bool {
	return verify(q, checkpointInput(p, b), s)
}

var errInvalid = errors.New("dualrecord: missing or invalid proof or record")

func checkpoints(dir string, fn func([]byte) error) error {
	n := 0
	torn, e := blackbox.WalkDir(dir, func(r blackbox.Record) error {
		if r.Type == blackbox.RecordCheckpointV2 {
			n++
			return fn(r.Payload)
		}
		return nil
	})
	if e != nil {
		return e
	}
	if torn || n == 0 {
		return errInvalid
	}
	return nil
}

// VerifyJournal checks checkpoint proofs, not freshness or tail completeness.
func VerifyJournal(dir string, p ed25519.PublicKey, v *mldsa.PublicKey, z [][]byte) error {
	i := 0
	e := checkpoints(dir, func(b []byte) error {
		if i >= len(z) || !VerifyCheckpoint(p, v, b, z[i]) {
			return errInvalid
		}
		i++
		return nil
	})
	if e != nil {
		return e
	}
	if i != len(z) {
		return errInvalid
	}
	return nil
}
