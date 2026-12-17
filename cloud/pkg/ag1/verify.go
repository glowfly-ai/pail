// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// Package ag1 verifies PAIL-AG1 envelopes against an authenticated local policy.
package ag1

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/binary"
	"errors"
	"regexp"
)

// Key contains a canonical raw public key from the trusted keyring.
type Key struct {
	Algorithm  uint16
	Generation uint64
	ID         string
	Public     []byte
}

// Policy is a single locally authorized combination, never derived from wire.
type Policy struct {
	Purpose  uint16
	Scope    string
	Epoch    uint64
	Suite    uint16
	MaxWire  int
	Detached bool
	Keys     []Key
}
type profile struct {
	algorithm uint16
	params    mldsa.Parameters
	size      int
}
type registry map[uint16]profile

func standard() registry { return registry{1: {2, mldsa.MLDSA65(), 3309}} }

var validID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
var ErrInvalid = errors.New("ag1: invalid envelope")
var ErrPolicy = errors.New("ag1: invalid or unavailable policy")

// Verify requires both signatures. A successful result does not authorize an action.
func Verify(p Policy, msg, wire []byte) error { return verify(p, msg, wire, standard()) }
func verify(p Policy, msg, wire []byte, r registry) error {
	h, f, err := header(p, msg, r)
	if err != nil {
		return err
	}
	if len(wire) > p.MaxWire || (p.Detached && len(msg) > p.MaxWire-len(wire)) {
		return ErrInvalid
	}
	be := binary.BigEndian
	if !bytes.HasPrefix(wire, h) || len(msg) > p.MaxWire-len(h) {
		return ErrInvalid
	}
	rest := wire[len(h):]
	if !p.Detached {
		if !bytes.HasPrefix(rest, msg) {
			return ErrInvalid
		}
		rest = rest[len(msg):]
	}
	const split = 4 + ed25519.SignatureSize
	if len(rest) != split+4+f.size || be.Uint32(rest) != ed25519.SignatureSize || be.Uint32(rest[split:]) != uint32(f.size) {
		return ErrInvalid
	}
	pq, err := mldsa.NewPublicKey(f.params, p.Keys[1].Public)
	if err != nil {
		return ErrPolicy
	}
	input := append(h, msg...)
	if !ed25519.Verify(p.Keys[0].Public, input, rest[4:split]) || mldsa.Verify(pq, input, rest[split+4:], nil) != nil {
		return ErrInvalid
	}
	return nil
}

func header(p Policy, msg []byte, r registry) ([]byte, profile, error) {
	if len(msg) > p.MaxWire || uint64(len(msg)) > 0xffffffff {
		return nil, profile{}, ErrInvalid
	}
	f, ok := r[p.Suite]
	if !ok || p.Purpose == 0 || p.Epoch == 0 || len(p.Scope) == 0 || len(p.Scope) > 65535 || len(p.Keys) != 2 || p.Keys[0].Algorithm != 1 || p.Keys[1].Algorithm != f.algorithm || len(p.Keys[0].Public) != ed25519.PublicKeySize || p.MaxWire <= 0 {
		return nil, profile{}, ErrPolicy
	}
	if p.Keys[0].ID == p.Keys[1].ID {
		return nil, profile{}, ErrPolicy
	}
	be := binary.BigEndian
	h := be.AppendUint16([]byte("PAIL-AG1"), p.Purpose)
	h = be.AppendUint16(h, uint16(len(p.Scope)))
	h = append(h, p.Scope...)
	h = be.AppendUint64(h, p.Epoch)
	h = be.AppendUint16(h, p.Suite)
	h = append(h, 2)
	for _, k := range p.Keys {
		if !validID.MatchString(k.ID) || k.Generation == 0 {
			return nil, profile{}, ErrPolicy
		}
		h = be.AppendUint16(h, k.Algorithm)
		h = be.AppendUint64(h, k.Generation)
		h = append(h, byte(len(k.ID)))
		h = append(h, k.ID...)
	}
	h = be.AppendUint32(h, uint32(len(msg)))
	return h, f, nil
}

// PermitHeader checks the profile and returns the canonical header and expected PQ signature size.
func PermitHeader(p Policy, msg []byte) ([]byte, int, error) {
	if p.Purpose != 1 || p.Detached || len(msg) == 0 || len(msg) > 4096 {
		return nil, 0, ErrPolicy
	}
	r := permitRegistry()
	h, f, err := header(p, msg, r)
	if err != nil {
		return nil, 0, err
	}
	if len(h)+8+ed25519.SignatureSize+f.size > p.MaxWire-len(msg) {
		return nil, 0, ErrInvalid
	}
	if _, err := mldsa.NewPublicKey(f.params, p.Keys[1].Public); err != nil {
		return nil, 0, ErrPolicy
	}
	return h, f.size, nil
}

// VerifyPermit validates the embedded permit under the local build policy.
func VerifyPermit(p Policy, msg, wire []byte) error {
	if p.Purpose != 1 || p.Detached {
		return ErrPolicy
	}
	return verify(p, msg, wire, permitRegistry())
}

// PermitParameters resolves only suites registered in this build.
func PermitParameters(suite uint16) (mldsa.Parameters, bool) {
	f, ok := permitRegistry()[suite]
	return f.params, ok
}
