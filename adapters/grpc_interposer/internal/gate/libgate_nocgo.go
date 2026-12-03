// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

//go:build !cgo

package gate

import (
	"errors"

	tokenv1 "github.com/glowfly/pail/services/proto/tokenv1"

	"github.com/glowfly/pail/adapters/grpc_interposer/internal/gate/abi"
)

// ErrNotLinked is what a build without cgo answers. The decision library is C++ behind a
// C ABI; without cgo there is no library in the binary and therefore nothing that can
// judge. Such a binary exists so that `go vet` and the unit tests run where no C
// toolchain is installed. It must never forward: New fails, and the interposer's
// preflight ends the process before it listens.
var ErrNotLinked = errors.New("libpail_gate is not linked: this binary was built without cgo and cannot judge")

// LibGate is the stand-in for the cgo binding. No value of it is ever constructed.
type LibGate struct{}

// New refuses.
func New(cfg Config) (*LibGate, error) {
	return nil, ErrNotLinked
}

func (*LibGate) Info() *abi.Info { return &abi.Info{} }
func (*LibGate) Close()          {}

func (*LibGate) SetToken(bool, *tokenv1.GetActiveTokenResponse) error { return ErrNotLinked }
func (*LibGate) ObserveSafety(string, string, int64) (*abi.Outcome, error) {
	return nil, ErrNotLinked
}
func (*LibGate) ObserveEvidence(string, float64, string, int64) error { return ErrNotLinked }
func (*LibGate) Command(Command) (*abi.Outcome, error)                { return nil, ErrNotLinked }
func (*LibGate) Tick(int64) (*abi.TickOutcome, error)                 { return nil, ErrNotLinked }
func (*LibGate) CompleteStep(string) (*abi.Outcome, error)            { return nil, ErrNotLinked }
