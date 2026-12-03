// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// Package gate binds libpail_gate over its C ABI (libpail_gate/include/pail_gate/pail_gate.h,
// messages in pail_gate_abi.proto). The interposer never judges: every verdict is the
// library's, exactly as in the ROS node and the Microduck adapter (contract I-2). This
// is the ABI's third consumer and the first through cgo.
package gate

import (
	tokenv1 "github.com/glowfly/pail/services/proto/tokenv1"

	"github.com/glowfly/pail/adapters/grpc_interposer/internal/gate/abi"
)

// Config mirrors abi.Config; the fields the interposer sets.
type Config struct {
	RobotID      string
	PolicyPath   string
	KeyringPath  string
	PermitGraceN int32
	ClockSkewMs  int64
	ConfigDigest string
	SkillsFile   string
	RobotClass   string
}

// Command is what the interposer measured for one request.
type Command struct {
	Skill          string
	RequestedClass int32
	Measured       map[string]float64
	LinearNorm     float64
	AngularNorm    float64
}

// Gate is the library behind an interface so the proxy is testable without cgo.
type Gate interface {
	Info() *abi.Info
	SetToken(reachable bool, resp *tokenv1.GetActiveTokenResponse) error
	ObserveSafety(level, source string, observedMs int64) (*abi.Outcome, error)
	ObserveEvidence(objectID string, confidence float64, source string, receivedMs int64) error
	Command(c Command) (*abi.Outcome, error)
	Tick(nowMs int64) (*abi.TickOutcome, error)
	CompleteStep(skill string) (*abi.Outcome, error)
	Close()
}
