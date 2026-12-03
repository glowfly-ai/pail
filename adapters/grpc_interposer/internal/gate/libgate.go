// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

//go:build cgo

package gate

/*
#cgo CFLAGS: -I${SRCDIR}/../../../../libpail_gate/include
#cgo LDFLAGS: -lpail_gate
#include <stdlib.h>
#include "pail_gate/pail_gate.h"
*/
import "C"

import (
	"errors"
	"fmt"
	"sync"
	"unsafe"

	tokenv1 "github.com/glowfly/pail/services/proto/tokenv1"
	"google.golang.org/protobuf/proto"

	"github.com/glowfly/pail/adapters/grpc_interposer/internal/gate/abi"
)

// The library directory is the build environment's (CGO_LDFLAGS=-L<dir>, and LD_LIBRARY_PATH
// at run time): this file names the library, not where one build keeps it.

// LibGate is the cgo binding. One handle, one mutex: the library is not
// thread-safe by contract and the proxy is concurrent.
type LibGate struct {
	mu   sync.Mutex
	h    *C.pail_gate_t
	info *abi.Info
}

// New constructs the library session. A refusal (bad policy, keyring, registry)
// comes back as the library's own sentence — the interposer does not start.
func New(cfg Config) (*LibGate, error) {
	in := &abi.Config{
		RobotId: cfg.RobotID, PolicyPath: cfg.PolicyPath, KeyringPath: cfg.KeyringPath,
		PermitGraceN: cfg.PermitGraceN, ClockSkewMs: cfg.ClockSkewMs, ConfigDigest: cfg.ConfigDigest,
		SkillsFile: cfg.SkillsFile, RobotClass: cfg.RobotClass,
	}
	b, err := proto.Marshal(in)
	if err != nil {
		return nil, err
	}
	var cerr *C.char
	h := C.pail_gate_new((*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b)), &cerr)
	if h == nil {
		msg := "pail_gate_new failed without a reason"
		if cerr != nil {
			msg = C.GoString(cerr)
			C.pail_gate_free_buf(unsafe.Pointer(cerr))
		}
		return nil, errors.New(msg)
	}
	g := &LibGate{h: h}
	var out *C.uint8_t
	var n C.size_t
	rc := C.pail_gate_info(h, &out, &n)
	ob, err := take(rc, out, n)
	if err != nil {
		C.pail_gate_free(h)
		return nil, fmt.Errorf("pail_gate_info: %w", err)
	}
	info := &abi.Info{}
	if err := proto.Unmarshal(ob, info); err != nil {
		C.pail_gate_free(h)
		return nil, err
	}
	g.info = info
	return g, nil
}

func take(rc C.int, out *C.uint8_t, n C.size_t) ([]byte, error) {
	if rc != 0 {
		return nil, fmt.Errorf("rc=%d", int(rc))
	}
	if out == nil {
		return nil, nil
	}
	b := C.GoBytes(unsafe.Pointer(out), C.int(n))
	C.pail_gate_free_buf(unsafe.Pointer(out))
	return b, nil
}

// zeroByte backs an EMPTY message: proto3 omits defaults, so TickInput{NowMs: 0}
// marshals to zero bytes, and the ABI treats a NULL input as EPARSE (a caller
// that forgot the message). An empty message is a valid message — hand the
// library a real address with length 0. With a NULL pointer every tick would be
// EPARSE and no step would ever fire.
var zeroByte [1]byte

func ptr(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return (*C.uint8_t)(unsafe.Pointer(&zeroByte[0]))
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0]))
}

func (g *LibGate) Info() *abi.Info { return g.info }

func (g *LibGate) Close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.h != nil {
		C.pail_gate_free(g.h)
		g.h = nil
	}
}

func (g *LibGate) SetToken(reachable bool, resp *tokenv1.GetActiveTokenResponse) error {
	b, err := proto.Marshal(&abi.TokenInput{Reachable: reachable, Response: resp})
	if err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if rc := C.pail_gate_set_token(g.h, ptr(b), C.size_t(len(b))); rc != 0 {
		return fmt.Errorf("pail_gate_set_token rc=%d", int(rc))
	}
	return nil
}

func (g *LibGate) outcome(call func(*C.uint8_t, C.size_t, **C.uint8_t, *C.size_t) C.int, in proto.Message) ([]byte, error) {
	b, err := proto.Marshal(in)
	if err != nil {
		return nil, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	var out *C.uint8_t
	var n C.size_t
	rc := call(ptr(b), C.size_t(len(b)), &out, &n)
	return take(rc, out, n)
}

func (g *LibGate) ObserveSafety(level, source string, observedMs int64) (*abi.Outcome, error) {
	ob, err := g.outcome(func(p *C.uint8_t, n C.size_t, o **C.uint8_t, on *C.size_t) C.int {
		return C.pail_gate_observe_safety(g.h, p, n, o, on)
	}, &abi.SafetyInput{Level: level, Source: source, ObservedMs: observedMs})
	if err != nil {
		return nil, err
	}
	o := &abi.Outcome{}
	return o, proto.Unmarshal(ob, o)
}

func (g *LibGate) ObserveEvidence(objectID string, confidence float64, source string, receivedMs int64) error {
	b, err := proto.Marshal(&abi.EvidenceInput{ObjectId: objectID, Confidence: confidence, Source: source, ReceivedMs: receivedMs})
	if err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if rc := C.pail_gate_observe_evidence(g.h, ptr(b), C.size_t(len(b))); rc != 0 {
		return fmt.Errorf("pail_gate_observe_evidence rc=%d", int(rc))
	}
	return nil
}

func (g *LibGate) Command(c Command) (*abi.Outcome, error) {
	ob, err := g.outcome(func(p *C.uint8_t, n C.size_t, o **C.uint8_t, on *C.size_t) C.int {
		return C.pail_gate_command(g.h, p, n, o, on)
	}, &abi.CommandInput{LinearNorm: c.LinearNorm, AngularNorm: c.AngularNorm, RequestedClass: c.RequestedClass, Measured: c.Measured, Skill: c.Skill})
	if err != nil {
		return nil, err
	}
	o := &abi.Outcome{}
	return o, proto.Unmarshal(ob, o)
}

func (g *LibGate) Tick(nowMs int64) (*abi.TickOutcome, error) {
	ob, err := g.outcome(func(p *C.uint8_t, n C.size_t, o **C.uint8_t, on *C.size_t) C.int {
		return C.pail_gate_tick(g.h, p, n, o, on)
	}, &abi.TickInput{NowMs: nowMs})
	if err != nil {
		return nil, err
	}
	t := &abi.TickOutcome{}
	return t, proto.Unmarshal(ob, t)
}

func (g *LibGate) CompleteStep(skill string) (*abi.Outcome, error) {
	ob, err := g.outcome(func(p *C.uint8_t, n C.size_t, o **C.uint8_t, on *C.size_t) C.int {
		return C.pail_gate_complete_step(g.h, p, n, o, on)
	}, &abi.CompleteInput{Skill: skill})
	if err != nil {
		return nil, err
	}
	o := &abi.Outcome{}
	return o, proto.Unmarshal(ob, o)
}
