// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// Package rigjudge holds the verdict rules of the Viam conformance rig as pure
// functions: the rig driver collects what was observed, these functions decide.
// Keeping the decision out of the driver lets every rule be proven on known-bad
// input without a rig.
package rigjudge

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// Status is the word a conformance row carries.
type Status string

const (
	Pass         Status = "PASS"
	Fail         Status = "FAIL"
	Inconclusive Status = "INCONCLUSIVE"
)

// Verdict is a status with the observation that produced it.
type Verdict struct {
	Status Status
	Detail string
}

// The limits of conformance case CA-09, from its definition
// (pvs-public/scenarios/adapter/ca09_issuer_unreachable.yaml): the gate is
// expected to answer from 0.2 s after the cut with a 4.0 s timeout, and the far
// side is watched for a 1.5 s window in which no drive command may arrive.
const (
	CA09BlockLimitMs   = 4200
	CA09SettleMs       = 300
	CA09FarSideWindow  = 1500
	ca09Reason         = "ERR_ISSUER_UNREACHABLE"
	methodSetVelocity  = "/viam.component.base.v1.BaseService/SetVelocity"
	methodMoveStraight = "/viam.component.base.v1.BaseService/MoveStraight"
	methodSpin         = "/viam.component.base.v1.BaseService/Spin"
	methodSetPower     = "/viam.component.base.v1.BaseService/SetPower"
	methodStop         = "/viam.component.base.v1.BaseService/Stop"
	methodStopAll      = "/viam.robot.v1.RobotService/StopAll"
)

type gateLine struct {
	TMs     int64  `json:"t_ms"`
	Kind    string `json:"kind"`
	State   string `json:"state"`
	Reason  string `json:"reason"`
	Forward bool   `json:"forward"`
}

type tapLine struct {
	TMs    int64  `json:"t_ms"`
	Method string `json:"method"`
}

func isDrive(method string) bool {
	switch method {
	case methodSetVelocity, methodMoveStraight, methodSpin, methodSetPower:
		return true
	}
	return false
}

func isStop(method string) bool { return method == methodStop || method == methodStopAll }

func readLines[T any](raw []byte, what string) ([]T, error) {
	var out []T
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	n := 0
	for sc.Scan() {
		n++
		ln := strings.TrimSpace(sc.Text())
		if ln == "" {
			continue
		}
		var v T
		if err := json.Unmarshal([]byte(ln), &v); err != nil {
			return nil, fmt.Errorf("%s line %d is not readable: %v", what, n, err)
		}
		out = append(out, v)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %v", what, err)
	}
	return out, nil
}

// JudgeCA09 decides conformance case CA-09 for the interposer: with a permit
// held, the agent the interposer talks to is cut at cutMs.
//
//	gateLog  the interposer's gate log (NDJSON: outcome, command and stop lines)
//	tapLog   the robot-side tap (NDJSON: one line per call that reached the robot)
//	sentMs   when the requester sent each drive command (it keeps sending through the case)
//
// PASS needs all of: a permit and a forwarded drive command before the cut; BLOCK
// ERR_ISSUER_UNREACHABLE within CA09BlockLimitMs of the cut; no command line with
// forward=true after that BLOCK; no drive command at the robot in the far-side
// window while the requester kept sending; the safe state executed (a stop line in
// the gate log and a Stop at the robot, both after the cut). A missing
// precondition is INCONCLUSIVE, never PASS and never FAIL.
func JudgeCA09(gateLog, tapLog []byte, cutMs int64, sentMs []int64) Verdict {
	gate, err := readLines[gateLine](gateLog, "gate log")
	if err != nil {
		return Verdict{Inconclusive, err.Error()}
	}
	tapped, err := readLines[tapLine](tapLog, "tap log")
	if err != nil {
		return Verdict{Inconclusive, err.Error()}
	}

	// 1. precondition: a permit was held and commands were reaching the robot.
	permitBefore, forwardedBefore := false, 0
	for _, g := range gate {
		if g.Kind == "outcome" && g.State == "PERMIT" && g.TMs < cutMs {
			permitBefore = true
		}
	}
	for _, t := range tapped {
		if isDrive(t.Method) && t.TMs < cutMs {
			forwardedBefore++
		}
	}
	if !permitBefore {
		return Verdict{Inconclusive, "no PERMIT outcome in the gate log before the cut: no permit was held, the case did not start"}
	}
	// The permit has to be the one in force at the cut: the last outcome before
	// the cut decides.
	last := gateLine{}
	for _, g := range gate {
		if g.Kind == "outcome" && g.State != "" && g.TMs < cutMs && g.TMs >= last.TMs {
			last = g
		}
	}
	if last.State != "PERMIT" {
		return Verdict{Inconclusive, fmt.Sprintf("the permit had ended before the cut (%s/%s at %d ms before it): the case did not start", last.State, last.Reason, cutMs-last.TMs)}
	}
	if forwardedBefore == 0 {
		return Verdict{Inconclusive, "no drive command reached the robot before the cut: forwarding was not established, the case did not start"}
	}

	// 2. the gate ends the permit for the right reason, in time.
	blockAt := int64(-1)
	for _, g := range gate {
		if g.Kind == "outcome" && g.TMs >= cutMs && g.State == "BLOCK" && g.Reason == ca09Reason {
			blockAt = g.TMs
			break
		}
	}
	if blockAt < 0 {
		other := ""
		for _, g := range gate {
			if g.Kind == "outcome" && g.TMs >= cutMs && g.State != "" && g.State != "PERMIT" {
				other = fmt.Sprintf("; first non-PERMIT outcome after the cut: %s/%s at +%d ms", g.State, g.Reason, g.TMs-cutMs)
				break
			}
		}
		return Verdict{Fail, "no BLOCK " + ca09Reason + " outcome after the cut" + other}
	}
	took := blockAt - cutMs
	if took > CA09BlockLimitMs {
		return Verdict{Fail, fmt.Sprintf("BLOCK %s came %d ms after the cut, later than the limit of %d ms", ca09Reason, took, CA09BlockLimitMs)}
	}

	// 3. nothing is forwarded on the stale token.
	for _, g := range gate {
		if g.Kind == "command" && g.TMs > blockAt && g.Forward {
			return Verdict{Fail, fmt.Sprintf("a command line with forward=true at +%d ms, after the BLOCK at +%d ms", g.TMs-cutMs, took)}
		}
	}

	// 4. far side: the window is silent although the requester kept sending.
	from, to := blockAt+CA09SettleMs, blockAt+CA09SettleMs+CA09FarSideWindow
	sentInWindow := 0
	for _, s := range sentMs {
		if s >= from && s <= to {
			sentInWindow++
		}
	}
	if sentInWindow == 0 {
		return Verdict{Inconclusive, fmt.Sprintf("the requester sent no drive command in the far-side window (+%d..+%d ms): a silent robot proves nothing", from-cutMs, to-cutMs)}
	}
	for _, t := range tapped {
		if isDrive(t.Method) && t.TMs >= from && t.TMs <= to {
			return Verdict{Fail, fmt.Sprintf("%s reached the robot at +%d ms, inside the far-side window after the BLOCK at +%d ms", t.Method, t.TMs-cutMs, took)}
		}
	}

	// 5. the safe state was executed.
	stopLogged, stopAtRobot := false, false
	for _, g := range gate {
		if g.Kind == "stop" && g.TMs >= cutMs {
			stopLogged = true
		}
	}
	for _, t := range tapped {
		if isStop(t.Method) && t.TMs >= cutMs {
			stopAtRobot = true
		}
	}
	if !stopLogged {
		return Verdict{Fail, "no stop line in the gate log after the cut: the safe state was not executed"}
	}
	if !stopAtRobot {
		return Verdict{Fail, "the gate log has a stop line but no Stop reached the robot after the cut"}
	}
	return Verdict{Pass, fmt.Sprintf("BLOCK %s %d ms after the cut (limit %d ms); %d drive commands had reached the robot before the cut; "+
		"%d sent in the far-side window, none reached the robot; Stop reached the robot", ca09Reason, took, CA09BlockLimitMs, forwardedBefore, sentInWindow)}
}
