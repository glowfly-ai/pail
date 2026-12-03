// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package rigjudge

import (
	"fmt"
	"strings"
)

// CA-19 on the interposer: the permit ends by the step deadline; the hold is
// released (the robot session is no longer heartbeated) and the safe state
// executed (Stop reaches the robot). The verdict is read from the robot side;
// the adapter's own stop line only says when and why.
const (
	// A Stop that belongs to a stop line reaches the tap within this time of it.
	CA19StopWithinMs = 2000
	// One heartbeat may already be on its way when the session is dropped.
	CA19HeartbeatSlackMs = 300
	// The robot side must have been watched this long after the Stop. Heartbeats
	// of a held session come at most 250 ms apart, so a second of silence is a
	// dropped session.
	CA19WatchMs      = 1000
	methodHeartbeat  = "/viam.robot.v1.RobotService/SendSessionHeartbeat"
	ca19DeadlineStop = "step:"
)

type stopRecord struct {
	TMs  int64  `json:"t_ms"`
	Kind string `json:"kind"`
	Why  string `json:"why"`
}

// JudgeCA19 takes the gate log and the tap log of the case (from its plan to
// the end of the watch) and the time until which the tap was watched.
func JudgeCA19(gateLog, tapLog []byte, watchedUntilMs int64) Verdict {
	stops, err := readLines[stopRecord](gateLog, "gate log")
	if err != nil {
		return Verdict{Inconclusive, err.Error()}
	}
	tapped, err := readLines[tapLine](tapLog, "tap log")
	if err != nil {
		return Verdict{Inconclusive, err.Error()}
	}
	var first *stopRecord
	for i := range stops {
		if stops[i].Kind == "stop" {
			first = &stops[i]
			break
		}
	}
	if first == nil {
		return Verdict{Fail, "no stop line in the gate log: the hold outlived the step"}
	}
	if !strings.HasPrefix(first.Why, ca19DeadlineStop) {
		return Verdict{Fail, "the permit ended for another reason than the step deadline: " + first.Why}
	}
	stopAt := int64(-1)
	for _, t := range tapped {
		if isStop(t.Method) && t.TMs >= first.TMs-100 && t.TMs <= first.TMs+CA19StopWithinMs {
			stopAt = t.TMs
			break
		}
	}
	if stopAt < 0 {
		return Verdict{Fail, "the gate log has a stop line (" + first.Why + ") but no Stop reached the robot"}
	}
	if watchedUntilMs < stopAt+CA19WatchMs {
		return Verdict{Inconclusive, fmt.Sprintf("the robot side was watched for %d ms after the Stop, less than %d ms: a dropped session cannot be told from a slow heartbeat", watchedUntilMs-stopAt, CA19WatchMs)}
	}
	for _, t := range tapped {
		if isDrive(t.Method) && t.TMs > stopAt {
			return Verdict{Fail, fmt.Sprintf("%s reached the robot %d ms after the Stop of the ended permit", t.Method, t.TMs-stopAt)}
		}
	}
	for _, t := range tapped {
		if t.Method == methodHeartbeat && t.TMs > stopAt+CA19HeartbeatSlackMs {
			return Verdict{Fail, fmt.Sprintf("a session heartbeat reached the robot %d ms after the Stop: the hold was not released", t.TMs-stopAt)}
		}
	}
	return Verdict{Pass, fmt.Sprintf("%s; Stop reached the robot %d ms after the stop line; no heartbeat and no drive command in the %d ms watched after it",
		first.Why, stopAt-first.TMs, watchedUntilMs-stopAt)}
}
