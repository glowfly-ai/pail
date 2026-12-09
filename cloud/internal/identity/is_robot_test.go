// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package identity

import (
	"strings"
	"testing"
)

// 0.2.8 list row 24 (deputy decision B, 2026-12-06): an operator read is refused to a robot's certificate. IsRobot
// says whether a fingerprint is registered with the role robot; the orchestrator and an unregistered certificate
// are not robots.
func TestIsRobot_OnlyTheRobotRole(t *testing.T) {
	robot, orch, other := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	r, err := Parse([]byte("version: 1\nrobots:\n  - robot_id: robot-1\n    role: robot\n    fingerprints: [" + robot + "]\n" +
		"  - robot_id: \"*\"\n    role: orchestrator\n    fingerprints: [" + orch + "]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !r.IsRobot(robot) || r.IsRobot(orch) || r.IsRobot(other) || r.IsRobot("") {
		t.Fatalf("IsRobot: robot=%v orchestrator=%v unregistered=%v empty=%v, want true/false/false/false",
			r.IsRobot(robot), r.IsRobot(orch), r.IsRobot(other), r.IsRobot(""))
	}
	var none *Registry
	if none.IsRobot(robot) {
		t.Fatal("a nil registry knows no robot")
	}
}
