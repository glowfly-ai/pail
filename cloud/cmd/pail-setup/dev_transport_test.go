// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// `pail-setup dev` and the DDS transport. With ROS_LOCALHOST_ONLY=1 the ROS middleware turns on the shared memory
// transport; the segments the gate creates as user pail are not writable by nodes of other users (the robot's
// drivers), so those nodes see the gate but exchange no data. The development profile therefore uses the same
// packaged loopback profile (UDP on 127.0.0.1 only, no shared memory) as a production install.

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestDevUsesTheProductionLoopbackProfile(t *testing.T) {
	root, _ := devRoot(t)
	code, out := runSetup(t, "dev", "--root", root)
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	ros := readEnv(t, filepath.Join(under(root, "/etc/pail"), "ros.env"))
	if v, ok := ros["ROS_LOCALHOST_ONLY"]; ok {
		t.Errorf("dev ros.env sets ROS_LOCALHOST_ONLY=%q; it turns on shared memory that other users cannot write", v)
	}
	prod := envFiles(&installOptions{}, &checked{robot: "r1", class: "c"})["ros.env"]
	want := ""
	for _, line := range strings.Split(prod, "\n") {
		if v, ok := strings.CutPrefix(line, "FASTRTPS_DEFAULT_PROFILES_FILE="); ok {
			want = v
		}
	}
	if want != "/usr/share/pail/fastdds_loopback.xml" {
		t.Fatalf("the production default profile is %q; this test expects the packaged loopback profile", want)
	}
	if got := ros["FASTRTPS_DEFAULT_PROFILES_FILE"]; got != want {
		t.Errorf("dev ros.env FASTRTPS_DEFAULT_PROFILES_FILE=%q, want the production default %q", got, want)
	}
}

func TestDevSaysTrafficStaysOnLoopback(t *testing.T) {
	root, _ := devRoot(t)
	code, out := runSetup(t, "dev", "--root", root)
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if !strings.Contains(out, "ROS traffic stays on this machine (UDP on 127.0.0.1, /usr/share/pail/fastdds_loopback.xml).") {
		t.Errorf("dev does not name the loopback profile:\n%s", out)
	}
	if strings.Contains(out, "ROS_LOCALHOST_ONLY") {
		t.Errorf("dev still names ROS_LOCALHOST_ONLY:\n%s", out)
	}
}
