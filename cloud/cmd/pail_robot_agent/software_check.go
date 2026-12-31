// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// `pail_robot_agent --check-software [manifest]` tells, before the agent is restarted, whether a software manifest is
// right and whether the service can read what it names. Run it as the user of the service (sudo -u pail). It changes
// nothing and sends nothing.

const (
	swManifestDefault = "/etc/pail-oem/oem_software.yaml"
	swReadbackDefault = "/opt/oem/bin"
	swAgentEnv        = "/etc/pail/agent.env"
)

// Exit codes of --check-software.
const (
	swCheckOK      = 0 // warnings included
	swCheckFail    = 1 // the module would record a component as missing or unreadable
	swCheckRefused = 2 // no manifest, or one the agent refuses
	swCheckUsage   = 64
)

// swHiddenDirs are what the packaged unit hides from the service (ProtectHome=, PrivateTmp=). Files there would be
// read by this command, run by hand, and not by the service.
var swHiddenDirs = []string{"/home", "/root", "/run/user", "/tmp", "/var/tmp"}

// softwareCheckCommand runs the command when args ask for it; taken is false for a normal start of the agent.
func softwareCheckCommand(args []string, out io.Writer, getenv func(string) string) (rc int, taken bool) {
	if len(args) == 0 || args[0] != "--check-software" {
		return 0, false
	}
	if len(args) > 2 {
		fmt.Fprintln(out, "usage: pail_robot_agent --check-software [manifest]")
		return swCheckUsage, true
	}
	path := swOr(getenv("PAIL_OEM_SOFTWARE_MANIFEST"), swManifestDefault)
	if len(args) == 2 {
		path = args[1]
	}
	robot := getenv("PAIL_ROBOT_ID")
	if robot == "" {
		robot = robotIDFromEnvFile(swAgentEnv)
	}
	return checkSoftware(out, path, robot, swReadbackDefault, swExecReadback), true
}

func robotIDFromEnvFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "PAIL_ROBOT_ID="); ok {
			return strings.Trim(v, `"'`)
		}
	}
	return ""
}

func checkSoftware(out io.Writer, path, robot, readbackDir string, readback func(swComponent) swRunning) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(out, "REFUSED %v. Without a manifest the agent observes no software.\n", err)
		return swCheckRefused
	}
	compare := robot
	if robot == "" { // the manifest is read as if it named this robot, and that is said
		compare = swManifestRobot(raw)
	}
	m, err := parseSWManifest(raw, compare, readbackDir)
	if err != nil {
		fmt.Fprintf(out, "REFUSED %s: %v. The agent would record the manifest as rejected and observe nothing in it.\n", path, err)
		return swCheckRefused
	}
	fmt.Fprintf(out, "%s: robot %s, machine %s, %d components.\n", path, m.RobotID, m.MachineSerial, len(m.Components))
	if robot == "" {
		fmt.Fprintln(out, "The robot name was not compared: PAIL_ROBOT_ID is not set and "+swAgentEnv+" does not give it.")
	}
	rc := swCheckOK
	for _, c := range m.Components {
		problems, bad := swPathProblems(c)
		switch {
		case bad:
			fmt.Fprintf(out, "FAIL %s: %s.\n", c.ID, strings.Join(problems, "; "))
			rc = swCheckFail
			continue
		case len(problems) > 0:
			fmt.Fprintf(out, "WARN %s: %s. The component is optional.\n", c.ID, strings.Join(problems, "; "))
			continue
		}
		line := fmt.Sprintf("the files can be read, SHA-256 %s", measure(c).sha)
		if c.Readback == nil {
			fmt.Fprintf(out, "OK %s: %s; no program is named to read the running version.\n", c.ID, line)
			continue
		}
		if r := readback(c); r.State == "reported" {
			fmt.Fprintf(out, "OK %s: %s; running version %s.\n", c.ID, line, r.Version)
		} else {
			fmt.Fprintf(out, "WARN %s: %s; %s did not give the running version.\n", c.ID, line, c.Readback.Exec)
		}
	}
	return rc
}

// swPathProblems names every file of a component the service would not read. bad: the module could not state this
// component (a required file that is missing, or any file it may not or cannot see).
func swPathProblems(c swComponent) (problems []string, bad bool) {
	for _, p := range c.Paths {
		if swHidden(p) {
			problems, bad = append(problems, p+" is in a folder the service cannot see"), true
			continue
		}
		_, err := swHashFile(p)
		switch {
		case err == nil:
		case errors.Is(err, fs.ErrNotExist):
			problems, bad = append(problems, p+" does not exist"), bad || c.Required
		default:
			problems, bad = append(problems, fmt.Sprintf("%s cannot be read (%v)", p, err)), true
		}
	}
	return problems, bad
}

func swHidden(p string) bool {
	p = filepath.Clean(p)
	for _, d := range swHiddenDirs {
		if p == d || strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return false
}
