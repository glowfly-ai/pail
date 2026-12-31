// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// pail-setup prepares a robot for the PAIL packages: it checks the configuration an operator made, places it under
// /etc/pail and /var/lib/pail, and starts the services. It does not create keys and does not use the network.
//
// Exit codes: 0 success, 78 the configuration is refused, 64 usage error, 1 any other failure.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	exitOK      = 0
	exitFailure = 1
	exitUsageC  = 64
	exitRefuseC = 78
	// install only: installed and started, but the check at the end found a FAIL line (nothing was rolled back)
	exitCheckFailed = 2
	refusedLine     = "PAIL SETUP REFUSED: "
)

const topUsage = `usage: pail-setup <command> [options]

commands:
  install   check a configuration folder made by the operator and install it
  bundle    check one keyring bundle and put it into the keyring place
  export-enclaves  copy other ROS nodes' enclaves to a folder owned by their user
  dev       write the development profile and start the gate and the bridge (not for production)
  status    show the version, profile, robot, services and remaining periods
  check     judge the installed configuration and the services, line by line
  remove    stop the services and delete /etc/pail and /var/lib/pail (needs --yes)
`

const installUsage = `usage: pail-setup install --config DIR --issuer ADDR[,ADDR...] [options]

options:
  --config DIR                     configuration folder made by the operator
  --issuer ADDR[,ADDR...]          issuer address(es) the agent connects to
  --robot-id ID                    robot name (default: the single folder under grpc_certs)
  --robot-class NAME               robot class (default: the single skills.<class>.yaml)
  --ros-domain-id N                ROS domain id (default 0)
  --dds-profile FILE|none          DDS profile for the two PAIL nodes (default: the loopback profile)
  --keyring-max-lifetime-sec N     upper limit of a keyring bundle's remaining lifetime (default 86400)
  --keyring-poll-sec N             how often the agent fetches a new bundle; 0 turns it off (default 300)
  --no-start                       install only; do not enable or start the services
  --accept-observe                 the policy says gate_mode: observe and that is meant: this robot will not gate
                                   commands (the gate judges and records only)
  --allow-command-reader NAME[,NAME...]
                                   enforce policy: enclaves, besides the gate, that may subscribe /cmd_vel (a recorder)
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, topUsage)
		return exitUsageC
	}
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Fprint(stdout, topUsage)
		return exitOK
	case "install":
		opts, code := parseInstall(args[1:], stdout, stderr)
		if opts == nil {
			return code
		}
		return runInstall(opts, stdout, stderr)
	case "bundle":
		return runBundle(args[1:], stdout, stderr)
	case "export-enclaves":
		return runExport(args[1:], stdout, stderr)
	case "dev":
		return runDev(args[1:], stdout, stderr)
	case "check":
		return runCheck(args[1:], stdout, stderr)
	case "status":
		return runStatus(args[1:], stdout, stderr)
	case "remove":
		return runRemove(args[1:], stdout, stderr)
	}
	fmt.Fprintf(stderr, "pail-setup: unknown command %q\n%s", args[0], topUsage)
	return exitUsageC
}

type installOptions struct {
	config, issuer, robotID, robotClass, ddsProfile string
	domain                                          int
	maxLifetime, pollSec                            int64
	noStart                                         bool
	// to-do row 130: the operator's word for an observe policy, and the named readers of the command topic
	acceptObserve  bool
	commandReaders string
	// hidden test options; only together with root
	root, afterCopy string
	beforeExchange  string
	failAt          int
	agentPort       int
	testStartFails  string
	testJournal     string
}

func parseInstall(args []string, stdout, stderr io.Writer) (*installOptions, int) {
	o := &installOptions{}
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.config, "config", "", "")
	fs.StringVar(&o.issuer, "issuer", "", "")
	fs.StringVar(&o.robotID, "robot-id", "", "")
	fs.StringVar(&o.robotClass, "robot-class", "", "")
	fs.IntVar(&o.domain, "ros-domain-id", 0, "")
	fs.StringVar(&o.ddsProfile, "dds-profile", "", "")
	fs.Int64Var(&o.maxLifetime, "keyring-max-lifetime-sec", 86400, "")
	fs.Int64Var(&o.pollSec, "keyring-poll-sec", 300, "")
	fs.BoolVar(&o.noStart, "no-start", false, "")
	fs.BoolVar(&o.acceptObserve, "accept-observe", false, "")
	fs.StringVar(&o.commandReaders, "allow-command-reader", "", "")
	fs.StringVar(&o.root, "root", "", "")
	registerShellHooks(fs, o)
	fs.IntVar(&o.failAt, "fail-at", 0, "")
	fs.IntVar(&o.agentPort, "agent-port", 0, "")
	fs.StringVar(&o.testStartFails, "test-start-fails", "", "")
	fs.StringVar(&o.testJournal, "test-journal", "", "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, installUsage)
			return nil, exitOK
		}
		fmt.Fprintf(stderr, "pail-setup install: %v\n%s", err, installUsage)
		return nil, exitUsageC
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	bad := func(format string, a ...interface{}) (*installOptions, int) {
		fmt.Fprintf(stderr, "pail-setup install: "+format+"\n%s", append(a, installUsage)...)
		return nil, exitUsageC
	}
	switch {
	case fs.NArg() != 0:
		return bad("unexpected argument %q", fs.Arg(0))
	case o.config == "":
		return bad("--config is required")
	case strings.TrimSpace(o.issuer) == "":
		return bad("--issuer is required")
	case o.domain < 0 || o.domain > 232:
		return bad("--ros-domain-id must be 0 to 232")
	case o.maxLifetime <= 0:
		return bad("--keyring-max-lifetime-sec must be positive")
	case o.pollSec < 0:
		return bad("--keyring-poll-sec must not be negative")
	}
	for _, name := range []string{"test-after-copy", "test-before-exchange", "fail-at", "agent-port", "test-start-fails", "test-journal"} {
		if set[name] && o.root == "" {
			return bad("unknown option --%s", name)
		}
	}
	if set["root"] && o.root == "" {
		return bad("--root needs a folder; run without --root to install on this system")
	}
	if set["root"] && isRealRoot(o.root) {
		return bad("--root %s is the real root; run without --root to install on this system", o.root)
	}
	if set["fail-at"] && (o.failAt < 1 || o.failAt > len(stageNames)) {
		return bad("unknown option value --fail-at %s", strconv.Itoa(o.failAt))
	}
	if set["agent-port"] && (o.agentPort < 1 || o.agentPort > 65535) {
		return bad("unknown option value --agent-port %d", o.agentPort)
	}
	if set["allow-command-reader"] {
		for _, name := range strings.Split(o.commandReaders, ",") {
			if !enclaveName(strings.TrimSpace(name)) {
				return bad("--allow-command-reader: %q is not an enclave name", name)
			}
		}
	}
	for _, addr := range strings.Split(o.issuer, ",") {
		if strings.TrimSpace(addr) == "" || strings.ContainsAny(addr, " \t\n") {
			return bad("--issuer: %q is not an address", addr)
		}
	}
	if o.ddsProfile != "" && o.ddsProfile != "none" {
		if st, err := os.Stat(o.ddsProfile); err != nil || !st.Mode().IsRegular() {
			return bad("--dds-profile: %s is not a file", o.ddsProfile)
		}
	}
	return o, exitOK
}

// isRealRoot tells whether an installation root names / (also through "..", repeated slashes or links).
func isRealRoot(p string) bool {
	if filepath.Clean(p) == "/" {
		return true
	}
	real, err := filepath.EvalSymlinks(p)
	return err == nil && filepath.Clean(real) == "/"
}
