// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// `pail-setup export-enclaves` and `pail-setup dev`.
//
// export-enclaves: the two PAIL enclaves do not leave; the exported folders and files carry the named owner, folders
// 0750, key.pem 0600; --only exports the named enclaves only.
// dev: the environment files hold what the design says (the packaged loopback DDS profile, as production); an installed production
// configuration is refused; the target pail.target is not enabled.

import (
	"bytes"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const exportTo = "/opt/robot-sros2"

// exportSetup returns a configuration folder with one more enclave than writeConfig's, and an empty root with /opt.
func exportSetup(t *testing.T) (string, string) {
	t.Helper()
	config, root, m := freshPair(t)
	m.writeEnclave(t, "lidar_node", "<id>0</id>")
	if err := os.MkdirAll(filepath.Join(root, "opt"), 0o755); err != nil {
		t.Fatal(err)
	}
	return config, root
}

func export(t *testing.T, root, config string, extra ...string) (int, string) {
	t.Helper()
	args := append([]string{"export-enclaves", "--root", root, "--config", config, "--to", exportTo, "--owner", "robot:robot"}, extra...)
	return runSetup(t, args...)
}

// exported lists the enclave folders under the export.
func exported(t *testing.T, root string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(under(root, exportTo), "enclaves"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names
}

func TestExportEnclavesDefault(t *testing.T) {
	config, root := exportSetup(t)
	before := snapshot(t, config)
	code, out := export(t, root, config)
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if got := strings.Join(exported(t, root), ","); got != "lidar_node,turtlebot3_node" {
		t.Errorf("exported enclaves %q, want lidar_node,turtlebot3_node (never pep_gate or motion_bridge)", got)
	}
	to := under(root, exportTo)
	for _, rel := range []string{"public/ca.cert.pem", "public/identity_ca.cert.pem", "public/permissions_ca.cert.pem",
		"enclaves/governance.p7s", "enclaves/turtlebot3_node/key.pem", "enclaves/turtlebot3_node/cert.pem",
		"enclaves/turtlebot3_node/permissions.p7s", "enclaves/lidar_node/key.pem"} {
		want, err := os.ReadFile(filepath.Join(config, "sros2_keystore", filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(to, filepath.FromSlash(rel)))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s/%s is not the configuration's bytes (%v)", exportTo, rel, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(to, "private")); err == nil {
		t.Errorf("%s/private exists", exportTo)
	}
	// modes and owners: every folder 0750, key.pem 0600, nothing readable by others; every path is given the owner
	err := filepath.Walk(to, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		abs := "/" + filepath.ToSlash(rel)
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			t.Errorf("%s is a link", abs)
		case info.IsDir() && info.Mode().Perm() != 0o750:
			t.Errorf("%s: mode %04o, want 0750", abs, info.Mode().Perm())
		case info.Name() == "key.pem" && info.Mode().Perm() != 0o600:
			t.Errorf("%s: mode %04o, want 0600", abs, info.Mode().Perm())
		case info.Mode().Perm()&0o007 != 0:
			t.Errorf("%s: mode %04o is readable by others", abs, info.Mode().Perm())
		}
		if got := lastChown(out, abs); got != "robot:robot" {
			t.Errorf("%s: owner %q, want robot:robot", abs, got)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if same, diff := sameRows(before, snapshot(t, config)); !same {
		t.Errorf("the configuration folder changed:\n%s", diff)
	}
	if _, err := os.Lstat(filepath.Join(root, "etc")); err == nil {
		t.Errorf("export-enclaves wrote under /etc")
	}
}

func TestExportEnclavesOnly(t *testing.T) {
	config, root := exportSetup(t)
	code, out := export(t, root, config, "--only", "lidar_node")
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if got := strings.Join(exported(t, root), ","); got != "lidar_node" {
		t.Errorf("exported enclaves %q, want lidar_node", got)
	}
}

func TestExportEnclavesRefusals(t *testing.T) {
	cases := []struct {
		name  string
		extra []string
		want  int
		says  string
		setup func(t *testing.T, root string)
	}{
		{"a PAIL enclave named", []string{"--only", "turtlebot3_node,pep_gate"}, exitUsageC, "pep_gate is a PAIL enclave", nil},
		{"the other PAIL enclave named", []string{"--only", "motion_bridge"}, exitUsageC, "motion_bridge is a PAIL enclave", nil},
		{"an enclave that is not in the folder", []string{"--only", "camera_node"}, exitFailure, "camera_node", nil},
		{"the target exists", nil, exitFailure, exportTo + " exists", func(t *testing.T, root string) {
			mustWrite(t, filepath.Join(under(root, exportTo), "keep.txt"), []byte("keep\n"), 0o644)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			config, root := exportSetup(t)
			if c.setup != nil {
				c.setup(t, root)
			}
			before := snapshot(t, root)
			code, out := export(t, root, config, c.extra...)
			if code != c.want {
				t.Errorf("exit %d, want %d\n%s", code, c.want, out)
			}
			if !strings.Contains(out, "pail-setup export-enclaves: ") || !strings.Contains(out, c.says) {
				t.Errorf("the message does not say %q:\n%s", c.says, out)
			}
			if same, diff := sameRows(before, snapshot(t, root)); !same {
				t.Errorf("the root changed:\n%s", diff)
			}
		})
	}
	t.Run("usage", func(t *testing.T) {
		config, root := exportSetup(t)
		for _, args := range [][]string{
			{"export-enclaves", "--root", root, "--config", config, "--to", exportTo},
			{"export-enclaves", "--root", root, "--config", config, "--owner", "robot:robot"},
			{"export-enclaves", "--root", root, "--to", exportTo, "--owner", "robot:robot"},
			{"export-enclaves", "--root", "/", "--config", config, "--to", exportTo, "--owner", "robot:robot"},
		} {
			if code, out := runSetup(t, args...); code != exitUsageC || !strings.Contains(out, "pail-setup export-enclaves: ") {
				t.Errorf("%v: exit %d, want %d and the command's own usage error\n%s", args, code, exitUsageC, out)
			}
		}
		code, help := runSetup(t, "export-enclaves", "-h")
		if code != exitOK || !strings.Contains(help, "usage: pail-setup export-enclaves") || strings.Contains(help, "--root") {
			t.Errorf("export-enclaves -h: exit %d\n%s", code, help)
		}
	})
}

// ---- dev -------------------------------------------------------------------------------------------------------------

// devRoot is an empty root holding the example policy the package installs.
func devRoot(t *testing.T) (string, []byte) {
	t.Helper()
	_, root, _ := freshPair(t)
	policy, err := os.ReadFile(sourceConfig(t, "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, under(root, "/usr/share/pail/examples/policy.yaml"), policy, 0o644)
	return root, policy
}

func TestDevWritesTheDevelopmentProfile(t *testing.T) {
	root, policy := devRoot(t)
	code, out := runSetup(t, "dev", "--root", root)
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	etc := under(root, "/etc/pail")
	if got, err := os.ReadFile(filepath.Join(etc, "policy.yaml")); err != nil || !bytes.Equal(got, policy) {
		t.Errorf("/etc/pail/policy.yaml is not the example policy (%v)", err)
	}
	ros := readEnv(t, filepath.Join(etc, "ros.env"))
	wantROS := map[string]string{"ROS_DOMAIN_ID": "0", "RMW_IMPLEMENTATION": "rmw_fastrtps_cpp",
		"FASTRTPS_DEFAULT_PROFILES_FILE": "/usr/share/pail/fastdds_loopback.xml"}
	if len(ros) != len(wantROS) {
		t.Errorf("ros.env holds %v, want exactly %v", ros, wantROS)
	}
	for k, v := range wantROS {
		if ros[k] != v {
			t.Errorf("ros.env %s=%q, want %q", k, ros[k], v)
		}
	}
	gate := readEnv(t, filepath.Join(etc, "gate.env"))
	for k, v := range map[string]string{"PAIL_PROFILE": "dev", "PAIL_GRPC_TLS": "off", "PAIL_GRPC_INSECURE_ACK": "i-accept-plaintext",
		"PAIL_TOKEN_PROVIDER_MODE": "notoken"} {
		if gate[k] != v {
			t.Errorf("gate.env %s=%q, want %q", k, gate[k], v)
		}
	}
	if bridge := readEnv(t, filepath.Join(etc, "bridge.env")); bridge["PAIL_PROFILE"] != "dev" {
		t.Errorf("bridge.env PAIL_PROFILE=%q, want dev", bridge["PAIL_PROFILE"])
	}
	if _, err := os.Lstat(filepath.Join(etc, "agent.env")); err == nil {
		t.Errorf("dev wrote agent.env; the agent does not run in the development profile")
	}
	// services: the gate and the bridge are started, the target is not enabled, the agent is not started
	var systemctl []string
	for _, m := range rootRecord.FindAllStringSubmatch(out, -1) {
		if m[1] == "systemctl" {
			systemctl = append(systemctl, m[2])
		}
	}
	all := strings.Join(systemctl, "\n")
	if !strings.Contains(all, "pail-gate.service") || !strings.Contains(all, "pail-bridge.service") {
		t.Errorf("the gate and the bridge are not started:\n%s", all)
	}
	for _, bad := range []string{"enable", "pail.target", "pail-robot-agent"} {
		if strings.Contains(all, bad) {
			t.Errorf("systemctl records hold %q:\n%s", bad, all)
		}
	}
	for _, line := range []string{"not for production", "blocks every drive command", "DDS security is off"} {
		if !strings.Contains(out, line) {
			t.Errorf("the output does not say %q:\n%s", line, out)
		}
	}
	if got := lastChown(out, "/etc/pail/gate.env"); got != "root:pail" {
		t.Errorf("/etc/pail/gate.env owner %q, want root:pail", got)
	}
	// no key anywhere
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			if b, _ := os.ReadFile(p); hasPrivateKey(b) {
				t.Errorf("%s holds a private key", p)
			}
		}
		return nil
	})
	// a second run changes no byte
	first := snapshot(t, root)
	if code, out := runSetup(t, "dev", "--root", root); code != exitOK {
		t.Fatalf("second dev: exit %d\n%s", code, out)
	}
	if same, diff := sameRows(first, snapshot(t, root)); !same {
		t.Errorf("the second run changed the root:\n%s", diff)
	}
}

func TestDevRefusesAProductionInstallation(t *testing.T) {
	root, _ := installed(t)
	policy, err := os.ReadFile(sourceConfig(t, "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, under(root, "/usr/share/pail/examples/policy.yaml"), policy, 0o644)
	before := snapshot(t, root)
	code, out := runSetup(t, "dev", "--root", root)
	if code != exitRefuseC {
		t.Errorf("exit %d, want %d\n%s", code, exitRefuseC, out)
	}
	if !strings.Contains(out, "remove --yes") {
		t.Errorf("the refusal does not tell to remove first:\n%s", out)
	}
	if same, diff := sameRows(before, snapshot(t, root)); !same {
		t.Errorf("the root changed:\n%s", diff)
	}
}

func TestDevUsage(t *testing.T) {
	if code, out := runSetup(t, "dev", "--root", "/"); code != exitUsageC || !strings.Contains(out, "pail-setup dev: --root") {
		t.Errorf("dev --root /: exit %d, want %d\n%s", code, exitUsageC, out)
	}
	root, _ := devRoot(t)
	if code, out := runSetup(t, "dev", "--root", root, "extra"); code != exitUsageC || !strings.Contains(out, "pail-setup dev: ") {
		t.Errorf("dev with an argument: exit %d, want %d\n%s", code, exitUsageC, out)
	}
	code, help := runSetup(t, "dev", "-h")
	if code != exitOK || !strings.Contains(help, "usage: pail-setup dev") || strings.Contains(help, "--root") {
		t.Errorf("dev -h: exit %d\n%s", code, help)
	}
}
