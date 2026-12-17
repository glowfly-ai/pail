// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// More cases of `install`: a start that fails after `systemctl start` returned, a first
// installation over the empty /etc/pail that the package creates, links in the keyring place that root writes into,
// the owner of a bundle that is put back, and an installation root that is the real root.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/glowfly/pail/services/internal/crypto"
	"github.com/glowfly/pail/services/internal/deploysec"
)

func countRecords(out, re string) int {
	return len(regexp.MustCompile(`(?m)^pail-setup\[root\]: `+re).FindAllString(out, -1))
}

// lastChown is the owner the last chown record gives abs, or "".
func lastChown(out, abs string) string {
	owner := ""
	for _, rec := range rootRecord.FindAllStringSubmatch(out, -1) {
		if f := strings.Fields(rec[2]); rec[1] == "chown" && len(f) == 2 && f[1] == abs {
			owner = f[0]
		}
	}
	return owner
}

// tmpfilesShape makes what the package pail-robot-agent leaves before the first `install`: an empty /etc/pail and
// /var/lib/pail.
func tmpfilesShape(t *testing.T, root string) {
	t.Helper()
	for _, rel := range []string{"etc/pail", "var/lib/pail"} {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(p, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o750); err != nil {
			t.Fatal(err)
		}
	}
}

// A unit that dies after `systemctl start pail.target` returned is a failed step 8: the old configuration, the old
// bundle and the floor come back and the old services are started again.
func TestReviewStartFailureIsSeen(t *testing.T) {
	config, root, m := freshPair(t)
	preinstall(t, root, testRobot, 5)
	m.writeBundle(t, m.defaultBundle(6))
	before := snapshot(t, root)
	code, out := install(t, root, config, "--test-start-fails", "pail-gate.service")
	if code != exitOther {
		t.Errorf("exit %d, want %d\n%s", code, exitOther, out)
	}
	if same, diff := sameRows(before, snapshot(t, root)); !same {
		t.Errorf("the end state is not the start state:\n%s", diff)
	}
	// the error line itself names the unit (the stop records of step 4 name it in every run)
	if !regexp.MustCompile(`(?m)^pail-setup install: .*not active after the start: .*pail-gate\.service`).MatchString(out) {
		t.Errorf("the unit that did not start is not named in the error:\n%s", out)
	}
	if n := countRecords(out, `systemctl start `); n < 2 {
		t.Errorf("%d start records, want the start of the new configuration and the start of the old one:\n%s", n, out)
	}
	// the new services that the failed start left running are stopped before the old configuration comes back
	if _, after, found := strings.Cut(out, "pail-setup[root]: systemctl start pail.target\n"); !found ||
		!regexp.MustCompile(`(?m)^pail-setup\[root\]: systemctl stop pail-gate\.service$`).MatchString(after) {
		t.Errorf("no stop record after the failed start:\n%s", out)
	}
}

// A first installation over the empty /etc/pail of the package that fails is not an installation that was there:
// nothing is started again, a target this run enabled is disabled again, and no floor is left behind.
func TestReviewFirstInstallFailureOverTheEmptyFolder(t *testing.T) {
	cases := []struct {
		name       string
		args       []string
		startTries int // `systemctl start` records the run may make (the failed start of the new configuration)
	}{
		{"step 6", []string{"--fail-at", "6"}, 0},
		{"step 8", []string{"--fail-at", "8"}, 0},
		{"start fails", []string{"--test-start-fails", "pail-gate.service"}, 1},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			config, root, _ := freshPair(t)
			tmpfilesShape(t, root)
			before := snapshot(t, root)
			code, out := install(t, root, config, c.args...)
			if code != exitOther {
				t.Errorf("exit %d, want %d\n%s", code, exitOther, out)
			}
			if same, diff := sameRows(before, snapshot(t, root)); !same {
				t.Errorf("the end state is not the start state:\n%s", diff)
			}
			if n := countRecords(out, `systemctl start `); n != c.startTries {
				t.Errorf("%d start records, want %d (nothing was installed before):\n%s", n, c.startTries, out)
			}
			if countRecords(out, `systemctl enable `) > 0 && countRecords(out, `systemctl disable .*pail\.target`) == 0 {
				t.Errorf("the run enabled pail.target and did not disable it again:\n%s", out)
			}
		})
	}
}

// root never writes through a link in /var/lib/pail, the keyring place or its files: the install fails, the target of
// the link keeps its bytes and the installation root is as it was.
func TestReviewKeyringPlaceLinks(t *testing.T) {
	cases := []struct {
		name string
		link string // the path that becomes a link to a copy of itself outside the root
	}{
		{"var lib pail", "var/lib/pail"},
		{"keyring folder", "var/lib/pail/keyring"},
		{"bundle", "var/lib/pail/keyring/" + bundleFile},
		{"floor", "var/lib/pail/keyring/" + stateFile},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			config, root, m := freshPair(t)
			preinstall(t, root, testRobot, 5)
			m.writeBundle(t, m.defaultBundle(6))
			at := filepath.Join(root, filepath.FromSlash(c.link))
			victim := filepath.Join(t.TempDir(), "victim")
			if err := os.Rename(at, victim); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(victim, at); err != nil {
				t.Fatal(err)
			}
			victimDir := filepath.Dir(victim)
			beforeRoot, beforeVictim := snapshot(t, root), snapshot(t, victimDir)
			code, out := install(t, root, config, "--no-start")
			if code == 0 {
				t.Errorf("exit 0 with a link at /%s\n%s", c.link, out)
			}
			if same, diff := sameRows(beforeVictim, snapshot(t, victimDir)); !same {
				t.Errorf("the target of the link changed:\n%s", diff)
			}
			if same, diff := sameRows(beforeRoot, snapshot(t, root)); !same {
				t.Errorf("the installation root changed:\n%s", diff)
			}
			// the link is found before anything is stopped
			if n := countRecords(out, `systemctl `); n != 0 {
				t.Errorf("%d systemctl records for an installation that stops at a link:\n%s", n, out)
			}
		})
	}
}

// The bundle that is put back after a failed step keeps the owner the services read it as.
func TestReviewRolledBackBundleOwner(t *testing.T) {
	for _, stage := range []string{"6", "8"} {
		stage := stage
		t.Run("stage "+stage, func(t *testing.T) {
			config, root, m := freshPair(t)
			preinstall(t, root, testRobot, 5)
			m.writeBundle(t, m.defaultBundle(6))
			// the owner the bundle had before the run, as numbers (under --root the chown is recorded, not done)
			fi, err := os.Lstat(filepath.Join(root, "var", "lib", "pail", "keyring", bundleFile))
			if err != nil {
				t.Fatal(err)
			}
			want := ownerOf(t, fi)
			code, out := install(t, root, config, "--fail-at", stage)
			if code != exitOther {
				t.Fatalf("exit %d, want %d\n%s", code, exitOther, out)
			}
			// the last chown of the bundle is the one of the rollback and gives back the owner it had; at stage 8 the
			// chown of step 6 (pail:pail) came first, so a rollback without its own chown leaves that one last
			if got := lastChown(out, "/var/lib/pail/keyring/"+bundleFile); got != want {
				t.Errorf("last owner of the bundle that was put back %q, want the owner it had, %s:\n%s", got, want, out)
			}
		})
	}
}

// The keyring place, the bundle and the floor belong to pail (the agent replaces the bundle; the gate writes the floor).
func TestReviewKeyringOwners(t *testing.T) {
	config, root, _ := freshPair(t)
	code, out := install(t, root, config, "--no-start")
	if code != 0 {
		t.Fatalf("install: exit %d\n%s", code, out)
	}
	for _, abs := range []string{"/var/lib/pail/keyring", "/var/lib/pail/keyring/" + bundleFile, "/var/lib/pail/keyring/" + stateFile} {
		if got := lastChown(out, abs); got != "pail:pail" {
			t.Errorf("%s: owner %q, want pail:pail", abs, got)
		}
	}
}

// An installation root that is the real root is a usage error, not a test run on the real system.
func TestReviewRootIsTheRealRoot(t *testing.T) {
	config, _, _ := freshPair(t)
	for _, r := range []string{"/", "//", "/tmp/.."} {
		code, out := runSetup(t, "install", "--root", r, "--config", config, "--issuer", testIssuer, "--no-start")
		if code != exitUsage {
			t.Errorf("--root %s: exit %d, want %d\n%s", r, code, exitUsage, out)
		}
	}
}

// ---- names, key file contents and links in the operator's folder --------------------------------------------------

type reviewRefusal struct {
	name  string
	id    string
	robot string // the robot folder name the configuration is written for ("" = testRobot)
	setup func(t *testing.T, m *material) []string
}

// reviewNames are paths a refusal must name.
var reviewNames = map[string]string{
	"enclave key is not the key of its certificate": "sros2_keystore/enclaves/motion_bridge/key.pem",
}

func reviewRefusals() []reviewRefusal {
	appendKey := func(rel string) func(*testing.T, *material) []string {
		return func(t *testing.T, m *material) []string {
			b, err := os.ReadFile(m.path(rel))
			if err != nil {
				t.Fatal(err)
			}
			mustWrite(t, m.path(rel), append(b, ecKeyPEM(t, ecKey(t))...), 0o600)
			return nil
		}
	}
	return []reviewRefusal{
		{"robot folder name with a space", "SC-4", "tb3 01", nil},
		{"robot folder name with a line break", "SC-4", "tb3\nPAIL_PROFILE=dev", nil},
		{"class from a file name with a line break", "SC-1", "", func(t *testing.T, m *material) []string {
			if err := os.Rename(m.path("skills."+testClass+".yaml"), m.path("skills.x\nPAIL_PROFILE=dev.yaml")); err != nil {
				t.Fatal(err)
			}
			return nil
		}},
		{"--robot-class with a space", "SC-1", "", func(t *testing.T, m *material) []string {
			if err := os.Rename(m.path("skills."+testClass+".yaml"), m.path("skills.a b.yaml")); err != nil {
				t.Fatal(err)
			}
			return []string{"--robot-class", "a b"}
		}},
		{"operator folder holds gate.env", "SC-2", "", func(t *testing.T, m *material) []string {
			mustWrite(t, m.path("gate.env"), []byte("PAIL_PROFILE=dev\n"), 0o644)
			return nil
		}},
		{"operator folder holds dds_profile.xml", "SC-2", "", func(t *testing.T, m *material) []string {
			mustWrite(t, m.path("dds_profile.xml"), []byte("<profiles/>\n"), 0o644)
			return nil
		}},
		{"client key with a second key block", "SC-2", "", appendKey("grpc_certs/" + testRobot + "/client.key")},
		{"enclave key with a second key block", "SC-2", "", appendKey("sros2_keystore/enclaves/pep_gate/key.pem")},
		{"enclave key is not the key of its certificate", "SC-5", "", func(t *testing.T, m *material) []string {
			mustWrite(t, m.path("sros2_keystore/enclaves/motion_bridge/key.pem"), pkcs8PEM(t, ecKey(t)), 0o600)
			return nil
		}},
		{"agent key file with another field", "SC-8", "", func(t *testing.T, m *material) []string {
			b, err := os.ReadFile(m.path("keys/agent_ed25519.json"))
			if err != nil {
				t.Fatal(err)
			}
			extra := strings.Replace(string(b), "{", "{\n  \"issuer_private_key_base64\": \"AAAA\",", 1)
			mustWrite(t, m.path("keys/agent_ed25519.json"), []byte(extra), 0o600)
			return nil
		}},
		{"link loop", "SC-2", "", func(t *testing.T, m *material) []string {
			if err := os.Symlink(".", m.path("loop")); err != nil {
				t.Fatal(err)
			}
			return nil
		}},
	}
}

func TestReviewRefusals(t *testing.T) {
	for _, c := range reviewRefusals() {
		c := c
		t.Run(c.name, func(t *testing.T) {
			base := t.TempDir()
			config, root := filepath.Join(base, "config"), filepath.Join(base, "root")
			robot := c.robot
			if robot == "" {
				robot = testRobot
			}
			m := writeConfig(t, config, robot)
			if err := os.Mkdir(root, 0o755); err != nil {
				t.Fatal(err)
			}
			var extra []string
			if c.setup != nil {
				extra = c.setup(t, m)
			}
			before := snapshot(t, root)
			start := time.Now()
			code, out := install(t, root, config, append(extra, "--no-start")...)
			if took := time.Since(start); took > 20*time.Second {
				t.Errorf("the refusal took %v", took)
			}
			if code != exitRefused {
				t.Errorf("exit %d, want %d\n%s", code, exitRefused, out)
			}
			if !regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(refusedPrefix+c.id) + `\b`).MatchString(out) {
				t.Errorf("no line starting with %q:\n%s", refusedPrefix+c.id, out)
			}
			if same, diff := sameRows(before, snapshot(t, root)); !same {
				t.Errorf("the refusal changed the installation root:\n%s", diff)
			}
			if p := reviewNames[c.name]; p != "" && !strings.Contains(out, p) {
				t.Errorf("the refusal does not name %s:\n%s", p, out)
			}
		})
	}
}

// A chain of links that ends inside the folder is still accepted.
func TestReviewAcceptsALinkChainInsideTheTree(t *testing.T) {
	config, root, _ := freshPair(t)
	if err := os.Symlink("policy.yaml", filepath.Join(config, "b.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("b.yaml", filepath.Join(config, "a.yaml")); err != nil {
		t.Fatal(err)
	}
	if code, out := install(t, root, config, "--no-start"); code != 0 {
		t.Fatalf("install with a chain of links inside the tree: exit %d, want 0\n%s", code, out)
	}
}

// ---- SC-13 reads only the grants of the enclave itself --------------------------------------------------------------

// permissionsP7SGrants is permissionsP7S with several grants, each {subject CN, domains}.
func permissionsP7SGrants(grants ...[2]string) []byte {
	var body strings.Builder
	for _, g := range grants {
		body.WriteString(`    <grant name="` + g[0] + `">
      <subject_name>CN=` + g[0] + `</subject_name>
      <validity><not_before>2026-01-01T00:00:00</not_before><not_after>2036-01-01T00:00:00</not_after></validity>
      <allow_rule>
        <domains>` + g[1] + `</domains>
        <publish><topics><topic>rt/*</topic></topics></publish>
      </allow_rule>
      <default>DENY</default>
    </grant>
`)
	}
	xml := `<?xml version="1.0" encoding="UTF-8"?>
<dds xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <permissions>
` + body.String() + `  </permissions>
</dds>
`
	return []byte("MIME-Version: 1.0\r\nContent-Type: multipart/signed; protocol=\"application/x-pkcs7-signature\"; micalg=\"sha-256\"; boundary=\"----PAILTEST\"\r\n\r\n" +
		"This is an S/MIME signed message\r\n\r\n------PAILTEST\r\nContent-Type: text/plain\r\n\r\n" + xml +
		"\r\n------PAILTEST\r\nContent-Type: application/x-pkcs7-signature; name=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\n\r\nTk9UIEEgU0lHTkFUVVJF\r\n\r\n------PAILTEST--\r\n")
}

func TestReviewSC13ReadsTheEnclavesOwnGrant(t *testing.T) {
	cases := []struct {
		name   string
		grants [][2]string
		want   int
	}{
		{"another subject allows the domain", [][2]string{{"/pep_gate", "<id>7</id>"}, {"/other_node", "<id>0</id>"}}, exitRefused},
		{"no grant for the enclave", [][2]string{{"/other_node", "<id>0</id>"}}, exitRefused},
		{"the enclave's own grant among others", [][2]string{{"/other_node", "<id>7</id>"}, {"/pep_gate", "<id>0</id>"}}, 0},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			config, root, m := freshPair(t)
			mustWrite(t, m.path("sros2_keystore/enclaves/pep_gate/permissions.p7s"), permissionsP7SGrants(c.grants...), 0o644)
			before := snapshot(t, root)
			code, out := install(t, root, config, "--no-start")
			if code != c.want {
				t.Fatalf("exit %d, want %d\n%s", code, c.want, out)
			}
			if c.want == exitRefused {
				if !regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(refusedPrefix+"SC-13") + `\b`).MatchString(out) {
					t.Errorf("no SC-13 line:\n%s", out)
				}
				if same, diff := sameRows(before, snapshot(t, root)); !same {
					t.Errorf("the refusal changed the installation root:\n%s", diff)
				}
			}
		})
	}
}

// ---- more cases: another committed key, a certificate in the wrong place, --dds-profile -----------------------------

// The public key of dev-key-2 of the integration keyrings in the source repository (deploysec's list of committed keys).
const committedDev2PubB64 = "oJql9HpnWYAv+VX43C0qFKXJnSO+l/hkEn/5ODRVpPA="

func TestReviewMoreRefusals(t *testing.T) {
	if _, known := deploysec.LookupDevKey(deploysec.Ed25519Fingerprint(mustB64(t, committedDev2PubB64))); !known {
		t.Fatal("precondition: dev-key-2 is not in deploysec's list of committed keys")
	}
	cases := []struct {
		name, id string
		setup    func(t *testing.T, m *material)
	}{
		{"SC-10 another committed key as the burst key", "SC-10", func(t *testing.T, m *material) {
			s := m.defaultBundle(5)
			s.keys = append(s.keys, crypto.KeyringEntry{KeyID: "dev-key-2", PublicKeyB64: committedDev2PubB64, Role: "burst"})
			m.writeBundle(t, s)
		}},
		{"SC-5 the server certificate in the client place", "SC-5", func(t *testing.T, m *material) {
			for _, ext := range []string{".crt", ".key"} {
				b, err := os.ReadFile(m.path("grpc_certs/" + testRobot + "/server" + ext))
				if err != nil {
					t.Fatal(err)
				}
				mustWrite(t, m.path("grpc_certs/"+testRobot+"/client"+ext), b, map[string]os.FileMode{".crt": 0o644, ".key": 0o600}[ext])
			}
		}},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			config, root, m := freshPair(t)
			c.setup(t, m)
			before := snapshot(t, root)
			code, out := install(t, root, config, "--no-start")
			if code != exitRefused || !regexp.MustCompile(`(?m)^`+regexp.QuoteMeta(refusedPrefix+c.id)+`\b`).MatchString(out) {
				t.Errorf("exit %d, want %d and a %s line:\n%s", code, exitRefused, c.id, out)
			}
			if same, diff := sameRows(before, snapshot(t, root)); !same {
				t.Errorf("the refusal changed the installation root:\n%s", diff)
			}
		})
	}
}

func TestReviewDDSProfile(t *testing.T) {
	t.Run("none", func(t *testing.T) {
		config, root, _ := freshPair(t)
		if code, out := install(t, root, config, "--no-start", "--dds-profile", "none"); code != 0 {
			t.Fatalf("exit %d\n%s", code, out)
		}
		ros := readEnv(t, filepath.Join(root, "etc", "pail", "ros.env"))
		if v, ok := ros["FASTRTPS_DEFAULT_PROFILES_FILE"]; ok {
			t.Errorf("--dds-profile none, yet FASTRTPS_DEFAULT_PROFILES_FILE=%s", v)
		}
		if _, err := os.Lstat(filepath.Join(root, "etc", "pail", "dds_profile.xml")); err == nil {
			t.Error("--dds-profile none, yet /etc/pail/dds_profile.xml exists")
		}
	})
	t.Run("a file", func(t *testing.T) {
		config, root, _ := freshPair(t)
		profile := filepath.Join(t.TempDir(), "my_profile.xml")
		body := []byte("<profiles><transport_descriptors/></profiles>\n")
		mustWrite(t, profile, body, 0o644)
		if code, out := install(t, root, config, "--no-start", "--dds-profile", profile); code != 0 {
			t.Fatalf("exit %d\n%s", code, out)
		}
		ros := readEnv(t, filepath.Join(root, "etc", "pail", "ros.env"))
		if ros["FASTRTPS_DEFAULT_PROFILES_FILE"] != "/etc/pail/dds_profile.xml" {
			t.Errorf("FASTRTPS_DEFAULT_PROFILES_FILE=%q, want /etc/pail/dds_profile.xml", ros["FASTRTPS_DEFAULT_PROFILES_FILE"])
		}
		if got, err := os.ReadFile(filepath.Join(root, "etc", "pail", "dds_profile.xml")); err != nil || string(got) != string(body) {
			t.Errorf("/etc/pail/dds_profile.xml is not the given profile (%v)", err)
		}
	})
	t.Run("default", func(t *testing.T) {
		config, root, _ := freshPair(t)
		if code, out := install(t, root, config, "--no-start"); code != 0 {
			t.Fatalf("exit %d\n%s", code, out)
		}
		ros := readEnv(t, filepath.Join(root, "etc", "pail", "ros.env"))
		if ros["FASTRTPS_DEFAULT_PROFILES_FILE"] != "/usr/share/pail/fastdds_loopback.xml" {
			t.Errorf("FASTRTPS_DEFAULT_PROFILES_FILE=%q, want the loopback profile of the package", ros["FASTRTPS_DEFAULT_PROFILES_FILE"])
		}
	})
}

// TestMain removes the folder builtSetup made for the command once all tests have run.
func TestMain(m *testing.M) {
	code := m.Run()
	if setupBinary != "" {
		os.RemoveAll(filepath.Dir(setupBinary))
	}
	os.Exit(code)
}
