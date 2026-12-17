// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// `pail-setup install` under the hidden test option --root.
//
// With --root DIR the command looks for /etc/pail, /var/lib/pail and /usr/share/pail under DIR, does not touch any
// service, and prints what it would have done instead, one line each:
//
//	pail-setup[root]: chown <user>:<group> <absolute path as installed>
//	pail-setup[root]: systemctl <arguments>
//
// The tests build the command once and run it as a separate process on configuration folders they write themselves:
// one correct folder in the shape the operator tool writes (issuer_host.sh robot-config), and folders that each differ
// from it in exactly one way. A refusal must end with exit code 78, print "PAIL SETUP REFUSED: SC-<n>", and leave the
// installation root exactly as it was (the list of paths, their modes and their bytes).

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/glowfly/pail/services/internal/crypto"
	"github.com/glowfly/pail/services/internal/deploysec"
	"github.com/glowfly/pail/services/internal/testlayout"
)

const (
	refusedPrefix = "PAIL SETUP REFUSED: "
	exitRefused   = 78
	exitUsage     = 64
	exitOther     = 1
	testRobot     = "tb3-01"
	testClass     = "diff_drive_amr"
	testIssuer    = "127.0.0.1:50052"
	// The public key of dev-key-1 of the integration keyrings in the source repository (deploysec's list of committed keys).
	committedDev1PubB64 = "0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc="
)

var rootRecord = regexp.MustCompile(`(?m)^pail-setup\[root\]: (chown|systemctl) (.*)$`)

// ---- the command as a process ----------------------------------------------------------------------------------------

var (
	setupBuildOnce sync.Once
	setupBinary    string
	setupBuildErr  error
)

func builtSetup(t *testing.T) string {
	t.Helper()
	setupBuildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "pail-setup-bin-")
		if err != nil {
			setupBuildErr = err
			return
		}
		setupBinary = filepath.Join(dir, "pail-setup")
		out, err := exec.Command("go", "build", "-o", setupBinary, ".").CombinedOutput()
		if err != nil {
			setupBuildErr = fmt.Errorf("go build: %v\n%s", err, out)
		}
	})
	if setupBuildErr != nil {
		t.Fatal(setupBuildErr)
	}
	return setupBinary
}

func runSetup(t *testing.T, args ...string) (int, string) {
	t.Helper()
	cmd := exec.Command(builtSetup(t), args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("run pail-setup: %v", err)
		}
		code = exit.ExitCode()
	}
	return code, string(out)
}

func install(t *testing.T, root, config string, extra ...string) (int, string) {
	t.Helper()
	args := append([]string{"install", "--root", root, "--config", config, "--issuer", testIssuer}, extra...)
	return runSetup(t, args...)
}

// snapshot lists every path under dir with its type, permission bits and content hash (or link target).
func snapshot(t *testing.T, dir string) []string {
	t.Helper()
	var rows []string
	err := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		mode := info.Mode()
		switch {
		case mode&os.ModeSymlink != 0:
			target, _ := os.Readlink(p)
			rows = append(rows, fmt.Sprintf("%s link %s", rel, target))
		case info.IsDir():
			rows = append(rows, fmt.Sprintf("%s dir %04o", rel, mode.Perm()))
		case mode.IsRegular():
			b, er := os.ReadFile(p)
			if er != nil {
				return er
			}
			sum := sha256.Sum256(b)
			rows = append(rows, fmt.Sprintf("%s file %04o %s", rel, mode.Perm(), hex.EncodeToString(sum[:])))
		default:
			rows = append(rows, fmt.Sprintf("%s special %v", rel, mode.Type()))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(rows)
	return rows
}

func sameRows(a, b []string) (bool, string) {
	if strings.Join(a, "\n") == strings.Join(b, "\n") {
		return true, ""
	}
	in := map[string]bool{}
	for _, r := range a {
		in[r] = true
	}
	var diff []string
	for _, r := range b {
		if !in[r] {
			diff = append(diff, "+ "+r)
		}
		delete(in, r)
	}
	for r := range in {
		diff = append(diff, "- "+r)
	}
	sort.Strings(diff)
	return false, strings.Join(diff, "\n")
}

// ---- the configuration folder -----------------------------------------------------------------------------------------

// material keeps what a test needs to write a variant of the folder: the CA, the root key and the agent key.
type material struct {
	dir       string
	robot     string
	now       time.Time
	caKey     *ecdsa.PrivateKey
	caCert    *x509.Certificate
	rootPub   ed25519.PublicKey
	rootPriv  ed25519.PrivateKey
	agentPub  ed25519.PublicKey
	issuerPub ed25519.PublicKey
	serial    int64
}

func sourceConfig(t *testing.T, name string) string {
	// the source checkout and the public snapshot place config/ differently relative to this package
	return testlayout.Path(t, "config/"+name)
}

func mustWrite(t *testing.T, path string, b []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil { // the umask of the host must not decide the mode
		t.Fatal(err)
	}
}

func (m *material) path(rel string) string { return filepath.Join(m.dir, filepath.FromSlash(rel)) }

func ecKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func ecKeyPEM(t *testing.T, k *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

func pkcs8PEM(t *testing.T, k any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

type leafSpec struct {
	cn        string
	server    bool
	ips       []net.IP
	dns       []string
	notBefore time.Time
	notAfter  time.Time
}

// leaf returns a certificate signed by the CA, its DER, and the key.
func (m *material) leaf(t *testing.T, s leafSpec) ([]byte, []byte, *ecdsa.PrivateKey) {
	t.Helper()
	k := ecKey(t)
	m.serial++
	usage := x509.ExtKeyUsageClientAuth
	if s.server {
		usage = x509.ExtKeyUsageServerAuth
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(m.serial), Subject: pkix.Name{CommonName: s.cn}, NotBefore: s.notBefore, NotAfter: s.notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, IPAddresses: s.ips, DNSNames: s.dns, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, m.caCert, &k.PublicKey, m.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), der, k
}

func (m *material) writeClient(t *testing.T, notAfter time.Time) {
	t.Helper()
	certPEM, der, k := m.leaf(t, leafSpec{cn: m.robot, notBefore: m.now.Add(-time.Hour), notAfter: notAfter})
	mustWrite(t, m.path("grpc_certs/"+m.robot+"/client.crt"), certPEM, 0o644)
	mustWrite(t, m.path("grpc_certs/"+m.robot+"/client.key"), ecKeyPEM(t, k), 0o600)
	sum := sha256.Sum256(der)
	m.writeRegistry(t, hex.EncodeToString(sum[:]))
}

func (m *material) writeServer(t *testing.T, ips []net.IP) {
	t.Helper()
	certPEM, _, k := m.leaf(t, leafSpec{cn: m.robot + "-agent", server: true, ips: ips, dns: []string{"localhost"},
		notBefore: m.now.Add(-time.Hour), notAfter: m.now.Add(30 * 24 * time.Hour)})
	mustWrite(t, m.path("grpc_certs/"+m.robot+"/server.crt"), certPEM, 0o644)
	mustWrite(t, m.path("grpc_certs/"+m.robot+"/server.key"), ecKeyPEM(t, k), 0o600)
}

func (m *material) writeRegistry(t *testing.T, fingerprint string) {
	t.Helper()
	reg := fmt.Sprintf("version: 1\nrobots:\n  - robot_id: %s\n    role: robot\n    fingerprints: [\"%s\"]\n", m.robot, fingerprint)
	mustWrite(t, m.path("robot_registry.yaml"), []byte(reg), 0o644)
}

type bundleSpec struct {
	version  uint64
	issued   time.Time
	expires  time.Time
	keys     []crypto.KeyringEntry
	signedBy ed25519.PrivateKey
}

func (m *material) defaultBundle(version uint64) bundleSpec {
	return bundleSpec{version: version, issued: m.now.Add(-time.Hour), expires: m.now.Add(7 * time.Hour), keys: []crypto.KeyringEntry{
		{KeyID: "issuer-key-1", PublicKeyB64: base64.StdEncoding.EncodeToString(m.issuerPub), Role: "issuer"},
		{KeyID: "agent-key-1", PublicKeyB64: base64.StdEncoding.EncodeToString(m.agentPub), Role: "burst"},
	}}
}

func (m *material) writeBundle(t *testing.T, s bundleSpec) {
	t.Helper()
	payload, err := json.Marshal(crypto.BundlePayload{BundleVersion: s.version, IssuedAtUnix: s.issued.Unix(), ExpiresAtUnix: s.expires.Unix(), Keys: s.keys})
	if err != nil {
		t.Fatal(err)
	}
	signer := s.signedBy
	if signer == nil {
		signer = m.rootPriv
	}
	b, err := crypto.BuildBundle(signer, "root-1", payload)
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, m.path("keys/keyring_bundle.json"), b, 0o644)
}

// permissionsP7S is a permissions document in the S/MIME form ROS 2 security tools write: the XML in clear text inside
// a multipart/signed message. The signature part is not a real signature; the domain range is what SC-13 reads.
func permissionsP7S(enclave, domains string) []byte {
	xml := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<dds xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <permissions>
    <grant name="/%s">
      <subject_name>CN=/%s</subject_name>
      <validity><not_before>2026-01-01T00:00:00</not_before><not_after>2036-01-01T00:00:00</not_after></validity>
      <allow_rule>
        <domains>%s</domains>
        <publish><topics><topic>rt/*</topic></topics></publish>
      </allow_rule>
      <default>DENY</default>
    </grant>
  </permissions>
</dds>
`, enclave, enclave, domains)
	return []byte("MIME-Version: 1.0\r\nContent-Type: multipart/signed; protocol=\"application/x-pkcs7-signature\"; micalg=\"sha-256\"; boundary=\"----PAILTEST\"\r\n\r\n" +
		"This is an S/MIME signed message\r\n\r\n------PAILTEST\r\nContent-Type: text/plain\r\n\r\n" + xml +
		"\r\n------PAILTEST\r\nContent-Type: application/x-pkcs7-signature; name=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\n\r\nTk9UIEEgU0lHTkFUVVJF\r\n\r\n------PAILTEST--\r\n")
}

func (m *material) writeEnclave(t *testing.T, name, domains string) {
	t.Helper()
	base := "sros2_keystore/enclaves/" + name + "/"
	certPEM, _, k := m.leaf(t, leafSpec{cn: "/" + name, notBefore: m.now.Add(-time.Hour), notAfter: m.now.Add(365 * 24 * time.Hour)})
	mustWrite(t, m.path(base+"key.pem"), pkcs8PEM(t, k), 0o600)
	mustWrite(t, m.path(base+"cert.pem"), certPEM, 0o644)
	mustWrite(t, m.path(base+"permissions.p7s"), permissionsP7S(name, domains), 0o644)
	mustWrite(t, m.path(base+"permissions.xml"), []byte("<dds/>\n"), 0o644)
	mustWrite(t, m.path(base+"governance.p7s"), []byte("governance\n"), 0o644)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.caCert.Raw})
	mustWrite(t, m.path(base+"identity_ca.cert.pem"), ca, 0o644)
	mustWrite(t, m.path(base+"permissions_ca.cert.pem"), ca, 0o644)
}

// writeConfig writes one correct configuration folder for robot into dir.
func writeConfig(t *testing.T, dir, robot string) *material {
	t.Helper()
	m := &material{dir: dir, robot: robot, now: time.Now().UTC()}
	m.caKey = ecKey(t)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test robot CA"}, NotBefore: m.now.Add(-time.Hour),
		NotAfter: m.now.Add(365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &m.caKey.PublicKey, m.caKey)
	if err != nil {
		t.Fatal(err)
	}
	if m.caCert, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	m.serial = 1
	if m.rootPub, m.rootPriv, err = ed25519.GenerateKey(rand.Reader); err != nil {
		t.Fatal(err)
	}
	if m.issuerPub, _, err = ed25519.GenerateKey(rand.Reader); err != nil {
		t.Fatal(err)
	}
	agentPub, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m.agentPub = agentPub
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"policy.yaml", "skills." + testClass + ".yaml"} {
		b, err := os.ReadFile(sourceConfig(t, name))
		if err != nil {
			t.Fatal(err)
		}
		mustWrite(t, m.path(name), b, 0o644)
	}
	mustWrite(t, m.path("sros2_policy.xml"), []byte("<policy version=\"0.2.0\"/>\n"), 0o644)
	mustWrite(t, m.path("grpc_certs/ca.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	m.writeClient(t, m.now.Add(30*24*time.Hour))
	m.writeServer(t, []net.IP{net.ParseIP("127.0.0.1")})
	mustWrite(t, m.path("keys/root_pub.b64"), []byte(base64.StdEncoding.EncodeToString(m.rootPub)+"\n"), 0o644)
	agent, err := json.MarshalIndent(crypto.KeyFileJSON{KeyID: "agent-key-1", PrivKeyB64: base64.StdEncoding.EncodeToString(agentPriv),
		PublicKeyB64: base64.StdEncoding.EncodeToString(agentPub)}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, m.path("keys/agent_ed25519.json"), append(agent, '\n'), 0o600)
	m.writeBundle(t, m.defaultBundle(5))
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	mustWrite(t, m.path("sros2_keystore/public/ca.cert.pem"), ca, 0o644)
	mustWrite(t, m.path("sros2_keystore/public/identity_ca.cert.pem"), ca, 0o644)
	mustWrite(t, m.path("sros2_keystore/public/permissions_ca.cert.pem"), ca, 0o644)
	mustWrite(t, m.path("sros2_keystore/enclaves/governance.p7s"), []byte("governance\n"), 0o644)
	mustWrite(t, m.path("sros2_keystore/enclaves/governance.xml"), []byte("<dds/>\n"), 0o644)
	for _, enclave := range []string{"pep_gate", "motion_bridge", "turtlebot3_node"} {
		m.writeEnclave(t, enclave, "<id>0</id>")
	}
	return m
}

// TestContractConfigFolder writes one correct configuration folder to $PAIL_SETUP_CONFIG_OUT for the contract test
// of the packaging, which runs `pail-setup install --root` on it itself.
func TestContractConfigFolder(t *testing.T) {
	out := os.Getenv("PAIL_SETUP_CONFIG_OUT")
	if out == "" {
		t.Skip("PAIL_SETUP_CONFIG_OUT is not set")
	}
	writeConfig(t, out, testRobot)
}

func freshPair(t *testing.T) (string, string, *material) {
	t.Helper()
	base := t.TempDir()
	config, root := filepath.Join(base, "config"), filepath.Join(base, "root")
	m := writeConfig(t, config, testRobot)
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o755); err != nil { // not the umask of the host
		t.Fatal(err)
	}
	return config, root, m
}

func readEnv(t *testing.T, path string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("%s: a line that is not NAME=value: %q", path, line)
		}
		env[k] = v
	}
	return env
}

func under(root, abs string) string {
	return filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(abs, "/")))
}

func floorVersion(t *testing.T, path string) uint64 {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		LastVersion uint64 `json:"last_version"`
	}
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatalf("floor %s: %v", path, err)
	}
	return st.LastVersion
}

func hasPrivateKey(b []byte) bool {
	return strings.Contains(string(b), "PRIVATE KEY") || strings.Contains(string(b), "ed25519_private_key_base64")
}

// ---- a correct installation -------------------------------------------------------------------------------------------

func TestInstallCorrect(t *testing.T) {
	config, root, _ := freshPair(t)
	code, out := install(t, root, config, "--no-start")
	if code != 0 {
		t.Fatalf("install: exit %d, want 0\n%s", code, out)
	}
	etc := filepath.Join(root, "etc", "pail")

	// the places of the configuration (SC-1)
	for _, rel := range []string{"policy.yaml", "skills." + testClass + ".yaml", "robot_registry.yaml", "keys/root_pub.b64", "keys/agent_ed25519.json",
		"grpc_certs/ca.crt", "grpc_certs/" + testRobot + "/client.crt", "grpc_certs/" + testRobot + "/client.key", "grpc_certs/" + testRobot + "/server.crt",
		"grpc_certs/" + testRobot + "/server.key", "sros2_keystore/public", "sros2_keystore/enclaves/governance.p7s",
		"sros2_keystore/enclaves/pep_gate/key.pem", "sros2_keystore/enclaves/motion_bridge/key.pem",
		"ros.env", "gate.env", "bridge.env", "agent.env"} {
		if _, err := os.Stat(filepath.Join(etc, filepath.FromSlash(rel))); err != nil {
			t.Errorf("/etc/pail/%s: %v", rel, err)
		}
	}
	for _, rel := range []string{"etc/pail.staging", "etc/pail/sros2_keystore/enclaves/turtlebot3_node", "etc/pail/sros2_keystore/private"} {
		if _, err := os.Lstat(filepath.Join(root, filepath.FromSlash(rel))); err == nil {
			t.Errorf("/%s exists after the install", rel)
		}
	}
	// the other enclave is not placed, and its name is told (6.3 step 2)
	if !strings.Contains(out, "turtlebot3_node") {
		t.Errorf("the enclave that was not placed is not named in the output:\n%s", out)
	}

	// the bundle and the floor (6.3 step 6)
	gate := readEnv(t, filepath.Join(etc, "gate.env"))
	agent := readEnv(t, filepath.Join(etc, "agent.env"))
	want, _ := os.ReadFile(filepath.Join(config, "keys", "keyring_bundle.json"))
	got, err := os.ReadFile(under(root, gate["PAIL_KEYRING_BUNDLE"]))
	if err != nil || string(got) != string(want) {
		t.Errorf("the bundle at %s is not the bundle of the configuration (%v)", gate["PAIL_KEYRING_BUNDLE"], err)
	}
	if gate["PAIL_KEYRING_STATE"] == "" || gate["PAIL_KEYRING_STATE"] != agent["PAIL_KEYRING_STATE"] {
		t.Errorf("PAIL_KEYRING_STATE: gate %q, agent %q", gate["PAIL_KEYRING_STATE"], agent["PAIL_KEYRING_STATE"])
	} else if v := floorVersion(t, under(root, gate["PAIL_KEYRING_STATE"])); v != 5 {
		t.Errorf("floor version %d, want 5 (the version of the installed bundle)", v)
	}
	// the bridge reads the same floor before its participant exists: one value, the gate's
	if bridge := readEnv(t, filepath.Join(etc, "bridge.env")); bridge["PAIL_KEYRING_STATE"] != gate["PAIL_KEYRING_STATE"] {
		t.Errorf("PAIL_KEYRING_STATE: bridge %q, gate %q", bridge["PAIL_KEYRING_STATE"], gate["PAIL_KEYRING_STATE"])
	}
	for k, v := range map[string]string{"PAIL_ROBOT_ID": testRobot, "PAIL_ROBOT_CLASS": testClass} {
		if gate[k] != v {
			t.Errorf("gate.env %s=%q, want %q", k, gate[k], v)
		}
	}
	if agent["PAIL_CLOUD_ADDR"] != testIssuer || agent["PAIL_NORTHBOUND_ADDR"] != "127.0.0.1" {
		t.Errorf("agent.env PAIL_CLOUD_ADDR=%q PAIL_NORTHBOUND_ADDR=%q", agent["PAIL_CLOUD_ADDR"], agent["PAIL_NORTHBOUND_ADDR"])
	}
	if ros := readEnv(t, filepath.Join(etc, "ros.env")); ros["ROS_DOMAIN_ID"] != "0" {
		t.Errorf("ros.env ROS_DOMAIN_ID=%q, want the default 0", ros["ROS_DOMAIN_ID"])
	}

	// modes and the owners the command would set (6.3 step 1; the environment files after the fixture deb_env_keys.txt)
	secret := map[string]bool{"grpc_certs/" + testRobot + "/client.key": true, "grpc_certs/" + testRobot + "/server.key": true, "keys/agent_ed25519.json": true,
		"sros2_keystore/enclaves/pep_gate/key.pem": true, "sros2_keystore/enclaves/motion_bridge/key.pem": true}
	owners := map[string]string{}
	for _, rec := range rootRecord.FindAllStringSubmatch(out, -1) {
		if rec[1] == "chown" {
			if f := strings.Fields(rec[2]); len(f) == 2 {
				owners[f[1]] = f[0]
			}
		}
	}
	err = filepath.Walk(etc, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(etc, p)
		rel = filepath.ToSlash(rel)
		abs := "/etc/pail"
		if rel != "." {
			abs += "/" + rel
		}
		wantMode, wantOwner := os.FileMode(0o640), "root:pail"
		switch {
		case info.IsDir():
			wantMode = 0o750
		case secret[rel]:
			wantMode, wantOwner = 0o600, "pail:pail"
		case rel == "ros.env":
			wantMode = 0o644
		}
		if info.Mode()&os.ModeSymlink != 0 || (!info.IsDir() && !info.Mode().IsRegular()) {
			t.Errorf("%s: not a plain file or directory (%v)", abs, info.Mode())
		}
		if info.Mode().Perm() != wantMode {
			t.Errorf("%s: mode %04o, want %04o", abs, info.Mode().Perm(), wantMode)
		}
		if owners[abs] != wantOwner {
			t.Errorf("%s: owner %q, want %q", abs, owners[abs], wantOwner)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// no new private key anywhere: every file that holds one is a byte copy of an expected key of the configuration
	expected := map[string]bool{}
	for rel := range secret {
		b, _ := os.ReadFile(filepath.Join(config, filepath.FromSlash(rel)))
		expected[string(b)] = true
	}
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			if b, er := os.ReadFile(p); er == nil && hasPrivateKey(b) && !expected[string(b)] {
				t.Errorf("%s holds a private key that is not one of the configuration", p)
			}
		}
		return nil
	})

	// --no-start: nothing is enabled or started
	for _, rec := range rootRecord.FindAllStringSubmatch(out, -1) {
		if rec[1] == "systemctl" && (strings.HasPrefix(rec[2], "enable") || strings.HasPrefix(rec[2], "start")) {
			t.Errorf("--no-start, yet: systemctl %s", rec[2])
		}
	}

	// a second run changes no byte
	before := snapshot(t, root)
	if code, out := install(t, root, config, "--no-start"); code != 0 {
		t.Fatalf("second install: exit %d\n%s", code, out)
	}
	if same, diff := sameRows(before, snapshot(t, root)); !same {
		t.Errorf("the second install changed the tree:\n%s", diff)
	}
}

// Without --no-start the command enables the target and starts the services (recorded under --root).
func TestInstallStartsTheTarget(t *testing.T) {
	config, root, _ := freshPair(t)
	code, out := install(t, root, config)
	if code != 0 {
		t.Fatalf("install: exit %d\n%s", code, out)
	}
	if !regexp.MustCompile(`(?m)^pail-setup\[root\]: systemctl enable .*pail\.target`).MatchString(out) {
		t.Errorf("no record of enabling pail.target:\n%s", out)
	}
}

// A link that points inside the tree is accepted (6.2).
func TestInstallAcceptsALinkInsideTheTree(t *testing.T) {
	config, root, _ := freshPair(t)
	if err := os.Symlink("policy.yaml", filepath.Join(config, "policy.link.yaml")); err != nil {
		t.Fatal(err)
	}
	if code, out := install(t, root, config, "--no-start"); code != 0 {
		t.Fatalf("install with a link inside the tree: exit %d, want 0\n%s", code, out)
	}
}

// ---- refusals ---------------------------------------------------------------------------------------------------------

type refusal struct {
	name   string
	id     string // "" = any check id (links and special files)
	mutate func(t *testing.T, m *material, root string) []string
}

func preinstall(t *testing.T, root, robot string, version uint64) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "first")
	m := writeConfig(t, dir, robot)
	m.writeBundle(t, m.defaultBundle(version))
	if code, out := install(t, root, dir, "--no-start"); code != 0 {
		t.Fatalf("preinstall: exit %d\n%s", code, out)
	}
}

func refusals() []refusal {
	rm := func(rel string) func(*testing.T, *material, string) []string {
		return func(t *testing.T, m *material, _ string) []string {
			if err := os.RemoveAll(m.path(rel)); err != nil {
				t.Fatal(err)
			}
			return nil
		}
	}
	add := func(rel, body string) func(*testing.T, *material, string) []string {
		return func(t *testing.T, m *material, _ string) []string {
			mustWrite(t, m.path(rel), []byte(body), 0o600)
			return nil
		}
	}
	return []refusal{
		{"SC-1 policy missing", "SC-1", rm("policy.yaml")},
		{"SC-1 skills registry missing", "SC-1", rm("skills." + testClass + ".yaml")},
		{"SC-1 server key missing", "SC-1", rm("grpc_certs/" + testRobot + "/server.key")},
		{"SC-1 bridge enclave missing", "SC-1", rm("sros2_keystore/enclaves/motion_bridge")},
		{"SC-1 governance missing", "SC-1", rm("sros2_keystore/enclaves/governance.p7s")},
		{"SC-2 operator key by name", "SC-2", add("keys/operator_ed25519.json", "{}\n")},
		{"SC-2 issuer key by name at depth", "SC-2", add("sros2_keystore/issuer_ed25519_v2.json", "{}\n")},
		{"SC-2 CA key by name", "SC-2", add("grpc_certs/ca.key", "x\n")},
		{"SC-2 keystore private part", "SC-2", add("sros2_keystore/private/ca.key.pem", "x\n")},
		{"SC-2 requesters", "SC-2", add("requesters.yaml", "version: 1\n")},
		{"SC-2 private key under another name", "SC-2", func(t *testing.T, m *material, _ string) []string {
			b, err := os.ReadFile(m.path("grpc_certs/" + testRobot + "/client.key"))
			if err != nil {
				t.Fatal(err)
			}
			mustWrite(t, m.path("notes/backup.txt"), b, 0o600)
			return nil
		}},
		{"SC-3 server key readable by group", "SC-3", func(t *testing.T, m *material, _ string) []string {
			if err := os.Chmod(m.path("grpc_certs/"+testRobot+"/server.key"), 0o640); err != nil {
				t.Fatal(err)
			}
			return nil
		}},
		{"SC-3 enclave key readable by others", "SC-3", func(t *testing.T, m *material, _ string) []string {
			if err := os.Chmod(m.path("sros2_keystore/enclaves/pep_gate/key.pem"), 0o604); err != nil {
				t.Fatal(err)
			}
			return nil
		}},
		{"SC-4 robot id differs", "SC-4", func(*testing.T, *material, string) []string { return []string{"--robot-id", "tb3-02"} }},
		{"SC-4 two robot folders", "SC-4", add("grpc_certs/tb3-02/client.crt", "x\n")},
		{"SC-5 server certificate without 127.0.0.1", "SC-5", func(t *testing.T, m *material, _ string) []string {
			m.writeServer(t, nil)
			return nil
		}},
		{"SC-5 client certificate expired", "SC-5", func(t *testing.T, m *material, _ string) []string {
			m.writeClient(t, m.now.Add(-time.Minute))
			return nil
		}},
		{"SC-5 client key is not the key of the certificate", "SC-5", func(t *testing.T, m *material, _ string) []string {
			mustWrite(t, m.path("grpc_certs/"+testRobot+"/client.key"), ecKeyPEM(t, ecKey(t)), 0o600)
			return nil
		}},
		{"SC-5 certificate from another CA", "SC-5", func(t *testing.T, m *material, _ string) []string {
			other := writeConfig(t, filepath.Join(t.TempDir(), "other"), testRobot)
			b, _ := os.ReadFile(other.path("grpc_certs/ca.crt"))
			mustWrite(t, m.path("grpc_certs/ca.crt"), b, 0o644)
			return nil
		}},
		{"SC-6 registry binds another fingerprint", "SC-6", func(t *testing.T, m *material, _ string) []string {
			m.writeRegistry(t, strings.Repeat("ab", 32))
			return nil
		}},
		{"SC-7 signed by another root", "SC-7", func(t *testing.T, m *material, _ string) []string {
			_, other, _ := ed25519.GenerateKey(rand.Reader)
			s := m.defaultBundle(5)
			s.signedBy = other
			m.writeBundle(t, s)
			return nil
		}},
		{"SC-7 bundle expired", "SC-7", func(t *testing.T, m *material, _ string) []string {
			s := m.defaultBundle(5)
			s.issued, s.expires = m.now.Add(-9*time.Hour), m.now.Add(-time.Hour)
			m.writeBundle(t, s)
			return nil
		}},
		{"SC-7 remaining lifetime over the limit", "SC-7", func(t *testing.T, m *material, _ string) []string {
			s := m.defaultBundle(5)
			s.issued, s.expires = m.now, m.now.Add(48*time.Hour)
			m.writeBundle(t, s)
			return nil
		}},
		{"SC-7 lifetime over a lowered limit", "SC-7", func(*testing.T, *material, string) []string {
			return []string{"--keyring-max-lifetime-sec", "3600"}
		}},
		{"SC-8 agent key not in the bundle", "SC-8", func(t *testing.T, m *material, _ string) []string {
			s := m.defaultBundle(5)
			s.keys = s.keys[:1]
			m.writeBundle(t, s)
			return nil
		}},
		{"SC-8 agent key file unreadable", "SC-8", add("keys/agent_ed25519.json", "not json\n")},
		{"SC-9 policy does not load", "SC-9", add("policy.yaml", ":\n  - [unclosed\n")},
		{"SC-9 skills registry does not load", "SC-9", add("skills."+testClass+".yaml", ":\n  - [unclosed\n")},
		{"SC-10 committed development key in the bundle", "SC-10", func(t *testing.T, m *material, _ string) []string {
			s := m.defaultBundle(5)
			s.keys = append(s.keys, crypto.KeyringEntry{KeyID: "dev-key-1", PublicKeyB64: committedDev1PubB64, Role: "issuer"})
			m.writeBundle(t, s)
			return nil
		}},
		{"SC-11 bundle below the floor", "SC-11", func(t *testing.T, m *material, root string) []string {
			preinstall(t, root, testRobot, 9)
			m.writeBundle(t, m.defaultBundle(3))
			return nil
		}},
		{"SC-12 installed under another robot id", "SC-12", func(t *testing.T, m *material, root string) []string {
			preinstall(t, root, "tb3-09", 5)
			return nil
		}},
		{"SC-12 development profile present", "SC-12", func(t *testing.T, m *material, root string) []string {
			etc := filepath.Join(root, "etc", "pail")
			mustWrite(t, filepath.Join(etc, "policy.yaml"), []byte("rules: []\n"), 0o640)
			mustWrite(t, filepath.Join(etc, "gate.env"), []byte("PAIL_PROFILE=dev\n"), 0o640)
			mustWrite(t, filepath.Join(etc, "bridge.env"), []byte("PAIL_PROFILE=dev\n"), 0o640)
			mustWrite(t, filepath.Join(etc, "ros.env"), []byte("ROS_DOMAIN_ID=0\nROS_LOCALHOST_ONLY=1\n"), 0o644)
			return nil
		}},
		{"SC-13 domain outside the permissions", "SC-13", func(*testing.T, *material, string) []string { return []string{"--ros-domain-id", "7"} }},
		{"SC-13 domain outside one enclave's range", "SC-13", func(t *testing.T, m *material, _ string) []string {
			mustWrite(t, m.path("sros2_keystore/enclaves/motion_bridge/permissions.p7s"), permissionsP7S("motion_bridge", "<id_range><min>1</min><max>5</max></id_range>"), 0o644)
			return nil
		}},
		{"SC-13 permissions unreadable", "SC-13", add("sros2_keystore/enclaves/pep_gate/permissions.p7s", "garbage\n")},
		{"SC-14 agent port in use", "SC-14", func(t *testing.T, m *material, _ string) []string {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { l.Close() })
			return []string{"--agent-port", strconv.Itoa(l.Addr().(*net.TCPAddr).Port)}
		}},
		{"link out of the tree", "", func(t *testing.T, m *material, _ string) []string {
			if err := os.Remove(m.path("sros2_policy.xml")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("/etc/hosts", m.path("sros2_policy.xml")); err != nil {
				t.Fatal(err)
			}
			return nil
		}},
		{"link out of the tree by dot-dot", "", func(t *testing.T, m *material, _ string) []string {
			mustWrite(t, filepath.Join(filepath.Dir(m.dir), "outside.yaml"), []byte("x: 1\n"), 0o644)
			if err := os.Symlink("../outside.yaml", m.path("extra.yaml")); err != nil {
				t.Fatal(err)
			}
			return nil
		}},
		{"named pipe", "", func(t *testing.T, m *material, _ string) []string {
			if err := syscall.Mkfifo(m.path("notes.fifo"), 0o600); err != nil {
				t.Fatal(err)
			}
			return nil
		}},
	}
}

func TestInstallRefusals(t *testing.T) {
	if fp := deploysec.Ed25519Fingerprint(mustB64(t, committedDev1PubB64)); fp == "" {
		t.Fatal("the committed development key is not an Ed25519 public key")
	} else if _, known := deploysec.LookupDevKey(fp); !known {
		t.Fatalf("precondition: %s is not in deploysec's list of committed keys", fp)
	}
	for _, c := range refusals() {
		c := c
		t.Run(c.name, func(t *testing.T) {
			config, root, m := freshPair(t)
			extra := c.mutate(t, m, root)
			before := snapshot(t, root)
			code, out := install(t, root, config, append(extra, "--no-start")...)
			if code != exitRefused {
				t.Errorf("exit %d, want %d\n%s", code, exitRefused, out)
			}
			wantLine := refusedPrefix + c.id
			if c.id == "" {
				wantLine = refusedPrefix + "SC-"
			}
			if !regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(wantLine) + `\b`).MatchString(out) {
				t.Errorf("no line starting with %q:\n%s", wantLine, out)
			}
			if same, diff := sameRows(before, snapshot(t, root)); !same {
				t.Errorf("the refusal changed the installation root:\n%s", diff)
			}
		})
	}
}

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ---- the copied bytes are the checked bytes ---------------------------------------------------------------------------

// The hidden option --test-after-copy runs a shell command after the copy into the staging place and before the checks.
func TestInstallChecksTheCopiedBytes(t *testing.T) {
	t.Run("a change after the copy does not reach the installation", func(t *testing.T) {
		config, root, m := freshPair(t)
		original, _ := os.ReadFile(m.path("policy.yaml"))
		hook := fmt.Sprintf("printf ':\\n  - [unclosed\\n' > '%s' && chmod 0644 '%s'", m.path("policy.yaml"), m.path("grpc_certs/"+testRobot+"/client.key"))
		code, out := install(t, root, config, "--no-start", "--test-after-copy", hook)
		if code != 0 {
			t.Fatalf("exit %d, want 0 (the checked copy was correct)\n%s", code, out)
		}
		if b, _ := os.ReadFile(m.path("policy.yaml")); strings.Contains(string(b), "unclosed") == false {
			t.Fatal("precondition: the hook did not run")
		}
		placed, _ := os.ReadFile(filepath.Join(root, "etc", "pail", "policy.yaml"))
		if string(placed) != string(original) {
			t.Error("the placed policy is not the bytes that were copied and checked")
		}
	})
	t.Run("a repair after the copy does not pass the checks", func(t *testing.T) {
		config, root, m := freshPair(t)
		good, _ := os.ReadFile(m.path("policy.yaml"))
		mustWrite(t, m.path("policy.yaml"), []byte(":\n  - [unclosed\n"), 0o644)
		repaired := filepath.Join(t.TempDir(), "good.yaml")
		mustWrite(t, repaired, good, 0o644)
		before := snapshot(t, root)
		code, out := install(t, root, config, "--no-start", "--test-after-copy", fmt.Sprintf("cp '%s' '%s'", repaired, m.path("policy.yaml")))
		if code != exitRefused || !strings.Contains(out, refusedPrefix+"SC-9") {
			t.Errorf("exit %d, want %d with SC-9\n%s", code, exitRefused, out)
		}
		if same, diff := sameRows(before, snapshot(t, root)); !same {
			t.Errorf("the refusal changed the installation root:\n%s", diff)
		}
	})
}

// ---- a failure at a deployment step -----------------------------------------------------------------------------------

func TestInstallStageFailureRestoresTheStart(t *testing.T) {
	for _, stage := range []string{"5", "6", "8"} {
		stage := stage
		t.Run("stage "+stage, func(t *testing.T) {
			config, root, m := freshPair(t)
			preinstall(t, root, testRobot, 5)
			m.writeBundle(t, m.defaultBundle(6))
			before := snapshot(t, root)
			code, out := install(t, root, config, "--fail-at", stage)
			if code != exitOther {
				t.Errorf("exit %d, want %d\n%s", code, exitOther, out)
			}
			if same, diff := sameRows(before, snapshot(t, root)); !same {
				t.Errorf("the end state is not the start state:\n%s", diff)
			}
			if !regexp.MustCompile(`(?m)^pail-setup\[root\]: systemctl start `).MatchString(out) {
				t.Errorf("no record that the old services were started again:\n%s", out)
			}
		})
	}
}

// ---- the floor ------------------------------------------------------------------------------------------------------

func TestInstallKeepsAnExistingFloor(t *testing.T) {
	config, root, m := freshPair(t)
	preinstall(t, root, testRobot, 5)
	gate := readEnv(t, filepath.Join(root, "etc", "pail", "gate.env"))
	floor := under(root, gate["PAIL_KEYRING_STATE"])
	before, err := os.ReadFile(floor)
	if err != nil {
		t.Fatal(err)
	}
	m.writeBundle(t, m.defaultBundle(7))
	if code, out := install(t, root, config, "--no-start"); code != 0 {
		t.Fatalf("install of a newer bundle: exit %d\n%s", code, out)
	}
	if after, _ := os.ReadFile(floor); string(after) != string(before) {
		t.Errorf("the floor was rewritten:\nbefore %s\nafter  %s", before, after)
	}
	want, _ := os.ReadFile(m.path("keys/keyring_bundle.json"))
	if got, _ := os.ReadFile(under(root, gate["PAIL_KEYRING_BUNDLE"])); string(got) != string(want) {
		t.Error("the newer bundle was not placed")
	}
}

// ---- usage ------------------------------------------------------------------------------------------------------------

func TestUsage(t *testing.T) {
	config, root, _ := freshPair(t)
	for _, args := range [][]string{
		{},
		{"no-such-command"},
		{"install", "--issuer", testIssuer},
		{"install", "--config", config},
		{"install", "--config", config, "--issuer", testIssuer, "--no-such-option"},
		{"install", "--config", config, "--issuer", testIssuer, "--fail-at", "5"},
		{"install", "--config", config, "--issuer", testIssuer, "--test-after-copy", "true"},
		{"install", "--config", config, "--issuer", testIssuer, "--agent-port", "50051"},
		{"install", "--root", root, "--config", config, "--issuer", testIssuer, "--fail-at", "9"},
	} {
		if code, out := runSetup(t, args...); code != exitUsage {
			t.Errorf("%v: exit %d, want %d\n%s", args, code, exitUsage, out)
		}
	}
	if same, diff := sameRows([]string{". dir 0755"}, snapshot(t, root)); !same {
		t.Errorf("a usage error wrote under the root:\n%s", diff)
	}
	_, help := runSetup(t, "-h")
	_, help2 := runSetup(t, "install", "-h")
	for _, hidden := range []string{"--root", "--fail-at", "--test-after-copy", "--agent-port"} {
		if strings.Contains(help+help2, hidden) {
			t.Errorf("the help shows the hidden option %s", hidden)
		}
	}
	if !strings.Contains(help2, "--config") || !strings.Contains(help2, "--issuer") {
		t.Errorf("the install help does not show its options:\n%s", help2)
	}
}
