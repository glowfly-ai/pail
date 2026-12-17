// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// The bind address setting (PAIL_NORTHBOUND_ADDR) and the exit codes of a start without its settings.
//
// Under a service manager, exit code 1 means "try again" and exit code 78 means "the configuration is wrong; do not
// restart until it is fixed". A start that cannot read one of its files, or that reads a malformed setting, ends with
// 78 and a line that begins with "PAIL STARTUP REFUSED" and names what is wrong. A failure that may pass on its own
// (the port is in use) stays exit code 1.
//
// These tests build the agent once and start it as a separate process with generated certificates, a generated key
// and a generated registry; each refusal case takes away exactly one input of an otherwise complete start.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glowfly/pail/services/internal/crypto"
)

func TestNorthboundListenAddress(t *testing.T) {
	cases := []struct {
		addr, port, want string
		refused          bool
	}{
		{"", "50051", ":50051", false},                   // not set: every interface, as before
		{"127.0.0.1", "50051", "127.0.0.1:50051", false}, // loopback only
		{"::1", "7000", "[::1]:7000", false},
		{" 127.0.0.1 ", "50051", "", true}, // the value is an IP address, nothing else
		{"localhost", "50051", "", true},
		{"127.0.0.1:50051", "50051", "", true},
		{"1.2.3", "50051", "", true},
	}
	for _, c := range cases {
		got, err := northboundListenAddress(c.addr, c.port)
		if c.refused {
			if err == nil || !strings.Contains(err.Error(), "PAIL_NORTHBOUND_ADDR") {
				t.Errorf("%q: want a refusal that names PAIL_NORTHBOUND_ADDR, got %q, %v", c.addr, got, err)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%q: got %q, %v; want %q", c.addr, got, err, c.want)
		}
	}
}

// ---- the agent as a process ------------------------------------------------------------------------------------------

var (
	agentBuildOnce sync.Once
	agentBinary    string
	agentBuildErr  error
)

func builtAgent(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("builds and starts the agent")
	}
	agentBuildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "pail-agent-start-")
		if err != nil {
			agentBuildErr = err
			return
		}
		agentBinary = filepath.Join(dir, "pail_robot_agent")
		out, err := exec.Command("go", "build", "-o", agentBinary, ".").CombinedOutput()
		if err != nil {
			agentBuildErr = fmt.Errorf("go build: %v\n%s", err, out)
		}
	})
	if agentBuildErr != nil {
		t.Fatal(agentBuildErr)
	}
	return agentBinary
}

type startFiles struct {
	dir                                              string
	ca, serverCert, serverKey, clientCert, clientKey string
	agentKey, registry, queue                        string
}

func writePEM(t *testing.T, path, kind string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func issue(t *testing.T, dir, name string, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, server bool) (string, string, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	if server {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	writePEM(t, certPath, "CERTIFICATE", der)
	writePEM(t, keyPath, "EC PRIVATE KEY", keyDER)
	return certPath, keyPath, der
}

func completeStartFiles(t *testing.T) startFiles {
	t.Helper()
	dir := t.TempDir()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	f := startFiles{dir: dir, ca: filepath.Join(dir, "ca.crt"), queue: filepath.Join(dir, "queue")}
	writePEM(t, f.ca, "CERTIFICATE", caDER)
	f.serverCert, f.serverKey, _ = issue(t, dir, "server", caCert, caKey, true)
	var clientDER []byte
	f.clientCert, f.clientKey, clientDER = issue(t, dir, "client", caCert, caKey, false)
	f.agentKey = filepath.Join(dir, "agent_key.json")
	if _, err := crypto.GenerateEd25519KeypairJSON(f.agentKey, "agent-key-1"); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(clientDER)
	f.registry = filepath.Join(dir, "robot_registry.yaml")
	registry := "version: 1\nrobots:\n  - robot_id: robot-1\n    role: robot\n    fingerprints: [\"" + hex.EncodeToString(sum[:]) + "\"]\n"
	if err := os.WriteFile(f.registry, []byte(registry), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(f.queue, 0o700); err != nil {
		t.Fatal(err)
	}
	return f
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
}

func (f startFiles) env(port string, extra ...string) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + f.dir,
		"PAIL_PROFILE=dev",
		"PAIL_ROBOT_ID=robot-1",
		"PAIL_CLOUD_ADDR=127.0.0.1:9", // nothing answers; the agent dials lazily
		"PAIL_GRPC_CA=" + f.ca,
		"PAIL_GRPC_CERT=" + f.serverCert, "PAIL_GRPC_KEY=" + f.serverKey,
		"PAIL_GRPC_CLIENT_CERT=" + f.clientCert, "PAIL_GRPC_CLIENT_KEY=" + f.clientKey,
		"PAIL_AGENT_KEY=" + f.agentKey,
		"PAIL_ROBOT_REGISTRY=" + f.registry,
		"PAIL_REPORT_QUEUE_DIR=" + f.queue,
		"PAIL_NORTHBOUND_PORT=" + port,
	}
	return append(env, extra...)
}

type agentRun struct {
	exitCode int // -1: still running when the test stopped it
	output   string
}

// runAgent starts the agent and waits up to `wait` for it to end by itself. When `running` is given, it is called
// while the agent still runs (the agent is stopped afterwards).
func runAgent(t *testing.T, env []string, wait time.Duration, running func()) agentRun {
	t.Helper()
	cmd := exec.Command(builtAgent(t))
	cmd.Env = env
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		var exit *exec.ExitError
		if err == nil {
			return agentRun{0, out.String()}
		}
		if errors.As(err, &exit) {
			return agentRun{exit.ExitCode(), out.String()}
		}
		t.Fatal(err)
	case <-time.After(wait):
	}
	if running != nil {
		running()
	}
	_ = cmd.Process.Kill()
	<-done
	return agentRun{-1, out.String()}
}

func dialable(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// a non-loopback IPv4 address of this host, or "" when it has none
func otherInterfaceAddress() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			return n.IP.String()
		}
	}
	return ""
}

func wantRefused(t *testing.T, r agentRun, names ...string) {
	t.Helper()
	if r.exitCode != 78 {
		t.Fatalf("exit code %d, want 78 (configuration refused)\n%s", r.exitCode, r.output)
	}
	if !strings.Contains(r.output, "PAIL STARTUP REFUSED") {
		t.Fatalf("no line beginning with PAIL STARTUP REFUSED\n%s", r.output)
	}
	for _, name := range names {
		if !strings.Contains(r.output, name) {
			t.Fatalf("the refusal does not name %s\n%s", name, r.output)
		}
	}
}

func TestAgentStartsWithCompleteSettings(t *testing.T) {
	f := completeStartFiles(t)
	port := freePort(t)
	// Judged on events (start_wait_test.go): listening, and still running 4 s after the start.
	r := startUntilListening(t, []string{builtAgent(t)}, f.env(port), "127.0.0.1:"+port, 4*time.Second, 60*time.Second, nil)
	if r.exitCode != -1 || !r.reached {
		t.Fatalf("the complete start did not keep running and listening (exit %d, reached %t)\n%s", r.exitCode, r.reached, r.output)
	}
}

func TestAgentBindsWhereTheSettingSays(t *testing.T) {
	other := otherInterfaceAddress()
	if other == "" {
		t.Skip("this host has no non-loopback IPv4 address to try")
	}
	f := completeStartFiles(t)
	for _, c := range []struct {
		addr       string
		otherReach bool
	}{{"", true}, {"127.0.0.1", false}} {
		port := freePort(t)
		var outside bool
		extra := []string{}
		if c.addr != "" {
			extra = append(extra, "PAIL_NORTHBOUND_ADDR="+c.addr)
		}
		// The loopback listener is the readiness event; the other interface is judged while the agent runs.
		r := startUntilListening(t, []string{builtAgent(t)}, f.env(port, extra...), "127.0.0.1:"+port, 4*time.Second, 60*time.Second, func() {
			outside = dialable(net.JoinHostPort(other, port))
		})
		loop := r.reached
		if r.exitCode != -1 || !loop || outside != c.otherReach {
			t.Fatalf("PAIL_NORTHBOUND_ADDR=%q: exit %d, loopback reached %t, %s reached %t (want %t)\n%s",
				c.addr, r.exitCode, loop, other, outside, c.otherReach, r.output)
		}
	}
}

func TestAgentRefusesAMalformedBindAddress(t *testing.T) {
	f := completeStartFiles(t)
	r := runAgent(t, f.env(freePort(t), "PAIL_NORTHBOUND_ADDR=localhost"), 15*time.Second, nil)
	wantRefused(t, r, "PAIL_NORTHBOUND_ADDR")
}

func TestAgentRefusesAMissingFileWithExitCode78(t *testing.T) {
	for _, c := range []struct {
		name string
		path func(startFiles) string
	}{
		{"client certificate", func(f startFiles) string { return f.clientCert }},
		{"server certificate", func(f startFiles) string { return f.serverCert }},
		{"agent key", func(f startFiles) string { return f.agentKey }},
		{"robot registry", func(f startFiles) string { return f.registry }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := completeStartFiles(t)
			missing := c.path(f)
			if err := os.Remove(missing); err != nil {
				t.Fatal(err)
			}
			wantRefused(t, runAgent(t, f.env(freePort(t)), 15*time.Second, nil), missing)
		})
	}
}

func TestAgentRefusesAMalformedNumberWithExitCode78(t *testing.T) {
	for _, setting := range []string{"PAIL_RECONNECT_MAX_BACKOFF_MS=fast", "PAIL_TOKEN_MIRROR_MS=-1"} {
		f := completeStartFiles(t)
		wantRefused(t, runAgent(t, f.env(freePort(t), setting), 15*time.Second, nil), strings.SplitN(setting, "=", 2)[0])
	}
}

func TestAgentEndsWithExitCode1WhenThePortIsInUse(t *testing.T) {
	f := completeStartFiles(t)
	busy, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	port := strconv.Itoa(busy.Addr().(*net.TCPAddr).Port)
	r := runAgent(t, f.env(port), 15*time.Second, nil)
	if r.exitCode != 1 || strings.Contains(r.output, "PAIL STARTUP REFUSED") {
		t.Fatalf("a port in use is a failure that may pass on its own: want exit code 1 without a refusal, got %d\n%s", r.exitCode, r.output)
	}
}
