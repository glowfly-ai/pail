// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// Joint tests of the delivery queues (0.2.11, list rows 143 and 145; sections 1 and 2 of the detailed test design
// of the delivery queues). The agent's real queues send over real gRPC to the Issuer's real
// handlers, which run in their own process with a real journal: the test binary of issuer/internal/grpcserver,
// test TestJointIssuerServe. Before 0.2.11 each side was tested alone — the Issuer's tests did not look at the
// answer, the agent's tests used an Issuer that always accepts — and a queue that stopped for good after one overflow
// passed both.
//
// In a tree without the Issuer's sources (the public snapshot) every joint test is skipped with JOINT_SKIP; the
// contract test T-DQ-C1 runs them in the private tree and refuses a skip there.

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glowfly/pail/services/internal/blackbox"
	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

var (
	jointBuildOnce sync.Once
	jointBinary    string
	jointBuildErr  error
)

// jointModuleRoot is the folder of go.mod of this module.
func jointModuleRoot(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil || strings.TrimSpace(string(out)) == "" {
		t.Fatalf("go env GOMOD: %v", err)
	}
	return filepath.Dir(strings.TrimSpace(string(out)))
}

// jointIssuerBinary builds the Issuer's test binary once per test run, or skips when the sources are not here. It is
// built with the tag pail_jointtest, which only these tests pass: the Issuer's journal failure switch for reports
// exists only in that build. The binary is kept in one folder per module root, under a name made of the hash of its
// own bytes: runs of several sessions at once never write over a binary another run uses, and the folder does not
// grow by one binary per run. Binaries not used for a day are removed.
func jointIssuerBinary(t *testing.T) string {
	t.Helper()
	root := jointModuleRoot(t)
	pkg := filepath.Join(root, "issuer", "internal", "grpcserver")
	if _, err := os.Stat(filepath.Join(pkg, "joint_serve_test.go")); err != nil {
		t.Skip("JOINT_SKIP: issuer source not in this tree")
	}
	jointBuildOnce.Do(func() { jointBinary, jointBuildErr = jointBuild(root) })
	if jointBuildErr != nil {
		t.Fatal(jointBuildErr)
	}
	return jointBinary
}

func jointBuild(root string) (string, error) {
	h := sha256.Sum256([]byte(root))
	dir := filepath.Join(os.TempDir(), "pail-joint-issuer-"+hex.EncodeToString(h[:6]))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if old, _ := filepath.Glob(filepath.Join(dir, "*")); len(old) > 0 {
		for _, f := range old {
			if st, err := os.Stat(f); err == nil && time.Since(st.ModTime()) > 24*time.Hour {
				_ = os.Remove(f)
			}
		}
	}
	tmp := filepath.Join(dir, fmt.Sprintf("build-%d-%d.tmp", os.Getpid(), time.Now().UnixNano()))
	defer os.Remove(tmp)
	cmd := exec.Command("go", "test", "-c", "-tags", "pail_generated,pail_jointtest", "-o", tmp, "./issuer/internal/grpcserver")
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("building the issuer's test binary: %v\n%s", err, out)
	}
	b, err := os.ReadFile(tmp)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	bin := filepath.Join(dir, "issuer-"+hex.EncodeToString(sum[:8])+".test")
	if err := os.Rename(tmp, bin); err != nil { // the same bytes under the same name: harmless also when it exists
		return "", err
	}
	now := time.Now()
	_ = os.Chtimes(bin, now, now)
	return bin, nil
}

// jointIssuer is one run of the Issuer's handlers on a fixed folder and port.
type jointIssuer struct {
	t       *testing.T
	bin     string
	dir     string // journal
	port    string
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	answers chan string // the Issuer's answers to fail commands
}

// startJointIssuer starts the Issuer on journal folder dir. The first start picks a free port; later starts of the
// same jointIssuer (restart) listen on that port again, as an Issuer that comes back on its address.
func startJointIssuer(t *testing.T, dir string) *jointIssuer {
	t.Helper()
	j := &jointIssuer{t: t, bin: jointIssuerBinary(t), dir: dir}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	j.start()
	t.Cleanup(j.stop)
	t.Cleanup(func() { // the log lives in the test's temporary folder: show its end when the test failed
		if !t.Failed() {
			return
		}
		b, _ := os.ReadFile(j.dir + ".issuer.log")
		lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
		if len(lines) > 60 {
			lines = lines[len(lines)-60:]
		}
		t.Logf("the last lines of the issuer's log:\n%s", strings.Join(lines, "\n"))
	})
	return j
}

func (j *jointIssuer) start() {
	t := j.t
	t.Helper()
	_ = os.Remove(filepath.Join(j.dir, "ready"))
	tmp := filepath.Join(filepath.Dir(j.dir), "issuer-tmp")
	_ = os.MkdirAll(tmp, 0o700)
	cmd := exec.Command(j.bin, "-test.run", "^TestJointIssuerServe$")
	cmd.Dir = filepath.Join(jointModuleRoot(t), "issuer", "internal", "grpcserver")
	env := []string{"JOINT_ISSUER_DIR=" + j.dir, "JOINT_ISSUER_PORT=" + j.port, "TMPDIR=" + tmp}
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "PAIL_") && !strings.HasPrefix(kv, "TMPDIR=") {
			env = append(env, kv)
		}
	}
	cmd.Env = env
	logf, err := os.OpenFile(j.dir+".issuer.log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = logf
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if j.stdin, err = cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	j.cmd = cmd
	lines := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			fmt.Fprintln(logf, sc.Text())
			if strings.HasPrefix(sc.Text(), "ok ") || strings.HasPrefix(sc.Text(), "unknown ") {
				lines <- sc.Text()
			}
		}
		close(lines)
	}()
	j.answers = lines
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(filepath.Join(j.dir, "ready")); err == nil {
			j.port = strings.TrimSpace(string(b))
			if c, err := net.DialTimeout("tcp", "127.0.0.1:"+j.port, 200*time.Millisecond); err == nil {
				c.Close()
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("the issuer did not listen within 30 s (log %s.issuer.log)", j.dir)
}

func (j *jointIssuer) stop() {
	if j.cmd == nil {
		return
	}
	_ = j.cmd.Process.Kill()
	_ = j.cmd.Wait()
	j.cmd = nil
}

func (j *jointIssuer) restart() { j.stop(); j.start() }

// fail turns one journal write failure of the Issuer on or off and waits for its answer.
func (j *jointIssuer) fail(sw string, on bool) {
	j.t.Helper()
	word := "off"
	if on {
		word = "on"
	}
	if _, err := fmt.Fprintf(j.stdin, "fail %s %s\n", sw, word); err != nil {
		j.t.Fatal(err)
	}
	select {
	case a := <-j.answers:
		if a != "ok "+sw+" "+word {
			j.t.Fatalf("issuer answered %q to fail %s %s", a, sw, word)
		}
	case <-time.After(5 * time.Second):
		j.t.Fatalf("issuer did not answer fail %s %s", sw, word)
	}
}

func (j *jointIssuer) addr() string { return "127.0.0.1:" + j.port }

func jointDial(t *testing.T, addr string) tokenpb.TokenServiceClient {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return tokenpb.NewTokenServiceClient(conn)
}

// jointDecision is one GATE_DECISION record of the journal, as §1.3 of the test design reads it.
type jointDecision struct {
	ReportID     string `json:"report_id"`
	Seq          uint64 `json:"agent_seq"`
	RunID        string `json:"agent_run_id"`
	Gap          bool   `json:"gap"`
	Duplicate    bool   `json:"duplicate"`
	Confirmation bool   `json:"core_comm_record_confirmation"`
	Detail       string `json:"detail"`
	Version      uint32 `json:"receipt_contract_version"`
}

// jointJournal reads every record of the journal folder; the Issuer must be stopped.
func jointJournal(t *testing.T, dir string) (decisions []jointDecision, other map[uint32][]json.RawMessage) {
	t.Helper()
	other = map[uint32][]json.RawMessage{}
	_, err := blackbox.WalkDir(dir, func(r blackbox.Record) error {
		if r.Type != blackbox.RecordGateDecision {
			other[r.Type] = append(other[r.Type], append(json.RawMessage(nil), r.Payload...))
			return nil
		}
		var d jointDecision
		if err := json.Unmarshal(r.Payload, &d); err != nil {
			return err
		}
		decisions = append(decisions, d)
		return nil
	})
	if err != nil {
		t.Fatalf("reading the journal: %v", err)
	}
	return decisions, other
}

// jointWait polls cond every 100 ms up to limit and says whether it came true.
func jointWait(limit time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return cond()
}
