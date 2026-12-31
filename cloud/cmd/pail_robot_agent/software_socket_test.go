// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// 1.1.9 supplement slice S6c (function LLD v3 §3.3, §3.4, §3.5 declare layer; test LLD T-S1, T-O2;
// T-I1 readback): the declaration socket (declare only, group-checked peers, 5 requests a second, 4 KiB),
// declarations carried with the observations, and the readback of the running version.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type sockFx struct {
	*swFx
	m        *swModule
	q        *swQueue
	sock     string
	stateDir string
	now      time.Time
	srv      *swSocket
}

func newSockFx(t *testing.T, gid int) *sockFx {
	t.Helper()
	f := newSWFx(t)
	// unix socket paths are short-limited; keep it under /tmp
	d, err := os.MkdirTemp("/tmp", "swsock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	s := &sockFx{swFx: f, stateDir: t.TempDir(), sock: filepath.Join(d, "s.sock"), now: time.UnixMilli(1804000000000)}
	s.q = newQueue(t, s.stateDir, 1<<20)
	s.m = newSWModule(swModuleConfig{RobotID: "robot-01", BootID: "boot-1", ManifestPath: f.manifest, ReadbackDir: f.bin,
		StateDir: s.stateDir, StatusDir: s.stateDir, Queue: s.q, Now: func() time.Time { return s.now }})
	s.m.Start()
	s.srv, err = startSWSocket(s.sock, gid, s.m)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.srv.Close)
	return s
}

func (s *sockFx) send(t *testing.T, line string) (map[string]any, bool) {
	t.Helper()
	c, err := net.Dial("unix", s.sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte(line + "\n")); err != nil {
		return nil, false
	}
	r, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return nil, false
	}
	var m map[string]any
	if json.Unmarshal([]byte(r), &m) != nil {
		t.Fatalf("answer %q", r)
	}
	return m, true
}

func (s *sockFx) last(t *testing.T) map[string]any {
	t.Helper()
	all := s.q.All()
	var m map[string]any
	_ = json.Unmarshal(all[len(all)-1], &m)
	return m
}

// T-O2 (test LLD v4): what the manufacturer's tool says about its work is kept in the observation as said.
func TestSS_DeclareBeforeAndAfterCarryTheWork(t *testing.T) {
	s := newSockFx(t, os.Getgid())
	ans, ok := s.send(t, `{"op":"declare","component_id":"safety_plc_fw","phase":"before","new_version":"3.2.1","actor":"svc-tech-07","reason":"work order 1234"}`)
	if !ok || ans["ok"] != true {
		t.Fatalf("before: %v", ans)
	}
	// a measurement between before and after is pending
	s.write("fw.bin", "new firmware")
	s.m.Scan(false)
	o := s.last(t)
	d := o["declare"].(map[string]any)
	if o["declared"] != true || d["phase"] != "pending" || d["actor"] != "svc-tech-07" {
		t.Fatalf("pending observation: %v", o)
	}
	ans, ok = s.send(t, `{"op":"declare","component_id":"safety_plc_fw","phase":"after","new_version":"3.2.1","actor":"svc-tech-07","reason":"work order 1234"}`)
	if !ok || ans["ok"] != true || ans["measured"].(map[string]any)["sha256"] != sha([]byte("new firmware")) {
		t.Fatalf("after: %v", ans)
	}
	o = s.last(t)
	d = o["declare"].(map[string]any)
	if d["phase"] != "after" || d["new_version"] != "3.2.1" || d["reason"] != "work order 1234" || o["declared"] != true {
		t.Fatalf("after observation: %v", o)
	}
	if _, has := o["approval_nonce"]; has {
		t.Fatalf("the observation still names an approval: %v", o)
	}
	// the next change is no longer declared
	s.write("fw.bin", "later")
	s.m.Scan(false)
	if o := s.last(t); o["declared"] != false {
		t.Fatalf("declaration must end at after: %v", o)
	}
}

// T-O2: PAIL takes no approvals. A request that carries one is refused as an unknown field and records nothing.
func TestSS_AnApprovalIsRefused(t *testing.T) {
	s := newSockFx(t, os.Getgid())
	n := s.q.Len()
	ans, ok := s.send(t, `{"op":"declare","component_id":"safety_plc_fw","phase":"after","actor":"a","reason":"r","approval":"e30="}`)
	if !ok || ans["ok"] != false || ans["error"] != "json" || s.q.Len() != n {
		t.Fatalf("approval: %v, queue %d -> %d", ans, n, s.q.Len())
	}
}

// A before without an after within 30 minutes ends: the change stays declared, nothing is pending.
func TestSS_DeclarationExpires(t *testing.T) {
	s := newSockFx(t, os.Getgid())
	if ans, ok := s.send(t, `{"op":"declare","component_id":"safety_plc_fw","phase":"before","actor":"a","reason":"r","new_version":"1"}`); !ok || ans["ok"] != true {
		t.Fatalf("before: %v", ans)
	}
	s.now = s.now.Add(31 * time.Minute)
	s.write("fw.bin", "x")
	s.m.Scan(false)
	o := s.last(t)
	if o["declared"] != true || o["declare"].(map[string]any)["phase"] != "" {
		t.Fatalf("expired declaration: %v", o)
	}
}

// T-S1: a peer outside the group is cut off; a sixth request in a second is refused; only declare exists;
// requests over 4 KiB and unknown components are refused.
func TestSS_S1_SocketRefusals(t *testing.T) {
	s := newSockFx(t, 4242424)
	if ans, ok := s.send(t, `{"op":"declare","component_id":"safety_plc_fw","phase":"before"}`); ok {
		t.Fatalf("peer outside the group got an answer: %v", ans)
	}
	s = newSockFx(t, os.Getgid())
	// each refusal names its own reason, so one check cannot stand in for another
	for _, c := range []struct{ name, line, want string }{
		{"status op", `{"op":"status","component_id":"safety_plc_fw","phase":"before"}`, "op"},
		{"unknown component", `{"op":"declare","component_id":"nope","phase":"before"}`, "component"},
		{"bad phase", `{"op":"declare","component_id":"safety_plc_fw","phase":"during"}`, "phase"},
		{"over 4 KiB", `{"op":"declare","component_id":"safety_plc_fw","phase":"before","reason":"` + strings.Repeat("x", 5000) + `"}`, "too_large"},
	} {
		if ans, ok := s.send(t, c.line); !ok || ans["ok"] != false || ans["error"] != c.want {
			t.Errorf("%s: %v (want error %q)", c.name, ans, c.want)
		}
		time.Sleep(250 * time.Millisecond)
	}
	time.Sleep(1100 * time.Millisecond)
	refused := 0
	for i := 0; i < 6; i++ {
		ans, ok := s.send(t, `{"op":"declare","component_id":"cfg","phase":"before"}`)
		if ok && ans["ok"] == false && ans["error"] == "rate" {
			refused++
		}
	}
	if refused != 1 {
		t.Fatalf("6 requests in a second: %d refused, want 1", refused)
	}
}

// rbLongest is the longest limit, in ms, these tests give a program. (What the function does with a longer one
// is not held by a test: list row 136.)
const rbLongest = 30_000

// rbDir is the folder the readback tests put their programs in. When the test runs as root, swExecReadback may
// run a program as another user, and the folder of t.TempDir() is closed to others: the program could not
// even be started, and the tests would say nothing about the function (list row 135). As root the folder is
// therefore open to every user with the sticky bit: any user can enter it and write a marker file, and only
// root can change the programs. No user's name is used here; which user the function chooses is its own matter.
func rbDir(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		return t.TempDir()
	}
	d, err := os.MkdirTemp("/tmp", "pailrb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	if err := os.Chmod(d, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	return d
}

// rbOtherUser is the user named pail-oem, and its number: only when the test runs as root and that user
// exists. One case uses it to say whether the switch of user can be exercised in this run.
func rbOtherUser() (*user.User, int) {
	if os.Geteuid() != 0 {
		return nil, 0
	}
	u, err := user.Lookup("pail-oem")
	if err != nil {
		return nil, 0
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return nil, 0
	}
	return u, uid
}

// rbProg writes a shell program and runs it once, without a limit ("--warm" ends it at its first line), so
// that the first run of the new file is over before a test uses it (list row 134). Without args the program
// is called with "--json".
func rbProg(t *testing.T, dir, name, body string, limitMs int, args ...string) swComponent {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n[ \"$1\" = \"--warm\" ] && exit 0\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o755); err != nil { // WriteFile's mode is cut by the umask; the other user must be able to run it
		t.Fatal(err)
	}
	first := time.Now()
	if err := exec.Command(p, "--warm").Run(); err != nil {
		t.Fatalf("%s: the first run of the program: %v", name, err)
	}
	t.Logf("%s: the first run of the new file took %v", name, time.Since(first))
	if len(args) == 0 {
		args = []string{"--json"}
	}
	return swComponent{ID: name, Readback: &swReadback{Exec: p, Args: args, TimeoutMs: limitMs}}
}

// rbRan fails when the program of c did not run in the call (its body starts with rbMark): a case that expects
// "unavailable" would otherwise pass when the program could not be started at all.
const rbMark = `: > "$0.started"; `

func rbRan(t *testing.T, c swComponent) {
	t.Helper()
	if _, err := os.Stat(c.Readback.Exec + ".started"); err != nil {
		t.Fatalf("%s: the program did not run, so the case did not test what it names", c.ID)
	}
}

// rbEndedByItself fails when a call that should end with its program took as long as the longest limit.
func rbEndedByItself(t *testing.T, name string, start time.Time) {
	t.Helper()
	if d := time.Since(start); d >= rbLongest*time.Millisecond {
		t.Fatalf("%s: it took %v, so the limit ended it and the case did not test what it names", name, d)
	}
}

// T-I1 readback: the program runs without a shell, an environment or input, under a time limit; its first
// output line is JSON. A program that hangs or prints nonsense makes the running layer unavailable.
func TestSS_I1_Readback(t *testing.T) {
	// List row 134 (2026-12-26). This test used to give every program 500 ms, and on macOS it failed in two
	// of four whole runs: the system checks a new program file at its first run, one file at a time, and
	// behind the test programs `go test ./...` starts, that first run takes seconds (6.8 s in a probe; one
	// run of this test waited 27 s over its four programs). The second run of the same file takes about
	// 10 ms. So each program is run once before the test uses it ("--warm", no limit; the wait is logged),
	// every clock starts after that first run, and no case depends on how fast a new file starts:
	//   - the cases that must end by themselves get the longest limit the function accepts, and the test
	//     checks that they did not run into it;
	//   - the case that must be ended by the limit proves that the program had started.
	dir := rbDir(t)
	const longest = rbLongest
	prog := func(name, body string, limitMs int) swComponent {
		t.Helper()
		return rbProg(t, dir, name, body, limitMs)
	}
	endedByItself := func(name string, start time.Time) {
		t.Helper()
		rbEndedByItself(t, name, start)
	}

	ok := prog("ok", `[ "$1" = "--json" ] && [ -z "$HOME" ] && echo '{"version":"3.2.1","sha256":"ab"}'`, longest)
	start := time.Now()
	if r := swExecReadback(ok); r.State != "reported" || r.Version != "3.2.1" || r.SHA256 != "ab" {
		t.Fatalf("ok: %+v after %v", r, time.Since(start))
	}

	hang := prog("hang", `: > "$0.started"; exec sleep 120`, 2000)
	start = time.Now()
	r := swExecReadback(hang)
	took := time.Since(start)
	if _, err := os.Stat(hang.Readback.Exec + ".started"); err != nil {
		t.Fatalf("hang: the program had not started when the call returned (%+v after %v): the case did not test the limit", r, took)
	}
	// The call must last at least its limit: a program that ended by itself, or a limit that was cut short,
	// returns earlier (the clock starts before the call, so load cannot make it look shorter). And 20 s
	// tells the later ends apart: the limit of this case (2 s), the longest limit (30 s), the program's own
	// end (120 s).
	if r.State != "unavailable" || took < 2*time.Second || took > 20*time.Second {
		t.Fatalf("hang: %+v after %v, want unavailable at the limit of 2 s, not before it and not long after", r, took)
	}

	junk := prog("junk", "echo not json", longest)
	start = time.Now()
	if r := swExecReadback(junk); r.State != "unavailable" {
		t.Fatalf("junk: %+v", r)
	}
	endedByItself("junk", start)

	// The program prints a line that would be accepted and then ends with a failure: only its exit status can
	// make it unavailable. (With "exit 3" alone the case passed for another reason too: there was no line.)
	fail := prog("fail", `echo '{"version":"9.9.9","sha256":"cd"}'; exit 3`, longest)
	start = time.Now()
	if r := swExecReadback(fail); r.State != "unavailable" {
		t.Fatalf("fail: %+v", r)
	}
	endedByItself("fail", start)
}

// TestSS_I1_ReadbackRules holds the rules of the readback that the four cases above do not reach (list row
// 135; two independent reviews planted defects that passed: eight after row 134, eighteen more after the first
// version of this test). The rules as the manifest's own description states them: the program is run without
// a shell; the standard output is one JSON line with a version, sha256 may be left out; timeout_ms is its
// limit; it gets no environment and no input and always runs under a time limit. The comment of
// swExecReadback adds that the first output line decides.
// The programs are made by rbProg, so no case depends on how fast a new file starts. A case that expects
// "unavailable" proves with rbRan that its program ran.
func TestSS_I1_ReadbackRules(t *testing.T) {
	dir := rbDir(t)
	const line = `echo '{"version":"3.2.1","sha256":"ab"}'`
	call := func(c swComponent) (swRunning, time.Duration) {
		start := time.Now()
		r := swExecReadback(c)
		return r, time.Since(start)
	}

	t.Run("a line without a version is not a reading", func(t *testing.T) {
		c := rbProg(t, dir, "noversion", rbMark+`echo '{"sha256":"ab"}'`, rbLongest)
		start := time.Now()
		if r := swExecReadback(c); r.State != "unavailable" {
			t.Fatalf("%+v", r)
		}
		rbRan(t, c)
		rbEndedByItself(t, "noversion", start)
	})

	t.Run("sha256 may be left out", func(t *testing.T) {
		if r, _ := call(rbProg(t, dir, "nosha", `echo '{"version":"3.2.1"}'`, rbLongest)); r.State != "reported" || r.Version != "3.2.1" || r.SHA256 != "" {
			t.Fatalf("%+v", r)
		}
	})

	t.Run("the first line decides: more lines after it change nothing", func(t *testing.T) {
		if r, _ := call(rbProg(t, dir, "twolines", line+`; echo 'a second line'`, rbLongest)); r.State != "reported" || r.Version != "3.2.1" || r.SHA256 != "ab" {
			t.Fatalf("%+v", r)
		}
	})

	t.Run("the first line decides: a good line after another line is not read", func(t *testing.T) {
		c := rbProg(t, dir, "lateline", rbMark+`echo 'a first line'; `+line, rbLongest)
		start := time.Now()
		if r := swExecReadback(c); r.State != "unavailable" {
			t.Fatalf("%+v", r)
		}
		rbRan(t, c)
		rbEndedByItself(t, "lateline", start)
	})

	var defaultTook time.Duration // how long the call lasted under the function's own limit; 0 until measured
	t.Run("no limit in the manifest does not mean no limit", func(t *testing.T) {
		c := rbProg(t, dir, "nolimit", `: > "$0.started"; exec sleep 120`, 0)
		r, took := call(c)
		defaultTook = took
		if _, err := os.Stat(c.Readback.Exec + ".started"); err != nil {
			t.Fatalf("the program had not started when the call returned (%+v after %v)", r, took)
		}
		if r.State != "unavailable" || took > 20*time.Second {
			t.Fatalf("%+v after %v, want unavailable long before the program's own end at 120 s", r, took)
		}
	})

	t.Run("a limit of 30 s is the limit", func(t *testing.T) {
		// The program needs longer than the function's own limit, measured by the case above (not assumed to be
		// 2 s). Were the 30 s replaced by that limit, the program would be ended.
		if defaultTook == 0 || defaultTook > 20*time.Second {
			t.Fatalf("the case above did not measure the function's own limit (%v)", defaultTook)
		}
		secs := int(defaultTook/time.Second) + 2
		if r, took := call(rbProg(t, dir, "slow", fmt.Sprintf(`sleep %d; `, secs)+line, rbLongest)); r.State != "reported" || r.Version != "3.2.1" {
			t.Fatalf("%+v after %v (the program needs %d s)", r, took, secs)
		}
	})

	t.Run("the limit ends the call when a child of the program holds the output", func(t *testing.T) {
		// 2500 ms: not a whole number of seconds, and the child (25 s) outlives the program that the limit ends.
		c := rbProg(t, dir, "child", `: > "$0.started"; sleep 25; `+line, 2500)
		r, took := call(c)
		if _, err := os.Stat(c.Readback.Exec + ".started"); err != nil {
			t.Fatalf("the program had not started when the call returned (%+v after %v)", r, took)
		}
		if r.State != "unavailable" || took < 2500*time.Millisecond || took > 20*time.Second {
			t.Fatalf("%+v after %v, want unavailable at the limit of 2.5 s", r, took)
		}
	})

	t.Run("a program that printed its line and does not end is not a reading", func(t *testing.T) {
		c := rbProg(t, dir, "linehang", line+`; : > "$0.started"; exec sleep 120`, -1)
		r, took := call(c)
		if _, err := os.Stat(c.Readback.Exec + ".started"); err != nil {
			t.Fatalf("the program had not started when the call returned (%+v after %v)", r, took)
		}
		if r.State != "unavailable" || took > 20*time.Second {
			t.Fatalf("%+v after %v, want unavailable long before the program's own end at 120 s", r, took)
		}
	})

	t.Run("only the standard output is read", func(t *testing.T) {
		c := rbProg(t, dir, "errline", rbMark+line+` >&2`, rbLongest)
		start := time.Now()
		if r := swExecReadback(c); r.State != "unavailable" {
			t.Fatalf("the line on the error output: %+v", r)
		}
		rbRan(t, c)
		rbEndedByItself(t, "errline", start)
		if r, _ := call(rbProg(t, dir, "errnoise", `echo 'a warning' >&2; `+line, rbLongest)); r.State != "reported" || r.Version != "3.2.1" {
			t.Fatalf("a warning on the error output, the line on the standard output: %+v", r)
		}
	})

	t.Run("the first line decides: a JSON value over several lines is not read", func(t *testing.T) {
		for name, body := range map[string]string{
			"manylines": `printf '{\n"version":"3.2.1"\n}\n'`,
			"moretext":  `echo '{"version":"3.2.1"} and more'`,
		} {
			c := rbProg(t, dir, name, rbMark+body, rbLongest)
			start := time.Now()
			if r := swExecReadback(c); r.State != "unavailable" {
				t.Fatalf("%s: %+v", name, r)
			}
			rbRan(t, c)
			rbEndedByItself(t, name, start)
		}
	})

	t.Run("no environment at all", func(t *testing.T) {
		// HOME alone (the case "ok" above) lets through a function that hands over everything else, and it
		// needs HOME to be set where the test runs. The shell of the program exports a few names by itself.
		t.Setenv("PAIL_RB_SENTINEL", "leak")
		c := rbProg(t, dir, "env", `printf '{"version":"env:%s"}\n' "$(env | grep -v -e '^PWD=' -e '^OLDPWD=' -e '^SHLVL=' -e '^_=' | tr '\n' ',')"`, rbLongest)
		if r, _ := call(c); r.State != "reported" || r.Version != "env:" {
			t.Fatalf("%+v, want no variable", r)
		}
	})

	t.Run("no shell: the path of the program and quotes in the arguments are not shell text", func(t *testing.T) {
		c := rbProg(t, dir, "sp ace;$HOME", `[ "$#" = 3 ] && [ "$2" = "it's \"q\"" ] && [ "$3" = "$(printf 'l1\nl2')" ] && `+line, rbLongest, "--json", `it's "q"`, "l1\nl2")
		if r, _ := call(c); r.State != "reported" || r.Version != "3.2.1" {
			t.Fatalf("%+v", r)
		}
	})

	t.Run("no shell: the arguments arrive as they are written", func(t *testing.T) {
		c := rbProg(t, dir, "args", `printf '{"version":"%s|%s|%s"}\n' "$#" "$2" "$3"`, rbLongest, "--json", "$HOME; echo x", "a b")
		if r, _ := call(c); r.State != "reported" || r.Version != "3|$HOME; echo x|a b" {
			t.Fatalf("%+v", r)
		}
	})

	t.Run("the program gets no input", func(t *testing.T) {
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = pw.WriteString("x\n")
		pw.Close()
		mine := os.Stdin
		os.Stdin = pr
		defer func() { os.Stdin = mine; pr.Close() }()
		c := rbProg(t, dir, "input", `if read -r x; then echo '{"version":"read"}'; else echo '{"version":"no-input"}'; fi`, rbLongest)
		if r, _ := call(c); r.State != "reported" || r.Version != "no-input" {
			t.Fatalf("%+v", r)
		}
	})

	t.Run("as root with a user pail-oem the program does not run as root", func(t *testing.T) {
		u, _ := rbOtherUser()
		if u == nil {
			t.Skipf("this run is not root with a user pail-oem (user %d): the switch of user is not exercised here", os.Geteuid())
		}
		r, _ := call(rbProg(t, dir, "who", `printf '{"version":"%s"}\n' "$(id -u)"`, rbLongest))
		if _, err := strconv.Atoi(r.Version); r.State != "reported" || err != nil || r.Version == "0" {
			t.Fatalf("%+v, want the number of a user that is not root", r)
		}
		t.Logf("ran as root; the program ran as user %s", r.Version)
	})
}
