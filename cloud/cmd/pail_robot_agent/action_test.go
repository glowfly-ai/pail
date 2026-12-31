// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// Tests T-Q1 to T-Q6, T-SEC3, T-SEC4, T-OFF1: the robot agent takes the observer's records, stores each once and
// before it says so, and hands them to the issuer in order.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"

	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
)

const acConfig = `version: 1
robot_id: robot-01
robot_class: diff_drive_amr
channels:
  - id: base
    kind: base_motion
    reader: wheel_joints
    topic: /joint_states
    type: sensor_msgs/msg/JointState
    joints: {left: wheel_left_joint, right: wheel_right_joint}
    wheel_radius_m: 0.033
    wheel_separation_m: 0.287
    source: wheel_encoder
    basis: measured
    stop: true
    still: {linear_mps: 0.005, angular_rps: 0.02}
delivered:
  - {id: drive, channels: [base], topic: /drive_cmd_vel, type: geometry_msgs/msg/Twist}
`

// acSummary is one summary as the observer writes it.
func acSummary(robot, run string, n int, dist float64) string {
	return fmt.Sprintf(`{"v":2,"entry":"action","robot_id":"%s","robot_class":"diff_drive_amr","observer":{"run_id":"%s","n":%d,"build_info":"pail-build:v1:action_observer:0.2.11:-:-:-","config_sha256":"%s"},"permit":{"token_id":"t%d","chain_id":"c","segment":1,"mode":"enforce","gate_config_digest":"d"},"part":1,"final":true,"start_seen":true,"end":{"reason":"completed","match":"token","state":"BLOCK","code":"ERR_TOKEN_CONSUMED","detail":"complete:timeout"},"start_ms":1797853985328,"end_ms":1797853996705,"duration_ms":11377,"delivered":[],"stop":{"state":"overlapped"},"channels":[{"id":"base","kind":"base_motion","source":"wheel_encoder","source_auth":"none","basis":"measured","state":"ok","reasons":[],"samples":10,"max_gap_ms":20,"dropped":{"invalid":0,"same_time":0,"reversed":0,"late":0},"values":{"distance_m":%g}}]}`,
		robot, run, n, strings.Repeat("ab", 32), n, dist)
}

// fakeACIssuer records what it is sent, like the issuer: in seq order, a resent one once.
type fakeACIssuer struct {
	mu     sync.Mutex
	away   bool
	lose   bool // record, then lose the answer
	recs   []map[string]any
	bodies []string
	seen   map[string]bool
}

func (f *fakeACIssuer) ReportActions(_ context.Context, r *tokenpb.ReportActionsRequest, _ ...grpc.CallOption) (*tokenpb.ReportActionsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.away {
		return nil, errors.New("unreachable")
	}
	resp := &tokenpb.ReportActionsResponse{Status: "OK"}
	for _, b := range r.ActionsJson {
		var e struct {
			BootID string          `json:"boot_id"`
			Seq    uint64          `json:"seq"`
			Action json.RawMessage `json:"action"`
		}
		_ = json.Unmarshal(b, &e)
		if k := fmt.Sprint(e.BootID, "/", e.Seq); !f.seen[k] {
			if f.seen == nil {
				f.seen = map[string]bool{}
			}
			f.seen[k] = true
			var m map[string]any
			_ = json.Unmarshal(e.Action, &m)
			f.recs, f.bodies = append(f.recs, m), append(f.bodies, string(e.Action))
		}
		resp.RecordedThroughSeq = e.Seq
	}
	if f.lose {
		f.lose = false
		return nil, errors.New("answer lost")
	}
	return resp, nil
}

func (f *fakeACIssuer) of(entry string) []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []map[string]any
	for _, m := range f.recs {
		if m["entry"] == entry {
			out = append(out, m)
		}
	}
	return out
}

type acFx struct {
	t                 *testing.T
	dir, sock, config string
	iss               *fakeACIssuer
	cap               int
	now               func() time.Time
}

func newACFx(t *testing.T) *acFx {
	d, err := os.MkdirTemp("/tmp", "ac") // a socket path has to be short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	f := &acFx{t: t, dir: d, sock: filepath.Join(d, "a.sock"), config: filepath.Join(d, "c.yaml"), iss: &fakeACIssuer{}, now: time.Now}
	if err := os.WriteFile(f.config, []byte(acConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *acFx) start() (*acRunner, func()) {
	ctx, cancel := context.WithCancel(context.Background())
	r := startActionRecord(ctx, acRunConfig{RobotID: "robot-01", ConfigPath: f.config, StateDir: filepath.Join(f.dir, "q"), SockPath: f.sock,
		SockGID: os.Getgid(), Client: f.iss, DrainEvery: 10 * time.Millisecond, QueueCap: f.cap, Now: f.now, PerSec: 1 << 20})
	return r, func() { cancel(); r.Wait() }
}

type acPeer struct {
	c net.Conn
	r *bufio.Reader
}

func (f *acFx) peer() *acPeer {
	f.t.Helper()
	c, err := net.Dial("unix", f.sock)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { c.Close() })
	return &acPeer{c, bufio.NewReader(c)}
}

func (p *acPeer) say(line string) string {
	_ = p.c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := p.c.Write([]byte(line + "\n")); err != nil {
		return "write: " + err.Error()
	}
	s, err := p.r.ReadString('\n')
	if err != nil {
		return "read: " + err.Error()
	}
	return strings.TrimSpace(s)
}

func TestAC_ConfigIsHandedOver(t *testing.T) {
	f := newACFx(t)
	_, stop := f.start()
	defer stop()
	p := f.peer()
	if got := p.say("config"); !strings.HasPrefix(got, "config\t") {
		t.Fatalf("%q", got)
	}
	for i := 0; ; i++ {
		l, err := p.r.ReadString('\n')
		if err != nil || i > 10 {
			t.Fatalf("%v", err)
		}
		if l == "end\n" {
			break
		}
	}
	swWaitFor(t, "the module record", func() bool { return len(f.iss.of("module")) == 1 })
	if m := f.iss.of("module")[0]["module"].(map[string]any); m["state"] != "enabled" || len(m["config_sha256"].(string)) != 64 {
		t.Fatalf("%v", m)
	}
}

// T-Q1: 200 summaries while the issuer is away, the agent started again in between: all of them, once, in order.
func TestQ1_KeptInOrderWhileTheIssuerIsAway(t *testing.T) {
	f := newACFx(t)
	f.iss.away = true
	_, stop := f.start()
	p := f.peer()
	for i := 1; i <= 100; i++ {
		if got := p.say(acSummary("robot-01", "r1", i, 0.1)); got != "ok" {
			t.Fatalf("%d: %q", i, got)
		}
	}
	time.Sleep(700 * time.Millisecond) // the agent runs on without anything to store
	stop()
	_, stop = f.start()
	defer stop()
	p = f.peer()
	for i := 101; i <= 200; i++ {
		if got := p.say(acSummary("robot-01", "r1", i, 0.1)); got != "ok" {
			t.Fatalf("%d: %q", i, got)
		}
	}
	f.iss.mu.Lock()
	f.iss.away = false
	f.iss.mu.Unlock()
	swWaitFor(t, "200 summaries", func() bool { return len(f.iss.of("action")) >= 200 })
	time.Sleep(50 * time.Millisecond)
	a := f.iss.of("action")
	if len(a) != 200 {
		t.Fatalf("%d", len(a))
	}
	for i, m := range a {
		if n := m["observer"].(map[string]any)["n"]; n != float64(i+1) {
			t.Fatalf("place %d holds number %v", i+1, n)
		}
	}
	g := f.iss.of("gap")
	if len(g) != 1 || g[0]["gap"].(map[string]any)["reason"] != "agent_down" {
		t.Fatalf("the restart of the agent alone: %v", g)
	}
	// not longer than the agent was really away (container run of 2026-12-22: 48 s told, 2 s true)
	if x := g[0]["gap"].(map[string]any); x["end_ms"].(float64)-x["start_ms"].(float64) > 500 {
		t.Fatalf("told as down for %v ms", x["end_ms"].(float64)-x["start_ms"].(float64))
	}
}

// T-Q2: a full queue keeps what it has, says so, and does not say ok to what it could not take.
func TestQ2_AFullQueueSaysSo(t *testing.T) {
	f := newACFx(t)
	f.iss.away, f.cap = true, 20_000
	_, stop := f.start()
	defer stop()
	p := f.peer()
	taken, refused := 0, ""
	for i := 1; i <= 100 && refused == ""; i++ {
		if got := p.say(acSummary("robot-01", "r1", i, 0.1)); got == "ok" {
			taken++
		} else {
			refused = got
		}
	}
	if taken < 5 || refused != "retry full" {
		t.Fatalf("%d taken, then %q", taken, refused)
	}
	f.iss.mu.Lock()
	f.iss.away = false
	f.iss.mu.Unlock()
	swWaitFor(t, "the queue to empty", func() bool { return len(f.iss.of("action")) == taken })
	swWaitFor(t, "the same one to be taken", func() bool { return p.say(acSummary("robot-01", "r1", taken+1, 0.1)) == "ok" })
	swWaitFor(t, "the gap", func() bool { return len(f.iss.of("gap")) >= 1 })
	if g := f.iss.of("gap")[0]["gap"].(map[string]any); g["reason"] != "queue_full" {
		t.Fatalf("%v", g)
	}
}

// T-Q3: the observer started again, or silent for 180 s: a gap, and the number lost is "unknown", not 0.
func TestQ3_ObserverLostOrSilent(t *testing.T) {
	f := newACFx(t)
	var mu sync.Mutex
	shift := time.Duration(0)
	f.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return time.Now().Add(shift) }
	_, stop := f.start()
	defer stop()
	p := f.peer()
	p.say(acSummary("robot-01", "r1", 1, 0.1))
	if got := p.say(acSummary("robot-01", "r2", 1, 0.1)); got != "ok" {
		t.Fatal(got)
	}
	swWaitFor(t, "observer_lost", func() bool { return len(f.iss.of("gap")) == 1 })
	if g := f.iss.of("gap")[0]["gap"].(map[string]any); g["reason"] != "observer_lost" || g["count"] != "unknown" || g["run_id"] != "r1" {
		t.Fatalf("%v", g)
	}
	time.Sleep(50 * time.Millisecond)
	if n := len(f.iss.of("gap")); n != 1 {
		t.Fatalf("%d gaps before 180 s", n)
	}
	mu.Lock()
	shift = 181 * time.Second
	mu.Unlock()
	swWaitFor(t, "observer_silent", func() bool { return len(f.iss.of("gap")) == 2 })
	if g := f.iss.of("gap")[1]["gap"].(map[string]any); g["reason"] != "observer_silent" || g["count"] != "unknown" {
		t.Fatalf("%v", g)
	}
	mu.Lock()
	shift = 400 * time.Second
	mu.Unlock()
	time.Sleep(100 * time.Millisecond)
	if n := len(f.iss.of("gap")); n != 2 {
		t.Fatalf("one silence told %d times", n-1)
	}
}

// T-Q5: stored, but the answer lost; the agent starts again and the observer sends the same once more: one action.
// The same number with other content: a conflict, and the first one stays.
func TestQ5_OneSummaryOnce(t *testing.T) {
	f := newACFx(t)
	_, stop := f.start()
	if got := f.peer().say(acSummary("robot-01", "r1", 1, 0.5)); got != "ok" {
		t.Fatal(got)
	}
	swWaitFor(t, "the first", func() bool { return len(f.iss.of("action")) == 1 }) // sent on: the queue is empty, the list of the seen is not
	stop()
	_, stop = f.start()
	defer stop()
	p := f.peer()
	if got := p.say(acSummary("robot-01", "r1", 1, 0.5)); got != "ok duplicate" {
		t.Fatal(got)
	}
	if got := p.say(acSummary("robot-01", "r1", 1, 0.7)); got != "refused conflict" {
		t.Fatal(got)
	}
	swWaitFor(t, "the conflict", func() bool { return len(f.iss.of("conflict")) == 1 })
	if a := f.iss.of("action"); len(a) != 1 || !strings.Contains(f.iss.bodies[indexOf(f.iss.bodies, "distance_m")], "0.5") {
		t.Fatalf("%v", a)
	}
	if p.say(acSummary("robot-01", "r1", 1, 0.7)); len(f.iss.of("conflict")) > 1 {
		t.Fatal("the same conflict told twice")
	}
}

func indexOf(l []string, w string) int {
	for i, s := range l {
		if strings.Contains(s, w) {
			return i
		}
	}
	return 0
}

// The issuer recorded a batch and its answer was lost: sent again, recorded once.
func TestQ5_LostAnswerOfTheIssuer(t *testing.T) {
	f := newACFx(t)
	f.iss.lose = true
	_, stop := f.start()
	defer stop()
	p := f.peer()
	for i := 1; i <= 3; i++ {
		p.say(acSummary("robot-01", "r1", i, 0.1))
	}
	swWaitFor(t, "three", func() bool { return len(f.iss.of("action")) == 3 })
}

// T-Q6: nothing can be written: the agent does not say ok. A torn last line of a power cut was never acknowledged.
func TestQ6_NotStoredIsNotOk(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes anywhere")
	}
	f := newACFx(t)
	f.iss.away = true
	_, stop := f.start()
	p := f.peer()
	if got := p.say(acSummary("robot-01", "r1", 1, 0.1)); got != "ok" {
		t.Fatal(got)
	}
	acQueueAppend = func(*os.File, []byte) error { return errors.New("no space left on device") }
	got := p.say(acSummary("robot-01", "r1", 2, 0.1))
	acQueueAppend = acAppendSync
	if got != "retry not_stored" {
		t.Fatal(got)
	}
	if got := p.say(acSummary("robot-01", "r1", 2, 0.1)); got != "ok" {
		t.Fatal(got)
	}
	stop()
	q := filepath.Join(f.dir, "q", "queue")
	h, err := os.OpenFile(q, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = h.WriteString(`{"seq":9,"run":"r1","n":3,"h":"`)
	h.Close()
	f.iss.away = false
	_, stop = f.start()
	defer stop()
	p = f.peer()
	if got := p.say(acSummary("robot-01", "r1", 3, 0.1)); got != "ok" {
		t.Fatal(got)
	}
	swWaitFor(t, "three", func() bool { return len(f.iss.of("action")) == 3 })
}

// Bytes of the observer arrive at the issuer unchanged.
func TestAC_BytesUnchanged(t *testing.T) {
	f := newACFx(t)
	_, stop := f.start()
	defer stop()
	s := strings.Replace(acSummary("robot-01", "r1", 1, 0.5), `"detail":"complete:timeout"`, `"detail":"a\u003cb\u00e9 \"x\""`, 1)
	if got := f.peer().say(s); got != "ok" {
		t.Fatal(got)
	}
	swWaitFor(t, "it", func() bool { return len(f.iss.of("action")) == 1 })
	if b := f.iss.bodies[len(f.iss.bodies)-1]; b != s {
		t.Fatalf("\n%s\n%s", b, s)
	}
}

// T-AL-G: the observer's own gaps are taken, the agent's are not the observer's to send. link_lost is the observer's:
// it writes one every time it joins the robot's network again (design of the link check, 2026-12-22).
func TestAL_GapsOfTheObserver(t *testing.T) {
	f := newACFx(t)
	_, stop := f.start()
	defer stop()
	gap := func(n int, reason string) string {
		return fmt.Sprintf(`{"v":2,"entry":"gap","robot_id":"robot-01","robot_class":"diff_drive_amr","observer":{"run_id":"r1","n":%d,"build_info":"pail-build:v1:action_observer:0.2.11:-:-:-","config_sha256":"%s"},"gap":{"reason":"%s","count":"unknown","start_ms":1,"end_ms":2}}`,
			n, strings.Repeat("ab", 32), reason)
	}
	p := f.peer()
	for i, c := range []struct{ reason, want string }{{"link_lost", "ok"}, {"observer_overflow", "ok"}, {"observer_refused", "ok"},
		{"agent_down", "refused format"}, {"observer_lost", "refused format"}, {"observer_silent", "refused format"}, {"queue_full", "refused format"}} {
		if got := p.say(gap(i+1, c.reason)); got != c.want {
			t.Errorf("%s: %q, want %q", c.reason, got, c.want)
		}
		if c.want != "ok" {
			p = f.peer()
		}
	}
}

// T-SEC3: a peer outside the group is cut off. T-SEC4: another robot's name, and what is not a record, are refused.
func TestSEC34_WhoAndWhat(t *testing.T) {
	f := newACFx(t)
	_, stop := f.start()
	defer stop()
	p := f.peer()
	for line, want := range map[string]string{acSummary("robot-09", "r1", 1, 0.1): "refused robot", `{"v":2}`: "refused format", "hello": "refused format",
		strings.Replace(acSummary("robot-01", "r1", 1, 0.1), `"part":1`, `"part":1,"raw":"x"`, 1):                     "refused format",
		`{"v":2,"entry":"gap","robot_id":"robot-01","gap":{"reason":"queue_full","count":1,"start_ms":1,"end_ms":1}}`: "refused format"} {
		if got := p.say(line); got != want {
			t.Errorf("%.60s: %q, want %q", line, got, want)
			p = f.peer()
		}
	}
	if got := f.peer().say("x" + strings.Repeat("y", 17000)); got != "refused format" { // and the connection is closed
		t.Errorf("a line of 17,001 bytes: %q", got)
	}
	if info, err := os.Stat(f.sock); err != nil || info.Mode().Perm() != 0o660 {
		t.Fatalf("%v %v", info, err)
	}
	ln, err := net.Listen("unix", filepath.Join(f.dir, "b.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := net.Dial("unix", filepath.Join(f.dir, "b.sock"))
		if err == nil {
			time.Sleep(time.Second)
			c.Close()
		}
	}()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if swPeerInGroup(c, 54321) || !swPeerInGroup(c, os.Getgid()) {
		t.Fatal("the group of the peer is not read")
	}
}

// At most 20 records a second; the observer tries again.
func TestSEC_Rate(t *testing.T) {
	s := &acIntake{perSec: 20}
	at := time.Now()
	n := 0
	for i := 0; i < 50; i++ {
		if s.allow(at) {
			n++
		}
	}
	if n != 20 || !s.allow(at.Add(1100*time.Millisecond)) {
		t.Fatalf("%d in one second", n)
	}
}

// T-OFF1: no configuration file: no socket, no file, no goroutine, no record.
func TestOFF1_WithoutAConfigurationNothing(t *testing.T) {
	f := newACFx(t)
	_ = os.Remove(f.config)
	runtime.GC()
	base := runtime.NumGoroutine()
	r, stop := f.start()
	defer stop()
	time.Sleep(100 * time.Millisecond)
	if n := runtime.NumGoroutine(); n > base || !r.Off() {
		t.Fatalf("%d goroutines, %d before", n, base)
	}
	e, _ := os.ReadDir(f.dir)
	if len(e) != 0 || len(f.iss.recs) != 0 {
		t.Fatalf("%v %v", e, f.iss.recs)
	}
}

// A configuration that is wrong, or names a channel this version cannot measure: told once, nothing observed, no
// configuration handed over.
func TestAC_RefusedConfiguration(t *testing.T) {
	for name, c := range map[string][2]string{"wrong": {"kind: base_motion", "kind: flying"}, "other robot": {"robot_id: robot-01", "robot_id: robot-09"}} {
		t.Run(name, func(t *testing.T) {
			f := newACFx(t)
			_ = os.WriteFile(f.config, []byte(strings.Replace(acConfig, c[0], c[1], 1)), 0o600)
			_, stop := f.start()
			defer stop()
			swWaitFor(t, "the module record", func() bool { return len(f.iss.of("module")) == 1 })
			if m := f.iss.of("module")[0]["module"].(map[string]any); m["state"] != "config_rejected" || m["reason"] == "" {
				t.Fatalf("%v", m)
			}
			if _, err := os.Stat(f.sock); err == nil {
				t.Fatal("a socket is open")
			}
		})
	}
}

// --check-actions tells what is wrong before the start, and how much will be recorded.
func TestAC_Check(t *testing.T) {
	f := newACFx(t)
	var b strings.Builder
	env := func(k string) string { return map[string]string{"PAIL_ROBOT_ID": "robot-01"}[k] }
	if rc, taken := actionCheckCommand([]string{"--check-actions", f.config}, &b, env); rc != 0 || !taken || !strings.Contains(b.String(), "bytes") || !strings.Contains(b.String(), "base") {
		t.Fatalf("%d %s", rc, b.String())
	}
	b.Reset()
	_ = os.WriteFile(f.config, []byte(strings.Replace(acConfig, "basis: measured", "basis: sure", 1)), 0o600)
	if rc, _ := actionCheckCommand([]string{"--check-actions", f.config}, &b, env); rc != 2 || !strings.Contains(b.String(), "sure") {
		t.Fatalf("%d %s", rc, b.String())
	}
	if rc, _ := actionCheckCommand([]string{"--check-actions", f.config + "x"}, &b, env); rc != 2 {
		t.Fatal(rc)
	}
	if rc, _ := actionCheckCommand([]string{"--check-actions", "a", "b"}, &b, env); rc != 64 {
		t.Fatal(rc)
	}
	if _, taken := actionCheckCommand(nil, &b, env); taken {
		t.Fatal("a normal start was taken")
	}
}
