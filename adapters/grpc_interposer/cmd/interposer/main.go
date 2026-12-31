// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// pail-interposer — the gRPC interposer (spec/SKILLS.md): requester → PAIL → robot.
//
// Three ends: a requester-facing gRPC server whose every method goes through the
// treatment table (interposer.yaml), a client to the robot (viam-server), and a
// client to the PAIL agent endpoint (token poll, reports, attestation). The gate
// is libpail_gate over cgo; this binary never judges (contract I-2).
//
// Sessions are the Viam form of the lease and the deadman (G-ADP-17): the
// interposer holds ONE session with the robot, alive exactly while a PAIL permit
// is, and heartbeats it. The requester's session calls are answered locally and
// never forwarded. Permit end → heartbeats stop (the robot's own safety monitor
// stops the base) and an explicit Stop is sent (safe_state: stop_zero_twist).
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"gopkg.in/yaml.v3"

	basepb "go.viam.com/api/component/base/v1"
	robotpb "go.viam.com/api/robot/v1"

	tokenv1 "github.com/glowfly/pail/services/proto/tokenv1"

	"github.com/glowfly/pail/adapters/grpc_interposer/internal/agent"
	"github.com/glowfly/pail/adapters/grpc_interposer/internal/gate"
	"github.com/glowfly/pail/adapters/grpc_interposer/internal/gate/abi"
	"github.com/glowfly/pail/adapters/grpc_interposer/internal/hold"
	"github.com/glowfly/pail/adapters/grpc_interposer/internal/proxy"
	"github.com/glowfly/pail/adapters/grpc_interposer/internal/table"
)

const exitConfig = 78 // EX_CONFIG, as every PAIL preflight refusal

// executableSafeStates is what this adapter can DO on revocation (SK-5):
// stop_zero_twist = BaseService.Stop on the configured base.
var executableSafeStates = []string{"stop_zero_twist"}

// observedFeeds is what this adapter observes (SK-5): the robot link only.
var observedFeeds = []string{"safety_feed"}

type gateLog struct {
	mu sync.Mutex
	f  *os.File
}

func (g *gateLog) line(kind string, kv map[string]any) {
	if g == nil || g.f == nil {
		return
	}
	kv["t_ms"] = time.Now().UnixMilli()
	kv["kind"] = kind
	b, _ := json.Marshal(kv)
	g.mu.Lock()
	defer g.mu.Unlock()
	_, _ = g.f.Write(append(b, '\n'))
}

// registryShape is the slice of skills.<robot_class>.yaml this preflight reads —
// the library parses the same file strictly; here only the S33 questions are asked.
type registryShape struct {
	RobotClass string `yaml:"robot_class"`
	Skills     []struct {
		Name      string   `yaml:"name"`
		Envelope  []string `yaml:"envelope"`
		Feeds     []string `yaml:"feeds"`
		SafeState string   `yaml:"safe_state"`
	} `yaml:"skills"`
}

func subset(a, b []string) (missing []string) {
	have := map[string]struct{}{}
	for _, x := range b {
		have[x] = struct{}{}
	}
	for _, x := range a {
		if _, ok := have[x]; !ok {
			missing = append(missing, x)
		}
	}
	sort.Strings(missing)
	return
}

// preflightS33 (the interposer's copy of the ROS node's S33 preflight):
// every table skill is a registry row, every envelope name is one this table
// measures (step.max_duration_s is the deadline's), every feed is observed,
// every safe_state executable. Production refuses; dev warns.
func preflightS33(tb *table.Table, skillsFile string, production bool) {
	b, err := os.ReadFile(skillsFile)
	if err != nil {
		log.Printf("PAIL PREFLIGHT %s: S33 skill registry %s: %v", ternary(production, "FAIL", "WARN"), skillsFile, err)
		if production {
			os.Exit(exitConfig)
		}
		return
	}
	var reg registryShape
	if err := yaml.Unmarshal(b, &reg); err != nil {
		log.Printf("PAIL PREFLIGHT FAIL: S33 skill registry %s does not parse: %v", skillsFile, err)
		os.Exit(exitConfig)
	}
	var names, envelope, feeds, safe []string
	for _, r := range reg.Skills {
		names = append(names, r.Name)
		envelope = append(envelope, r.Envelope...)
		feeds = append(feeds, r.Feeds...)
		safe = append(safe, r.SafeState)
	}
	measures := append(tb.MeasureNames(), "step.max_duration_s")
	var bad []string
	if m := subset(tb.Skills(), names); len(m) > 0 {
		bad = append(bad, "table skills not in the registry: "+strings.Join(m, ","))
	}
	if m := subset(envelope, measures); len(m) > 0 {
		bad = append(bad, "registry envelope names this table does not measure: "+strings.Join(m, ","))
	}
	if m := subset(feeds, observedFeeds); len(m) > 0 {
		bad = append(bad, "registry feeds this adapter does not observe: "+strings.Join(m, ","))
	}
	if m := subset(safe, executableSafeStates); len(m) > 0 {
		bad = append(bad, "registry safe_state this adapter cannot execute: "+strings.Join(m, ","))
	}
	if len(bad) > 0 {
		log.Printf("PAIL PREFLIGHT %s: S33 %s", ternary(production, "FAIL", "WARN"), strings.Join(bad, "; "))
		if production {
			os.Exit(exitConfig)
		}
		return
	}
	log.Printf("PAIL PREFLIGHT: S33 OK skill registry %s (%d rows) — table skills %v ⊆ registry, envelope ⊆ measures %v, feeds ⊆ %v, safe_state ⊆ %v",
		skillsFile, len(reg.Skills), tb.Skills(), measures, observedFeeds, executableSafeStates)
}

func ternary(c bool, a, b string) string {
	if c {
		return a
	}
	return b
}

// viamRobot is the robot side of the hold (internal/hold) in Viam's API: the
// session, its heartbeat, a read-only probe of the link, and Stop on the base
// this interposer serves. Its calls carry no credentials: this edition expects
// a robot that accepts them on an isolated robot network.
type viamRobot struct {
	robot robotpb.RobotServiceClient
	base  basepb.BaseServiceClient
	name  string
}

func (v viamRobot) StartSession(ctx context.Context) (string, time.Duration, error) {
	r, err := v.robot.StartSession(ctx, &robotpb.StartSessionRequest{})
	if err != nil {
		return "", 0, err
	}
	if r.GetId() == "" {
		return "", 0, errors.New("the robot answered StartSession without a session id")
	}
	window := r.GetHeartbeatWindow().AsDuration()
	if window <= 0 {
		window = 2 * time.Second
	}
	return r.GetId(), window, nil
}

func (v viamRobot) Heartbeat(ctx context.Context, id string) error {
	_, err := v.robot.SendSessionHeartbeat(ctx, &robotpb.SendSessionHeartbeatRequest{Id: id})
	return err
}

func (v viamRobot) Probe(ctx context.Context) error {
	_, err := v.robot.ResourceNames(ctx, &robotpb.ResourceNamesRequest{})
	return err
}

// Stop is the safe state stop_zero_twist. Without a session it is sent without
// a session header rather than with an empty one.
func (v viamRobot) Stop(ctx context.Context, sid string) error {
	if sid != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, proxy.SessionIDHeader, sid)
	}
	_, err := v.base.Stop(ctx, &basepb.StopRequest{Name: v.name})
	return err
}

// defaultBuildInfo is the attestation build_info of a binary that was not told
// its version: it names the component and claims no version.
const defaultBuildInfo = "pail-build:v1:pep_gate:grpc-interposer-unversioned:-:-:-"

// measureChunk is how much of the executable is read and hashed at a time.
const measureChunk = 64 << 10

// selfMeasurement is the SHA-256 of this executable, for attestation. It asks
// the operating system which file is running; the name the process was started
// with (os.Args[0]) is not a path when the binary was found on PATH.
func selfMeasurement() ([sha256.Size]byte, error) {
	exe, err := os.Executable()
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return fileSHA256(exe)
}

// fileSHA256 is the SHA-256 of the bytes of a file, read and hashed one piece at
// a time: the file is never in memory whole.
func fileSHA256(path string) ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	f, err := os.Open(path)
	if err != nil {
		return sum, err
	}
	defer f.Close()
	h := sha256.New()
	piece := make([]byte, measureChunk)
	for {
		n, err := f.Read(piece)
		if n > 0 {
			h.Write(piece[:n])
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return sum, err
		}
	}
	h.Sum(sum[:0])
	return sum, nil
}

// unsupportedMode refuses a gate mode this edition does not implement. Under
// `observe` the adapter contract has an adapter forward every command and record
// what the gate would have blocked; this edition has no observe mode, and running
// such a policy as an enforcing proxy that records nothing would be neither.
func unsupportedMode(gateMode string) error {
	switch gateMode {
	case "enforce":
		return nil
	case "observe":
		return errors.New("the policy asks for gate_mode observe, and this edition of the interposer has no observe mode; use an enforce policy")
	}
	return fmt.Errorf("the gate reports gate_mode %q, which this interposer does not know", gateMode)
}

func decisionOf(state string) tokenv1.Decision {
	switch state {
	case "PERMIT":
		return tokenv1.Decision_PERMIT
	case "ESTOP":
		return tokenv1.Decision_ESTOP
	}
	return tokenv1.Decision_BLOCK
}

func main() {
	listen := listenFlag
	upstream := flag.String("upstream", "127.0.0.1:8080", "viam-server address (internal network)")
	agentAddr := flag.String("agent", "127.0.0.1:50051", "PAIL agent endpoint (TokenService)")
	robotID := flag.String("robot-id", "robot-1", "robot id")
	baseName := flag.String("base", "base1", "viam base component name (safe_state Stop target)")
	policy := flag.String("policy", "/etc/pail/policy.yaml", "policy.yaml")
	keyring := flag.String("keyring", "/etc/pail/keys/keyring.json", "keyring.json")
	tablePath := flag.String("table", "/etc/pail/interposer.yaml", "treatment table")
	skillsDir := flag.String("skills-dir", "/etc/pail", "directory of skills.<robot_class>.yaml")
	robotClass := flag.String("robot-class", "viam_base", "robot class (registry file)")
	gateLogPath := flag.String("gate-log", "", "NDJSON gate log (outcomes, sessions, stops)")
	buildInfo := flag.String("build-info", defaultBuildInfo, "attestation build_info (pail-build:v1:pep_gate:<version>:-:-:-)")
	attestEvery := flag.Duration("attest-interval", 60*time.Second, "attestation period")
	recheck := flag.Duration("recheck", 100*time.Millisecond, "token poll / tick period")
	flag.Parse()

	production := os.Getenv("PAIL_PROFILE") != "dev"
	for _, line := range plaintextNotices(production, *listen, *upstream, *agentAddr) {
		log.Print(line)
	}

	tb, err := table.Load(*tablePath)
	if err != nil {
		log.Printf("PAIL PREFLIGHT FAIL: treatment table: %v", err)
		os.Exit(exitConfig)
	}
	if err := tb.Validate(); err != nil {
		log.Printf("PAIL PREFLIGHT FAIL: treatment table: %v", err)
		os.Exit(exitConfig)
	}
	skillsFile := fmt.Sprintf("%s/skills.%s.yaml", strings.TrimRight(*skillsDir, "/"), *robotClass)
	preflightS33(tb, skillsFile, production)

	var glog *gateLog
	if *gateLogPath != "" {
		f, err := os.OpenFile(*gateLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
		if err != nil {
			log.Fatalf("gate log: %v", err)
		}
		glog = &gateLog{f: f}
	}

	g, err := gate.New(gate.Config{RobotID: *robotID, PolicyPath: *policy, KeyringPath: *keyring, SkillsFile: skillsFile, RobotClass: *robotClass})
	if err != nil {
		log.Printf("PAIL PREFLIGHT FAIL: libpail_gate: %v", err)
		os.Exit(exitConfig)
	}
	defer g.Close()
	info := g.Info()
	log.Printf("libpail_gate abi=%d gate_mode=%s keys=%d keyring_mode=%s keyring_error=%q", info.GetAbiVersion(), info.GetGateMode(), info.GetKeys(), info.GetKeyringMode(), info.GetKeyringError())
	if production && info.GetKeyringError() != "" {
		log.Printf("PAIL PREFLIGHT FAIL: no trust anchor: %s", info.GetKeyringError())
		os.Exit(exitConfig)
	}

	if err := unsupportedMode(info.GetGateMode()); err != nil {
		log.Printf("PAIL PREFLIGHT FAIL: %v", err)
		os.Exit(exitConfig)
	}
	measurement, selfErr := selfMeasurement()
	if selfErr != nil {
		// Attestation is evidence the ledger expects from an enforcing component. A
		// production interposer that cannot measure itself does not start silently
		// without it.
		log.Printf("PAIL PREFLIGHT %s: self-measurement for attestation is not possible: %v", ternary(production, "FAIL", "WARN"), selfErr)
		if production {
			os.Exit(exitConfig)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	up, err := grpc.NewClient(*upstream, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Fatalf("upstream: %v", err)
	}
	defer up.Close()
	ag, err := agent.Dial(ctx, *agentAddr, *robotID)
	if err != nil {
		log.Fatalf("agent: %v", err)
	}
	defer ag.Close()

	// The hold on the robot: the session of the permit, the safe-state Stop, and
	// the gate every judged command passes before it is sent. The wrapped gate
	// keeps the hold in step with every outcome, in decision order.
	h := hold.New(viamRobot{robot: robotpb.NewRobotServiceClient(up), base: basepb.NewBaseServiceClient(up), name: *baseName}, glog.line)
	wg := hold.Wrap(ctx, g, h)

	// onOutcome is the one place every gate outcome passes on its way out: the
	// gate log and the report. (The permit edge — session and Stop — was applied
	// by the wrapped gate when the outcome was decided.)
	onOutcome := func(path string, o *abi.Outcome) {
		if o == nil {
			return
		}
		glog.line("outcome", map[string]any{"path": path, "state": o.GetState(), "reason": o.GetReason(), "detail": o.GetDetail(),
			"forward": o.GetForward(), "report": o.GetReport(), "permit_active": o.GetPermitActive(), "step_active": o.GetStepActive(),
			"step_complete": o.GetStepComplete(), "fatal": o.GetFatal(), "mode": o.GetEffectiveMode()})
		if o.GetReport() {
			ag.Report(&tokenv1.ReportDecisionRequest{ChainId: o.GetReportChainId(), TokenId: o.GetReportTokenId(),
				Decision: decisionOf(o.GetState()), ReasonCode: o.GetReason(), StepComplete: o.GetStepComplete(),
				Fatal: o.GetFatal(), EffectiveMode: o.GetEffectiveMode(), Detail: o.GetDetail()})
		}
	}

	px := proxy.New(proxy.Deps{
		Table: tb, Gate: wg, Hold: h, Component: *baseName, Upstream: up,
		ReportHealthy: ag.ReportHealthy,
		OnOutcome: func(oc proxy.Outcome) {
			glog.line("command", map[string]any{"method": oc.Method, "skill": oc.Skill, "measured": oc.Measured, "forward": oc.Forward})
			onOutcome("command", oc.Out)
		},
		OnComplete: func(oc proxy.Outcome) { onOutcome("complete", oc.Out) },
		OnPanic: func(rec any) {
			// The state of this process is no longer trusted: stop the robot and forward
			// nothing judged until the process is restarted.
			log.Printf("PAIL FAULT: a handler panicked (%v): the robot is stopped and judged commands are refused until restart", rec)
			h.Fault(ctx, hold.FaultPanic, fmt.Sprint(rec))
		},
		Log: glog.line,
	})

	var tokenErrs, tickErrs atomic.Int64
	go ag.TokenLoop(ctx, *recheck, func(v *agent.TokenView) {
		if err := wg.SetToken(v.Reachable, v.Resp); err != nil && tokenErrs.Add(1) == 1 {
			log.Printf("PAIL FAULT: the gate did not take the token view: %v — the robot is stopped until it does (further errors are counted, not logged)", err)
		}
	})
	go ag.ReportLoop(ctx)
	if selfErr == nil {
		go ag.AttestLoop(ctx, "pep_gate", *buildInfo, measurement, *attestEvery)
	}
	// The heartbeat doubles as the safety feed, and the feed says one thing: the
	// robot link answered (level OK, source VIAM_LINK). A link that does not answer
	// is not reported, so the feed goes absent and the gate treats it as stale.
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(hold.Period(h.Window())):
			}
			answered := h.Beat(ctx)
			if o, err := wg.Link(answered, time.Now().UnixMilli()); err == nil && o.GetState() != "" {
				onOutcome("safety", o)
			}
		}
	}()
	go func() {
		t := time.NewTicker(*recheck)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			to, err := wg.Tick(time.Now().UnixMilli())
			if err != nil {
				if tickErrs.Add(1) == 1 {
					log.Printf("PAIL FAULT: the gate could not be ticked: %v — no deadline and no recheck is applied; the robot is stopped until a tick succeeds (further errors are counted, not logged)", err)
				}
				continue
			}
			if r := to.GetRecheck(); r != nil && r.GetState() != "" {
				onOutcome("recheck", r)
			}
			if s := to.GetStep(); s != nil && (s.GetFired() || s.GetState() != "") {
				onOutcome("step", s)
			}
		}
	}()

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	srv := grpc.NewServer(px.ServerOptions()...)
	log.Printf("pail-interposer serving %s → %s (agent %s, table %s, %d methods, robot_class %s)", *listen, *upstream, *agentAddr, *tablePath, len(tb.Methods), *robotClass)
	stopped := make(chan struct{}) // closed once the last Stop after shutdown was sent
	go func() {
		<-ctx.Done()
		// Shutdown executes the safe state first: Stop, the session forgotten,
		// nothing judged forwarded any more. Calls in flight get a bounded time.
		h.Shutdown(context.Background())
		done := make(chan struct{})
		go func() { srv.GracefulStop(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			srv.Stop()
		}
		// 0.2.8 (list row 36): a command still in flight at the first Stop may have taken effect after it.
		h.StopAfterShutdown(context.Background())
		close(stopped)
	}()
	if err := srv.Serve(ln); err != nil {
		log.Printf("serve: %v", err)
	}
	if ctx.Err() != nil {
		// Serve returns when GracefulStop/Stop finished; the last Stop is sent after that. Wait for it before the
		// deferred closes take the robot connection down (review of 0.2.8 batch 2, finding 1).
		<-stopped
	}
}
