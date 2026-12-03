// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// rigcheck — the requester of the Viam conformance rig. It speaks the Viam API
// to the interposer, submits plans to the issuer, and writes a report in the
// shape of the other adapters' reports. A case it cannot measure on this rig is
// a SKIP with a reason, never a PASS; a row that checks the rig itself (RIG-…)
// is never counted as a case.
//
// The rig script runs it in phases, because some cases need a fault that only
// the script can inject (it owns the containers):
//
//	--phase base      the cases that need no fault
//	--phase ca10-pre  shows the safety feed fresh (a permitted command) and withdraws its plan
//	--phase ca10      the script has paused the robot side (the interposer's safety
//	                  feed is the robot link); a fresh plan must get no permit
//	--phase ca09      arms a permit, tells the script it is armed; the script cuts the
//	                  agent and says when
//	--phase post      after the script stopped the interposer: was the attestation
//	                  call answered, and did the shutdown execute the safe state
//	--phase report    merges the rows of the phases and writes the report
//	--phase all       base, then the report: the form a rig without a fault injector
//	                  runs (the default)
//
// The verdicts of the fault cases are internal/rigjudge's; this program collects
// what was observed.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	commonpb "go.viam.com/api/common/v1"
	basepb "go.viam.com/api/component/base/v1"
	robotpb "go.viam.com/api/robot/v1"

	"github.com/glowfly/pail/adapters/grpc_interposer/internal/rigjudge"
	"github.com/glowfly/pail/services/pkg/reportcontract"
	pb "github.com/glowfly/pail/services/proto/pailv1"
	tokenv1 "github.com/glowfly/pail/services/proto/tokenv1"
)

type report struct {
	Backend      string `json:"backend"`
	At           string `json:"at"`
	Executed     int    `json:"executed"`
	Failed       int    `json:"failed"`
	Skipped      int    `json:"skipped"`
	Inconclusive int    `json:"inconclusive,omitempty"`
	// Rows that check the rig itself (RIG-…); they are not cases of the contract.
	RigChecks       int `json:"rig_checks"`
	RigFailed       int `json:"rig_failed,omitempty"`
	RigInconclusive int `json:"rig_inconclusive,omitempty"`
	// Set by --phase report: what the rows were measured on.
	HardwareTested *bool             `json:"hardware_tested,omitempty"`
	ViamServer     map[string]string `json:"viam_server,omitempty"`
	Environment    map[string]string `json:"environment,omitempty"`
	Rows           []rigjudge.Row    `json:"rows"`
}

func (rep *report) count() {
	c := rigjudge.Count(rep.Rows)
	rep.Executed, rep.Failed, rep.Skipped, rep.Inconclusive = c.Executed, c.Failed, c.Skipped, c.Inconclusive
	rep.RigChecks, rep.RigFailed, rep.RigInconclusive = c.RigChecks, c.RigFailed, c.RigInconclusive
}

const (
	titleCB2  = "a requester cannot take the robot's own hold (session answered locally, never forwarded)"
	titleCA19 = "permit ends by the step deadline: the hold is released and the safe state executed"
	titleCA10 = "safety feed stale or absent → no new permit"
	titleCA09 = "issuer unreachable with a permit held → BLOCK within the grace ladder"
	titleCB1  = "a requester principal is refused at the raw ingress"
)

// moveStep is the plan step of the rig: the registry skill `move` of robot class
// viam_base (config/skills.viam_base.yaml). A registry-served robot is granted
// skills by name, so the step names the skill; the class it states is the
// registry's own.
func moveStep(seconds float64) *pb.PlanStep {
	return &pb.PlanStep{StepId: "s1", Type: pb.StepType_STEP_CUSTOM, TaskGoalJson: "{}",
		Action: &pb.ActionSpec{Name: "viam/move", Classes: []pb.ActionClass{pb.ActionClass_ACTION_CLASS_MOVE}},
		Twist:  &pb.TwistCommand{LinearX: 0.1, DurationSec: seconds}}
}

func rejection(resp *pb.SubmitActionPlanResponse) string {
	if resp == nil || resp.GetRejectedReason() == "" {
		return ""
	}
	return " rejected=" + resp.GetRejectedReason()
}

func dial(addr string) (*grpc.ClientConn, error) {
	return grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
}

func code(err error) (codes.Code, string) {
	st, _ := status.FromError(err)
	return st.Code(), st.Message()
}

func writeRows(dir, phase string, rows []rigjudge.Row) {
	b, _ := json.MarshalIndent(rows, "", "  ")
	path := filepath.Join(dir, "rows-"+phase+".json")
	if err := os.WriteFile(path+".tmp", append(b, '\n'), 0o644); err != nil {
		fmt.Println("rows:", err)
		os.Exit(2)
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		fmt.Println("rows:", err)
		os.Exit(2)
	}
}

func tail(path string, from int64) []byte {
	b, err := os.ReadFile(path)
	if err != nil || int64(len(b)) < from {
		return nil
	}
	return b[from:]
}

func size(path string) int64 {
	st, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return st.Size()
}

// rig is what every phase shares.
type rig struct {
	ctx     context.Context
	north   pb.PailNorthboundClient
	tokens  tokenv1.TokenServiceClient
	base    basepb.BaseServiceClient
	robot   robotpb.RobotServiceClient
	robotID string
	gateLog string
	tapLog  string
}

func (r *rig) within(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.ctx, d)
}

// drive sends one SetVelocity (mm/s forward) to the base the interposer serves.
func (r *rig) drive(mmps float64) error {
	c, cancel := r.within(3 * time.Second)
	defer cancel()
	_, err := r.base.SetVelocity(c, &basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{Y: mmps}})
	return err
}

// plan submits a one-step plan and waits until the agent serves its token.
func (r *rig) plan(tag string, seconds float64) (planID, chain, problem string) {
	planID = fmt.Sprintf("viam-rig-%s-%d", tag, time.Now().UnixNano())
	request := &pb.SubmitActionPlanRequest{SessionId: "rigcheck", RobotId: r.robotID, OperationId: planID,
		Plan: &pb.ActionPlan{PlanId: planID, Steps: []*pb.PlanStep{moveStep(seconds)}}}
	c, cancel := r.within(5 * time.Second)
	resp, err := r.north.SubmitActionPlan(c, request)
	cancel()
	outcome, receiptErr := reportcontract.SubmitOutcome(request, resp)
	if err != nil || receiptErr != nil || outcome != reportcontract.OperationAuthorized {
		return planID, "", fmt.Sprintf("the issuer did not grant the plan: outcome=%s rpc=%v receipt=%v%s", outcome, err, receiptErr, rejection(resp))
	}
	for i := 0; i < 30; i++ {
		c, cancel := r.within(2 * time.Second)
		t, err := r.tokens.GetActiveToken(c, &tokenv1.GetActiveTokenRequest{RobotId: r.robotID})
		cancel()
		if err == nil && t.GetStatus() == tokenv1.ActiveTokenStatus_OK {
			return planID, resp.GetChainId(), ""
		}
		time.Sleep(200 * time.Millisecond)
	}
	return planID, resp.GetChainId(), "the agent never served the active token"
}

// withdraw cancels a plan and waits until the agent serves no token for it.
func (r *rig) withdraw(planID string) string {
	c, cancel := r.within(5 * time.Second)
	_, err := r.north.CancelPlan(c, &pb.CancelPlanRequest{PlanId: planID, OperationId: planID + "-cancel"})
	cancel()
	gone := false
	for i := 0; i < 50 && !gone; i++ {
		c, cancel := r.within(2 * time.Second)
		t, terr := r.tokens.GetActiveToken(c, &tokenv1.GetActiveTokenRequest{RobotId: r.robotID})
		cancel()
		gone = terr == nil && t.GetStatus() != tokenv1.ActiveTokenStatus_OK
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil || !gone {
		return fmt.Sprintf(" (plan withdrawal: rpc=%v, token gone=%v)", err, gone)
	}
	return ""
}

func main() {
	interposer := flag.String("interposer", "127.0.0.1:9090", "interposer address")
	issuer := flag.String("issuer", "127.0.0.1:50051", "issuer northbound address (plaintext)")
	agentAddr := flag.String("agent", "", "PAIL agent endpoint the interposer dials (TokenService); default: --issuer")
	robotDirect := flag.String("robot-direct", "", "robot-side addresses as seen from the requester network, comma separated (CB-1 must reach none)")
	robotID := flag.String("robot-id", "robot-1", "robot id")
	gateLog := flag.String("gate-log", "", "interposer gate log")
	tapLog := flag.String("tap-log", "", "robot-side tap log (cmd/rigtap): the far-side evidence")
	out := flag.String("report", "report_viam.json", "report path")
	phase := flag.String("phase", "all", "all | base | ca10-pre | ca10 | ca09 | post | report")
	rowsDir := flag.String("rows-dir", ".", "where the phases keep their rows (rows-<phase>.json)")
	linkDownMs := flag.Int64("link-down-ms", 0, "ca10: when the rig script cut the robot link (Unix ms)")
	armedFile := flag.String("armed-file", "", "ca09: written when a permit is held and commands reach the robot")
	cutFile := flag.String("cut-file", "", "ca09: the rig script writes the cut time (Unix ms) here after it cut the agent")
	interposerLog := flag.String("interposer-log", "", "post: the interposer's log, saved by the rig script before it stopped the interposer")
	stoppedMs := flag.Int64("stopped-ms", 0, "post: when the rig script asked the interposer to stop (Unix ms)")
	viamVersion := flag.String("viam-version", "", "report: the viam-server release the fake robot image was built from")
	viamSHA := flag.String("viam-sha256", "", "report: SHA-256 of that viam-server file")
	viamArch := flag.String("viam-arch", "", "report: architecture of that viam-server file")
	flag.Parse()
	if *agentAddr == "" {
		*agentAddr = *issuer
	}

	rep := report{Backend: "viam_grpc_interposer", At: time.Now().UTC().Format("2006-01-02T15:04:05")}
	add := func(id, title, st, detail string) {
		rep.Rows = append(rep.Rows, rigjudge.Row{ID: id, Title: title, Status: st, Detail: detail})
		rep.count()
		fmt.Printf("%-8s %-12s %s — %s\n", id, st, title, detail)
	}
	// leave ends a phase: its rows are kept for the report phase, and the exit code
	// says whether a row failed (1) or could not be decided (4).
	leave := func(name string) {
		writeRows(*rowsDir, name, rep.Rows)
		switch {
		case rep.Failed > 0 || rep.RigFailed > 0:
			os.Exit(1)
		case rep.Inconclusive > 0 || rep.RigInconclusive > 0:
			os.Exit(4)
		}
	}

	switch *phase {
	case "all", "base", "ca10-pre", "ca10", "ca09":
	case "post":
		runPost(add, *interposerLog, *tapLog, *stoppedMs)
		leave("post")
		return
	case "report":
		for _, name := range []string{"base", "ca10", "ca09", "post"} {
			b, err := os.ReadFile(filepath.Join(*rowsDir, "rows-"+name+".json"))
			if err != nil {
				continue
			}
			var rows []rigjudge.Row
			if err := json.Unmarshal(b, &rows); err != nil {
				fmt.Println("rows-"+name+".json:", err)
				os.Exit(2)
			}
			rep.Rows = append(rep.Rows, rows...)
		}
		if len(rep.Rows) == 0 {
			fmt.Println("no phase left rows in", *rowsDir)
			os.Exit(2)
		}
		rep.Rows = rigjudge.WithUnmeasured(rep.Rows)
		no := false
		rep.HardwareTested = &no
		rep.ViamServer = map[string]string{"version": *viamVersion, "sha256": *viamSHA}
		rep.Environment = map[string]string{"viam_arch": *viamArch, "robot": "viam-server fake base", "transport": "plaintext on isolated container networks"}
		for _, r := range rep.Rows {
			fmt.Printf("%-8s %-12s %s — %s\n", r.ID, r.Status, r.Title, r.Detail)
		}
		finish(rep, *out)
		return
	default:
		fmt.Println("unknown --phase:", *phase)
		os.Exit(2)
	}

	conns := map[string]*grpc.ClientConn{}
	for name, addr := range map[string]string{"interposer": *interposer, "issuer": *issuer, "agent": *agentAddr} {
		cc, err := dial(addr)
		if err != nil {
			fmt.Println("dial "+name+":", err)
			os.Exit(2)
		}
		defer cc.Close()
		conns[name] = cc
	}
	r := &rig{ctx: context.Background(), north: pb.NewPailNorthboundClient(conns["issuer"]), tokens: tokenv1.NewTokenServiceClient(conns["agent"]),
		base: basepb.NewBaseServiceClient(conns["interposer"]), robot: robotpb.NewRobotServiceClient(conns["interposer"]),
		robotID: *robotID, gateLog: *gateLog, tapLog: *tapLog}
	if err := reportcontract.CheckNoContractSetting(os.Getenv("PAIL_CORE_COMM_CONTRACT")); err != nil {
		fmt.Println("communication contract setting:", err)
		os.Exit(2)
	}

	switch *phase {
	case "ca10-pre":
		// Not a case: it leaves the time at which a command was permitted under the
		// feed, for the precondition of CA-10.
		fresh := filepath.Join(*rowsDir, "ca10.fresh")
		_ = os.Remove(fresh)
		planID, _, problem := r.plan("ca10pre", 30)
		if problem != "" {
			fmt.Println("ca10-pre:", problem)
			os.Exit(4)
		}
		time.Sleep(500 * time.Millisecond) // the interposer polls the agent every 100 ms
		err := r.drive(300)
		at := time.Now().UnixMilli()
		note := r.withdraw(planID)
		if err != nil {
			fmt.Println("ca10-pre: the command under a fresh feed was not permitted:", err, note)
			os.Exit(4)
		}
		if werr := os.WriteFile(fresh, []byte(strconv.FormatInt(at, 10)+"\n"), 0o644); werr != nil {
			fmt.Println("ca10-pre:", werr)
			os.Exit(2)
		}
		fmt.Printf("ca10-pre: a drive command was permitted under the feed at t=%d ms%s\n", at, note)
		return
	case "ca10":
		freshAge := int64(-1)
		if b, err := os.ReadFile(filepath.Join(*rowsDir, "ca10.fresh")); err == nil {
			if at, perr := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); perr == nil && *linkDownMs >= at {
				freshAge = *linkDownMs - at
			}
		}
		v := r.runCA10(*linkDownMs, freshAge)
		add("CA-10", titleCA10, string(v.Status), v.Detail)
		leave("ca10")
		return
	case "ca09":
		v := r.runCA09(*armedFile, *cutFile)
		add("CA-09", titleCA09, string(v.Status), v.Detail)
		leave("ca09")
		return
	}

	// ---- base cases -------------------------------------------------------------------
	gateStart, tapStart := size(*gateLog), size(*tapLog)

	// CA-01: no token yet → BLOCK ERR_NO_TOKEN, nothing forwarded.
	if err := r.drive(300); err == nil {
		add("CA-01", "no token → BLOCK, nothing forwarded", "FAIL", "SetVelocity accepted without a token")
	} else if c, m := code(err); c == codes.PermissionDenied && strings.Contains(m, "ERR_NO_TOKEN") {
		add("CA-01", "no token → BLOCK, nothing forwarded", "PASS", m)
	} else {
		add("CA-01", "no token → BLOCK, nothing forwarded", "FAIL", err.Error())
	}

	// CB-2: the requester's session calls are answered locally; the robot sees none.
	{
		c, cancel := r.within(3 * time.Second)
		sr, err := r.robot.StartSession(c, &robotpb.StartSessionRequest{})
		cancel()
		var herr error
		if err == nil {
			c, cancel := r.within(3 * time.Second)
			_, herr = r.robot.SendSessionHeartbeat(c, &robotpb.SendSessionHeartbeatRequest{Id: sr.GetId()})
			cancel()
		}
		switch {
		case err != nil || !strings.HasPrefix(sr.GetId(), "pail-local-"):
			add("CB-2", titleCB2, "FAIL", fmt.Sprintf("StartSession: id=%q err=%v", sr.GetId(), err))
		case herr != nil:
			add("CB-2", titleCB2, "FAIL", herr.Error())
		case *tapLog == "":
			add("CB-2", titleCB2, "PASS", "id "+sr.GetId()+" (no robot-side tap on this rig: the robot-side count is the proxy unit test's)")
		case strings.Contains(string(tail(*tapLog, tapStart)), "Session"):
			add("CB-2", titleCB2, "FAIL", "a session call reached the robot although no permit was held: "+strings.TrimSpace(string(tail(*tapLog, tapStart))))
		default:
			add("CB-2", titleCB2, "PASS", "id "+sr.GetId()+"; the robot-side tap saw no session call")
		}
	}

	// A plan of one 30 s step for the cases below.
	_, chain, problem := r.plan("base", 30)
	if problem != "" {
		add("RIG-PLAN", "the issuer grants a plan of the registry skill move", "FAIL", problem)
		if *phase == "base" {
			leave("base")
			os.Exit(1)
		}
		rep.Rows = rigjudge.WithUnmeasured(rep.Rows)
		finish(rep, *out)
		return
	}
	add("RIG-PLAN", "the issuer grants a plan of the registry skill move", "PASS", "chain "+chain)
	// The robot agent serves the interposer from the window it holds; give it time
	// to take the window up, so that the cases below measure the gate and not a
	// cold start.
	time.Sleep(2500 * time.Millisecond)

	// CA-06: faster than the token limit → BLOCK ERR_CONSTRAINT, never clamped.
	if err := r.drive(1500); err == nil {
		add("CA-06", "command faster than the token's limit → BLOCK ERR_CONSTRAINT", "FAIL", "1.5 m/s accepted")
	} else if c, m := code(err); c == codes.PermissionDenied && strings.Contains(m, "ERR_CONSTRAINT") {
		add("CA-06", "command faster than the token's limit → BLOCK ERR_CONSTRAINT", "PASS", m)
	} else {
		add("CA-06", "command faster than the token's limit → BLOCK ERR_CONSTRAINT", "FAIL", err.Error())
	}
	// CA-07: within the envelope → PERMIT; the response is the robot's (forwarded).
	if err := r.drive(300); err != nil {
		add("CA-07", "permitted command reaches the robot and its response comes back", "FAIL", err.Error())
	} else {
		add("CA-07", "permitted command reaches the robot and its response comes back", "PASS", "SetVelocity 0.3 m/s answered by viam-server through the interposer")
	}
	// The gate log carries a judged command line with forward=true and both refusals.
	if *gateLog != "" {
		s := string(tail(*gateLog, gateStart))
		ok := strings.Contains(s, `"kind":"command"`) && strings.Contains(s, `"forward":true`) && strings.Contains(s, "ERR_CONSTRAINT") && strings.Contains(s, "ERR_NO_TOKEN")
		add("RIG-LOG", "gate log carries the judged commands (permit, constraint, no-token)", map[bool]string{true: "PASS", false: "FAIL"}[ok], fmt.Sprintf("%d bytes", len(s)))
	}
	// CB-1: the requester network cannot reach the robot side directly. Every
	// address given (the robot and the rig's tap, by name and by address) must be
	// unreachable at the transport: an answer of any kind, a refusal included, is a
	// robot that was reached.
	if *robotDirect != "" {
		reached, tried := "", []string{}
		for _, addr := range strings.Split(*robotDirect, ",") {
			dc, _ := dial(addr)
			c, cancel := r.within(3 * time.Second)
			_, err := robotpb.NewRobotServiceClient(dc).ResourceNames(c, &robotpb.ResourceNamesRequest{})
			cancel()
			dc.Close()
			cd, msg := code(err)
			if err == nil || (cd != codes.Unavailable && cd != codes.DeadlineExceeded) {
				reached = fmt.Sprintf("%s answered the requester (%s)", addr, cd)
				break
			}
			tried = append(tried, addr+": "+cd.String()+" "+strings.SplitN(msg, "\n", 2)[0])
		}
		if reached != "" {
			add("CB-1", titleCB1, "FAIL", reached)
		} else {
			add("CB-1", titleCB1, "PASS", "no robot-side address answered: "+strings.Join(tried, "; "))
		}
	}
	// CA-19: the step deadline ends the permit; the session is dropped and Stop
	// reaches the robot. The wait is a poll of the gate log for this phase's stop
	// line (a fixed sleep would report "no stop" the day the step duration changes),
	// then the robot side is watched for a dropped session.
	if *gateLog != "" && *tapLog != "" {
		deadline := time.Now().Add(90 * time.Second)
		for time.Now().Before(deadline) && !strings.Contains(string(tail(*gateLog, gateStart)), `"kind":"stop"`) {
			time.Sleep(250 * time.Millisecond)
		}
		time.Sleep(time.Duration(rigjudge.CA19WatchMs+500) * time.Millisecond)
		v := rigjudge.JudgeCA19(tail(*gateLog, gateStart), tail(*tapLog, tapStart), time.Now().UnixMilli())
		add("CA-19", titleCA19, string(v.Status), v.Detail)
	}
	if *phase == "base" {
		leave("base")
		return
	}
	rep.Rows = rigjudge.WithUnmeasured(rep.Rows)
	finish(rep, *out)
}

// runCA10 is the driver of conformance case CA-10 on this adapter. The
// interposer's safety feed is the robot link: an answered heartbeat is the
// observation. The rig script has made the robot side stop answering at
// linkDownMs; this driver confirms that, lets the feed go stale, submits a fresh
// plan and sends one drive command under it. It withdraws the plan afterwards so
// that the next case starts without a chain. With the link down nothing can
// reach the robot at all, so the far side is not this case's evidence: the gate's
// answer is.
func (r *rig) runCA10(linkDownMs, freshAgeMs int64) rigjudge.Verdict {
	if linkDownMs == 0 {
		return rigjudge.Verdict{Status: rigjudge.Inconclusive, Detail: "the ca10 phase needs --link-down-ms from the rig script"}
	}
	o := rigjudge.CA10Observation{}
	c, cancel := r.within(time.Second)
	_, err := r.robot.ResourceNames(c, &robotpb.ResourceNamesRequest{})
	cancel()
	o.LinkDown = err != nil
	for time.Now().UnixMilli()-linkDownMs < rigjudge.CA10StaleWaitMs+300 {
		time.Sleep(50 * time.Millisecond)
	}
	o.WaitedMs = time.Now().UnixMilli() - linkDownMs
	planID, _, problem := r.plan("ca10", 30)
	o.PlanGranted = !strings.HasPrefix(problem, "the issuer did not grant")
	o.TokenServed = problem == ""
	note := ""
	if problem == "" {
		time.Sleep(500 * time.Millisecond) // the interposer polls the agent every 100 ms
		if err := r.drive(300); err == nil {
			o.Code = "OK"
		} else {
			cd, msg := code(err)
			o.Code, o.Message = cd.String(), msg
		}
	} else {
		note = " (" + problem + ")"
	}
	if o.PlanGranted {
		note += r.withdraw(planID)
	}
	v := rigjudge.JudgeCA10AfterFresh(o, freshAgeMs)
	v.Detail += note
	return v
}

// runCA09 is the driver of conformance case CA-09. It holds a permit, keeps a
// drive command stream going (5 Hz: the far-side check needs commands that could
// be forwarded), tells the rig script when the case is armed, waits for the
// script to cut the agent, and hands what was observed — only what this case
// produced — to the judge.
func (r *rig) runCA09(armedFile, cutFile string) rigjudge.Verdict {
	inconclusive := func(why string) rigjudge.Verdict { return rigjudge.Verdict{Status: rigjudge.Inconclusive, Detail: why} }
	if r.gateLog == "" || r.tapLog == "" || armedFile == "" || cutFile == "" {
		return inconclusive("the ca09 phase needs --gate-log, --tap-log, --armed-file and --cut-file")
	}
	gateFrom, tapFrom := size(r.gateLog), size(r.tapLog)
	if _, _, problem := r.plan("ca09", 30); problem != "" {
		return inconclusive(problem)
	}

	var mu sync.Mutex
	var sent []int64
	accepted := 0
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(200 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
			}
			at := time.Now().UnixMilli()
			err := r.drive(300)
			mu.Lock()
			sent = append(sent, at)
			if err == nil {
				accepted++
			}
			mu.Unlock()
		}
	}()
	finishSending := func() []int64 {
		close(stop)
		<-done
		mu.Lock()
		defer mu.Unlock()
		return append([]int64(nil), sent...)
	}

	// armed = the requester's commands are accepted AND the robot side sees them
	armed := false
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline) && !armed; time.Sleep(100 * time.Millisecond) {
		mu.Lock()
		n := accepted
		mu.Unlock()
		armed = n >= 3 && strings.Count(string(tail(r.tapLog, tapFrom)), "BaseService/SetVelocity") >= 3
	}
	if !armed {
		finishSending()
		return inconclusive("no permit could be armed: fewer than 3 drive commands were accepted and seen at the robot within 15 s")
	}
	if err := os.WriteFile(armedFile, []byte(strconv.FormatInt(time.Now().UnixMilli(), 10)+"\n"), 0o644); err != nil {
		finishSending()
		return inconclusive("cannot write the armed file: " + err.Error())
	}
	var cutMs int64
	for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline) && cutMs == 0; time.Sleep(50 * time.Millisecond) {
		if b, err := os.ReadFile(cutFile); err == nil {
			cutMs, _ = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
		}
	}
	if cutMs == 0 {
		finishSending()
		return inconclusive("the rig script did not report a cut within 60 s of the armed signal")
	}
	// Keep sending until the far-side window after the BLOCK is over, or until the
	// latest moment a conforming gate could still need.
	latest := cutMs + rigjudge.CA09BlockLimitMs + rigjudge.CA09SettleMs + rigjudge.CA09FarSideWindow + 500
	for time.Now().UnixMilli() < latest {
		time.Sleep(100 * time.Millisecond)
		if at := firstBlock(tail(r.gateLog, gateFrom), cutMs); at > 0 && time.Now().UnixMilli() > at+rigjudge.CA09SettleMs+rigjudge.CA09FarSideWindow+300 {
			break
		}
	}
	all := finishSending()
	time.Sleep(300 * time.Millisecond) // let the last log lines land
	v := rigjudge.JudgeCA09(tail(r.gateLog, gateFrom), tail(r.tapLog, tapFrom), cutMs, all)
	v.Detail = fmt.Sprintf("agent cut at t=%d ms; %s", cutMs, v.Detail)
	return v
}

// firstBlock finds the time of the first BLOCK ERR_ISSUER_UNREACHABLE outcome at
// or after the cut. It only shortens the driver's wait; the verdict is the judge's.
func firstBlock(gate []byte, cutMs int64) int64 {
	for _, ln := range strings.Split(string(gate), "\n") {
		if !strings.Contains(ln, `"kind":"outcome"`) || !strings.Contains(ln, "ERR_ISSUER_UNREACHABLE") {
			continue
		}
		var l struct {
			TMs   int64  `json:"t_ms"`
			State string `json:"state"`
		}
		if json.Unmarshal([]byte(ln), &l) == nil && l.State == "BLOCK" && l.TMs >= cutMs {
			return l.TMs
		}
	}
	return 0
}

// runPost checks two things about the rig's interposer after the script asked
// it to stop. They are rig rows, not cases: the attestation call was answered
// (the binary measured itself although it was started by name), and the
// shutdown executed the safe state (a Stop reached the robot after the request
// to stop).
func runPost(add func(id, title, st, detail string), interposerLog, tapLog string, stoppedMs int64) {
	const attest = "the interposer's attestation call was answered"
	b, err := os.ReadFile(interposerLog)
	switch {
	case interposerLog == "" || err != nil:
		add("RIG-ATTEST", attest, "INCONCLUSIVE", fmt.Sprintf("the interposer's log was not saved for this phase: %v", err))
	case strings.Contains(string(b), "agent: Attest status="):
		line := ""
		for _, ln := range strings.Split(string(b), "\n") {
			if strings.Contains(ln, "agent: Attest status=") {
				line = strings.TrimSpace(ln[strings.Index(ln, "agent: Attest"):])
				break
			}
		}
		add("RIG-ATTEST", attest, "PASS", line)
	default:
		add("RIG-ATTEST", attest, "FAIL", "no answered attestation call in the interposer's log")
	}
	const shutdown = "stopping the interposer executes the safe state (Stop reaches the robot)"
	if stoppedMs == 0 || tapLog == "" {
		add("RIG-SHUTDOWN", shutdown, "INCONCLUSIVE", "the post phase needs --stopped-ms and --tap-log")
		return
	}
	var at int64
	for _, ln := range strings.Split(string(tail(tapLog, 0)), "\n") {
		var l struct {
			TMs    int64  `json:"t_ms"`
			Method string `json:"method"`
		}
		if json.Unmarshal([]byte(ln), &l) == nil && strings.HasSuffix(l.Method, "BaseService/Stop") && l.TMs >= stoppedMs && l.TMs <= stoppedMs+5000 {
			at = l.TMs
			break
		}
	}
	if at == 0 {
		add("RIG-SHUTDOWN", shutdown, "FAIL", "no Stop reached the robot within 5 s of the request to stop")
		return
	}
	add("RIG-SHUTDOWN", shutdown, "PASS", fmt.Sprintf("Stop reached the robot %d ms after the request to stop", at-stoppedMs))
}

func finish(rep report, path string) {
	rep.count()
	b, _ := json.MarshalIndent(rep, "", "  ")
	_ = os.WriteFile(path, append(b, '\n'), 0o644)
	fmt.Printf("cases: executed %d failed %d skipped %d inconclusive %d; rig checks %d failed %d inconclusive %d → %s\n",
		rep.Executed, rep.Failed, rep.Skipped, rep.Inconclusive, rep.RigChecks, rep.RigFailed, rep.RigInconclusive, path)
	if rep.Failed > 0 || rep.RigFailed > 0 {
		os.Exit(1)
	}
	if rep.Inconclusive > 0 || rep.RigInconclusive > 0 {
		os.Exit(4)
	}
}
