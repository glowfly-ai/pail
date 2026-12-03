// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// The command is run as a built program against a recording server, so that what is judged is what a user gets:
// the JSON document on standard output and the log lines on standard error. The server answers by plan id.
//
// -json prints one JSON document: the status, the whole denial record, and for every step the token id, the
// validity window and the limits. The limits are read from the bytes the issuer signed (action_token_bytes); the
// `token` field beside them is informational only (pail.proto, SignedToken), and the fixture makes the two differ.
// Without -json the command behaves as before: the one status line, nothing on standard output.

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	"github.com/glowfly/pail/services/internal/corecomm"
	pb "github.com/glowfly/pail/services/proto/pailv1"
)

var binary string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "submit_plan_test")
	if err != nil {
		panic(err)
	}
	binary = filepath.Join(dir, "submit_plan")
	if out, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		panic("build: " + err.Error() + "\n" + string(out))
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

type fakeNorthbound struct {
	pb.UnimplementedPailNorthboundServer
}

func signed(t *pb.ActionToken) []byte {
	b, err := proto.Marshal(t)
	if err != nil {
		panic(err)
	}
	return b
}

// Step n of the accepted fixture: the signed limits are 0.25 m/s, 0.5 rad/s and 60 s; the informational copy says
// 9.9, so a reader of the wrong field is caught.
func fixtureToken(n int32, robot, plan string) *pb.SignedToken {
	real := &pb.ActionToken{
		TokenId: "tok-" + string(rune('0'+n)), ChainId: "chain-b2", SequenceIndex: n, RobotId: robot, PlanId: plan,
		StepId: "s" + string(rune('0'+n)), TargetObjectId: "880123",
		IssuedAtUnixMs: 1796000000000, NotBeforeUnixMs: 1796000000000 + int64(n-1)*1000, NotAfterUnixMs: 1796000330000 + int64(n-1)*1000,
		ActionType: pb.ActionType_ACTION_MOVE, SchemaVersion: 5, Skill: "twist", Slot: "main",
		Constraints: &pb.TokenConstraints{MaxLinearSpeedMps: 0.25, MaxAngularSpeedRps: 0.5, MaxDurationSec: 60,
			Guardrails: []*pb.Guardrail{
				{Name: "sls.linear_mps", MaxBound: &pb.Guardrail_Max{Max: 0.25}},
				{Name: "sls.angular_rps", MaxBound: &pb.Guardrail_Max{Max: 0.5}},
				{Name: "step.max_duration_s", MaxBound: &pb.Guardrail_Max{Max: 60}},
			}},
	}
	// The informational copy differs from the signed token in EVERY field the document carries (review C1, finding 3):
	// a document field read from this copy shows one of these values and fails the comparison with the signed ones.
	informational := &pb.ActionToken{
		TokenId: "informational-" + real.TokenId, ChainId: "informational-chain", SequenceIndex: n + 70, RobotId: robot, PlanId: plan,
		StepId: "informational-step", TargetObjectId: "informational-target",
		IssuedAtUnixMs: 1, NotBeforeUnixMs: 2, NotAfterUnixMs: 3,
		ActionType: pb.ActionType_ACTION_PICK, SchemaVersion: 4, Skill: "informational-skill", Slot: "informational-slot",
		Constraints: &pb.TokenConstraints{MaxLinearSpeedMps: 9.9, MaxAngularSpeedRps: 8.8, MaxDurationSec: 7.7,
			Guardrails: []*pb.Guardrail{{Name: "informational.rail", MinBound: &pb.Guardrail_Min{Min: 6.6}}}},
	}
	return &pb.SignedToken{Token: informational, ActionTokenBytes: signed(real), KeyId: []byte{0xab, 0xcd}, Signature: []byte("not verified by the tool")}
}

func (fakeNorthbound) SubmitActionPlan(_ context.Context, req *pb.SubmitActionPlanRequest) (*pb.SubmitActionPlanResponse, error) {
	digest, err := corecomm.SubmitDigest(req)
	if err != nil {
		return nil, err
	}
	plan := req.Plan.PlanId
	receipt := &pb.OperationReceipt{ContractVersion: 1, OperationId: req.OperationId, Method: pb.OperationKind_SUBMIT, PlanId: plan,
		RobotId: req.RobotId, RequestDigest: digest, DurableRecordRef: "journal:1"}
	if strings.HasPrefix(plan, "reject-nonfinite") { // a denial that carries numbers JSON cannot write (review C1, finding 4)
		receipt.OperationState = pb.OperationState_OP_REJECTED
		return &pb.SubmitActionPlanResponse{Status: pb.SubmitStatus_REJECTED, RejectedReason: "envelope exceeded", Receipt: receipt,
			Denial: &pb.Denial{ReasonCode: "ERR_FIXTURE_ENVELOPE", Disposition: pb.Disposition_PERMANENT, RetryForbidden: true,
				Exceeded: []*pb.EnvelopeExceeded{{Name: "sls.linear_mps", Requested: math.NaN(), Max: math.Inf(1)},
					{Name: "slp.joint_deg", Requested: math.Inf(-1), Max: 90}}}}, nil
	}
	if strings.HasPrefix(plan, "reject") {
		receipt.OperationState = pb.OperationState_OP_REJECTED
		return &pb.SubmitActionPlanResponse{Status: pb.SubmitStatus_REJECTED, RejectedReason: "context violation: HUMAN_IN_ZONE", Receipt: receipt,
			Denial: &pb.Denial{ReasonCode: "ERR_FIXTURE_HUMAN_IN_ZONE", ReasonValue: 4242, Disposition: pb.Disposition_CONDITIONAL, RetryAfterMs: 2000,
				Severity: pb.Severity_NORMAL_DEFENSE, ObservedEpoch: 17, Detail: "fixture detail", OriginReasonCode: "ERR_FIXTURE_ORIGIN",
				RetryForbidden: false, EpochEphemeral: false,
				Exceeded: []*pb.EnvelopeExceeded{{Name: "step.max_duration_s", Requested: 120, Max: 60}}}}, nil
	}
	receipt.OperationState = pb.OperationState_COMMITTED
	receipt.OriginalChainId = "chain-b2"
	receipt.CurrentAuthorityState = "ACTIVE"
	tokens := []*pb.SignedToken{fixtureToken(1, req.RobotId, plan), fixtureToken(2, req.RobotId, plan)}
	if strings.HasPrefix(plan, "badbytes") {
		tokens[1].ActionTokenBytes = nil // the second step's signed bytes are missing
	}
	return &pb.SubmitActionPlanResponse{Status: pb.SubmitStatus_ACCEPTED, ChainId: "chain-b2", Receipt: receipt, Tokens: tokens}, nil
}

func serve(t *testing.T) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer()
	pb.RegisterPailNorthboundServer(s, fakeNorthbound{})
	go s.Serve(lis)
	t.Cleanup(s.Stop)
	return lis.Addr().String()
}

func run(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(binary, append([]string{"-tls=false", "-addr", serve(t), "-robot", "robot-b2", "-steps", "2", "-duration", "60"}, args...)...)
	cmd.Env = append(os.Environ(), "PAIL_GRPC_TLS=off")
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	err := cmd.Run()
	if exit, ok := err.(*exec.ExitError); ok {
		code = exit.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return o.String(), e.String(), code
}

func document(t *testing.T, stdout string) map[string]any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(stdout))
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("standard output is not a JSON document: %v\n%q", err, stdout)
	}
	if dec.More() {
		t.Fatalf("standard output holds more than one JSON document: %q", stdout)
	}
	return doc
}

func TestJSONAcceptedListsEveryStepFromTheSignedBytes(t *testing.T) {
	stdout, stderr, code := run(t, "-json", "-plan", "accept-1")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, stderr)
	}
	doc := document(t, stdout)
	for key, want := range map[string]any{"status": "ACCEPTED", "chain_id": "chain-b2", "rejected_reason": "", "operation_outcome": "AUTHORIZED",
		"plan_id": "accept-1", "robot_id": "robot-b2", "denial": nil} {
		if got, present := doc[key]; !present || got != want {
			t.Errorf("%s = %#v (present %v), want %#v", key, got, present, want)
		}
	}
	tokens, _ := doc["tokens"].([]any)
	if len(tokens) != 2 {
		t.Fatalf("tokens = %#v, want two steps", doc["tokens"])
	}
	for i, raw := range tokens {
		n := float64(i + 1)
		tok, _ := raw.(map[string]any)
		want := map[string]any{"token_id": "tok-" + string(rune('1'+i)), "step_id": "s" + string(rune('1'+i)), "sequence_index": n, "chain_id": "chain-b2",
			"not_before_unix_ms": 1796000000000 + (n-1)*1000, "not_after_unix_ms": 1796000330000 + (n-1)*1000, "issued_at_unix_ms": float64(1796000000000),
			"max_linear_speed_mps": 0.25, "max_angular_speed_rps": 0.5, "max_duration_sec": float64(60),
			"skill": "twist", "slot": "main", "action_type": "ACTION_MOVE", "schema_version": float64(5), "target_object_id": "880123", "key_id_hex": "abcd"}
		for key, w := range want {
			if tok[key] != w {
				t.Errorf("tokens[%d].%s = %#v, want %#v", i, key, tok[key], w)
			}
		}
		rails, _ := tok["guardrails"].([]any)
		got := map[string]any{}
		for _, r := range rails {
			row, _ := r.(map[string]any)
			if _, has := row["min"]; has {
				t.Errorf("tokens[%d] guardrail %v carries a min the token does not have", i, row["name"])
			}
			got[row["name"].(string)] = row["max"]
		}
		if len(got) != 3 || got["sls.linear_mps"] != 0.25 || got["sls.angular_rps"] != 0.5 || got["step.max_duration_s"] != float64(60) {
			t.Errorf("tokens[%d].guardrails = %#v", i, rails)
		}
	}
	if strings.Contains(stdout, "informational-") || strings.Contains(stdout, "9.9") {
		t.Errorf("the document carries a value of the informational token copy:\n%s", stdout)
	}
	for _, value := range []string{"informational", "ACTION_PICK", "8.8", "7.7", "6.6"} { // every other field of the informational copy
		if strings.Contains(stdout, value) {
			t.Errorf("the document carries %q, a value of the informational token copy:\n%s", value, stdout)
		}
	}
	if src, _ := doc["token_source"].(string); !strings.Contains(src, "action_token_bytes") || !strings.Contains(src, "not verified") {
		t.Errorf("token_source = %q: it must name the signed bytes and say that the signature is not verified here", src)
	}
}

func TestJSONRejectedCarriesTheWholeDenial(t *testing.T) {
	stdout, stderr, code := run(t, "-json", "-plan", "reject-1")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, stderr)
	}
	doc := document(t, stdout)
	if doc["status"] != "REJECTED" || doc["rejected_reason"] != "context violation: HUMAN_IN_ZONE" || doc["operation_outcome"] != "REJECTED" || doc["chain_id"] != "" {
		t.Errorf("status fields: %#v", doc)
	}
	if tokens, ok := doc["tokens"].([]any); !ok || len(tokens) != 0 {
		t.Errorf("tokens = %#v, want an empty list", doc["tokens"])
	}
	denial, _ := doc["denial"].(map[string]any)
	want := map[string]any{"reason_code": "ERR_FIXTURE_HUMAN_IN_ZONE", "reason_value": float64(4242), "disposition": "CONDITIONAL", "retry_after_ms": float64(2000),
		"retry_forbidden": false, "severity": "NORMAL_DEFENSE", "observed_epoch": float64(17), "epoch_ephemeral": false, "detail": "fixture detail",
		"origin_reason_code": "ERR_FIXTURE_ORIGIN"}
	for key, w := range want {
		if got, present := denial[key]; !present || got != w {
			t.Errorf("denial.%s = %#v (present %v), want %#v", key, got, present, w)
		}
	}
	exceeded, _ := denial["exceeded"].([]any)
	if len(exceeded) != 1 {
		t.Fatalf("denial.exceeded = %#v", denial["exceeded"])
	}
	if row, _ := exceeded[0].(map[string]any); row["name"] != "step.max_duration_s" || row["requested"] != float64(120) || row["max"] != float64(60) {
		t.Errorf("denial.exceeded[0] = %#v", exceeded[0])
	}
}

// A number JSON cannot carry is written as a string, and the document is still printed (README: "A number that JSON
// cannot carry ... is written as a string"; pail.proto, EnvelopeExceeded.requested: a non-finite value is passed on).
func TestJSONWritesNonFiniteNumbersAsStrings(t *testing.T) {
	stdout, stderr, code := run(t, "-json", "-plan", "reject-nonfinite-1")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, stderr)
	}
	denial, _ := document(t, stdout)["denial"].(map[string]any)
	exceeded, _ := denial["exceeded"].([]any)
	if len(exceeded) != 2 {
		t.Fatalf("denial.exceeded = %#v", denial["exceeded"])
	}
	first, _ := exceeded[0].(map[string]any)
	second, _ := exceeded[1].(map[string]any)
	if first["name"] != "sls.linear_mps" || first["requested"] != "NaN" || first["max"] != "+Inf" {
		t.Errorf("exceeded[0] = %#v, want requested \"NaN\" and max \"+Inf\" as strings", first)
	}
	if second["requested"] != "-Inf" || second["max"] != float64(90) {
		t.Errorf("exceeded[1] = %#v, want requested \"-Inf\" as a string and max 90 as a number", second)
	}
	if denial["retry_forbidden"] != true || denial["disposition"] != "PERMANENT" {
		t.Errorf("denial = %#v", denial)
	}
}

// The status line of every release so far: `status=… chain_id=… rejected=… tokens=… token_id=…`.
func TestStatusLineIsUnchangedWithAndWithoutJSON(t *testing.T) {
	const line = "status=ACCEPTED chain_id=chain-b2 rejected= tokens=2 token_id=tok-1"
	const outcome = "operation_outcome=AUTHORIZED (authorization receipt, not physical execution)"
	stdout, stderr, code := run(t, "-plan", "accept-2")
	if code != 0 || !strings.Contains(stderr, line) || !strings.Contains(stderr, outcome) {
		t.Errorf("without -json: exit %d, standard error:\n%s", code, stderr)
	}
	if stdout != "" {
		t.Errorf("without -json the command wrote to standard output: %q", stdout)
	}
	stdout, stderr, code = run(t, "-json", "-plan", "accept-3")
	if code != 0 || !strings.Contains(stderr, line) || !strings.Contains(stderr, outcome) {
		t.Errorf("with -json: exit %d, standard error:\n%s", code, stderr)
	}
	if strings.Contains(stdout, "status=ACCEPTED") {
		t.Errorf("the status line went to standard output:\n%s", stdout)
	}
	_, stderr, code = run(t, "-plan", "reject-2")
	if code != 0 || !strings.Contains(stderr, "status=REJECTED chain_id= rejected=context violation: HUMAN_IN_ZONE tokens=0 token_id=") {
		t.Errorf("rejected, without -json: exit %d, standard error:\n%s", code, stderr)
	}
}

func TestJSONRefusesAStepWithoutSignedBytes(t *testing.T) {
	stdout, stderr, code := run(t, "-json", "-plan", "badbytes-1")
	if code == 0 || !strings.Contains(stderr, "SIGNED_TOKEN_BYTES_INVALID") {
		t.Errorf("exit %d, standard error:\n%s", code, stderr)
	}
	if stdout != "" {
		t.Errorf("a partial document was written: %q", stdout)
	}
	// Without -json only the first token is read, as before: the same answer is accepted.
	if _, stderr, code := run(t, "-plan", "badbytes-2"); code != 0 || !strings.Contains(stderr, "tokens=2 token_id=tok-1") {
		t.Errorf("without -json: exit %d, standard error:\n%s", code, stderr)
	}
}

// The README names the option and every top-level key of the document.
func TestReadmeDescribesTheJSONDocument(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := run(t, "-json", "-plan", "accept-4")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, stderr)
	}
	if !strings.Contains(string(readme), "-json") {
		t.Error("README.md does not name -json")
	}
	for key := range document(t, stdout) {
		if !strings.Contains(string(readme), "`"+key+"`") {
			t.Errorf("README.md does not describe the key %q", key)
		}
	}
}
