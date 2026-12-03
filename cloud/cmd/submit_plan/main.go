// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/glowfly/pail/services/internal/corecomm"
	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
	"log"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc"

	"github.com/glowfly/pail/services/internal/grpcauth"
	pb "github.com/glowfly/pail/services/proto/pailv1"
	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:50051", "pail-services gRPC addr")
	robot := flag.String("robot", "robot-1", "robot_id")
	planID := flag.String("plan", "pvs-plan-1", "plan_id")
	target := flag.String("target", "880123", "target_object_id")
	contextJSON := flag.String("context", "", "AL-2 pass-through context_json bytes (sealed, never interpreted by the issuer)")
	actionSpec := flag.String("action", "", "AL-3 action spec `name[:CLASS,CLASS]` (classes MOVE|MANIPULATE|ACTUATE|NONE); empty = derived from step type")
	report := flag.Bool("report", false, "after accept, report a decision to TokenService (audit/burst demo)")
	decision := flag.String("decision", "PERMIT", "decision to report: PERMIT|BLOCK|ESTOP")
	fatal := flag.Bool("fatal", false, "report fatal=true (BLOCK/ESTOP revokes the chain)")
	reason := flag.String("reason", "OK", "reason code string for the reported decision")
	useTLS := flag.Bool("tls", grpcauth.TLSEnabled(), "use mTLS (default from PAIL_GRPC_TLS; ignored for unix: addr)")
	caPath := flag.String("ca", "", "CA cert path (default PAIL_GRPC_CA or /etc/pail/grpc_certs/ca.crt)")
	certPath := flag.String("cert", "", "client cert path (default PAIL_GRPC_CERT or /etc/pail/grpc_certs/client.crt)")
	keyPath := flag.String("key", "", "client key path (default PAIL_GRPC_KEY or /etc/pail/grpc_certs/client.key)")
	stepType := flag.String("step-type", "twist", "plan step type: twist|pick|place")
	steps := flag.Int("steps", 1, "number of identical steps in the plan")
	duration := flag.Float64("duration", 1.0, "per-step twist duration_sec")
	jsonOut := flag.Bool("json", false, "print the answer as one JSON document on standard output: status, the whole denial record, and per step the token id, validity window and limits read from the signed token bytes (the log lines stay on standard error)")
	flag.Parse()

	var st pb.StepType
	switch *stepType {
	case "twist":
		st = pb.StepType_STEP_TWIST
	case "pick":
		st = pb.StepType_STEP_PICK
	case "place":
		st = pb.StepType_STEP_PLACE
	default:
		log.Fatalf("unknown -step-type %q (twist|pick|place)", *stepType)
	}

	dialOpts, err := grpcauth.ToolDialOptions(*addr, *useTLS, *caPath, *certPath, *keyPath)
	if err != nil {
		log.Fatalf("grpc credentials: %v", err)
	}
	conn, err := grpc.Dial(*addr, dialOpts...)
	if err != nil {
		log.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	c := pb.NewPailNorthboundClient(conn)

	var planSteps []*pb.PlanStep
	for i := 1; i <= *steps; i++ {
		planSteps = append(planSteps, &pb.PlanStep{
			StepId: fmt.Sprintf("s%d", i), Type: st, TargetObjectId: *target,
			Twist:  &pb.TwistCommand{LinearX: 0.1, AngularZ: 0.0, DurationSec: *duration},
			Action: parseActionSpec(*actionSpec),
		})
	}

	req := &pb.SubmitActionPlanRequest{
		SessionId: "manual",
		RobotId:   *robot,
		Plan: &pb.ActionPlan{
			PlanId:      *planID,
			Steps:       planSteps,
			ContextJson: []byte(*contextJSON),
		},
	}

	if modeErr := corecomm.CheckNoContractSettingEnv(); modeErr != nil {
		log.Fatal(modeErr)
	}
	req.OperationId = *planID
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resp, err := c.SubmitActionPlan(ctx, req)
	if err != nil {
		log.Fatalf("SubmitActionPlan: %v", err)
	}
	outcome, receiptErr := corecomm.SubmitOutcome(req, resp)
	if receiptErr != nil {
		log.Fatalf("OPERATION_RECEIPT_INVALID: %v", receiptErr)
	}
	log.Printf("operation_outcome=%s (authorization receipt, not physical execution)", outcome)
	firstTokenID := ""
	if len(resp.Tokens) > 0 && resp.Tokens[0] != nil {
		var token pb.ActionToken
		if len(resp.Tokens[0].ActionTokenBytes) == 0 || proto.Unmarshal(resp.Tokens[0].ActionTokenBytes, &token) != nil {
			log.Fatal("SIGNED_TOKEN_BYTES_INVALID")
		}
		firstTokenID = token.TokenId
	}
	log.Printf("status=%v chain_id=%s rejected=%s tokens=%d token_id=%s", resp.Status, resp.ChainId, resp.RejectedReason, len(resp.Tokens), firstTokenID)
	if *jsonOut {
		// Built completely before anything is written: an answer with an unreadable step prints no partial document.
		document, jsonErr := answerJSON(req, resp, outcome)
		if jsonErr != nil {
			log.Fatal(jsonErr)
		}
		if _, writeErr := os.Stdout.Write(append(document, '\n')); writeErr != nil {
			log.Fatalf("write JSON: %v", writeErr)
		}
	}

	if *report && outcome == corecomm.OperationAuthorized && firstTokenID != "" {
		var dec tokenpb.Decision
		switch *decision {
		case "PERMIT":
			dec = tokenpb.Decision_PERMIT
		case "BLOCK":
			dec = tokenpb.Decision_BLOCK
		case "ESTOP":
			dec = tokenpb.Decision_ESTOP
		default:
			log.Fatalf("unknown -decision %q (PERMIT|BLOCK|ESTOP)", *decision)
		}
		tc := tokenpb.NewTokenServiceClient(conn)
		reportRequest := &tokenpb.ReportDecisionRequest{
			RobotId:    *robot,
			ChainId:    resp.ChainId,
			TokenId:    firstTokenID,
			Decision:   dec,
			ReasonCode: *reason,
			Fatal:      *fatal,
			Evidence: &tokenpb.EvidenceSummary{
				Source:     "BARCODE",
				ObjectId:   *target,
				Confidence: 0.95,
				UnixMs:     time.Now().UnixMilli(),
			},
		}
		reportRequest.EvidenceProvenance = "unenforced"
		reportRequest.ReportId = uuid.NewString()
		reportRequest.ReceiptContractVersion = 1
		reportRequest.ReportDigest, err = corecomm.ReportDigest(reportRequest)
		if err != nil {
			log.Fatal(err)
		}
		response, err := tc.ReportDecision(ctx, reportRequest)
		if err == nil {
			err = corecomm.CheckReportACK(reportRequest, response, false)
		}
		if err != nil {
			log.Printf("ReportDecision unconfirmed report_id=%s: %v", reportRequest.ReportId, err)
		} else {
			log.Printf("reported decision %s/%s fatal=%v", *decision, *reason, *fatal)
		}
	}
}

// answerJSON is the -json document. Everything a planner needs from the answer is in it: the status, the whole
// denial record (reason, disposition, retry floor) and, for every step, the token id, the validity window and the
// limits. The token values are read from action_token_bytes, the bytes the issuer signed; the `token` field beside
// them is informational and is not used. This tool holds no keyring and does not verify the signature: a verifier
// (the gate) does. A step whose signed bytes are missing or unreadable refuses the whole document.
func answerJSON(req *pb.SubmitActionPlanRequest, resp *pb.SubmitActionPlanResponse, outcome string) ([]byte, error) {
	type guardrail struct {
		Name string `json:"name"`
		Max  any    `json:"max,omitempty"`
		Min  any    `json:"min,omitempty"`
	}
	type token struct {
		StepID          string      `json:"step_id"`
		SequenceIndex   int32       `json:"sequence_index"`
		TokenID         string      `json:"token_id"`
		ChainID         string      `json:"chain_id"`
		SchemaVersion   uint32      `json:"schema_version"`
		ActionType      string      `json:"action_type"`
		Skill           string      `json:"skill"`
		Slot            string      `json:"slot"`
		TargetObjectID  string      `json:"target_object_id"`
		IssuedAtUnixMs  int64       `json:"issued_at_unix_ms"`
		NotBeforeUnixMs int64       `json:"not_before_unix_ms"`
		NotAfterUnixMs  int64       `json:"not_after_unix_ms"`
		MaxLinear       any         `json:"max_linear_speed_mps"`
		MaxAngular      any         `json:"max_angular_speed_rps"`
		MaxDuration     any         `json:"max_duration_sec"`
		Guardrails      []guardrail `json:"guardrails"`
		KeyIDHex        string      `json:"key_id_hex"`
	}
	type exceeded struct {
		Name      string `json:"name"`
		Requested any    `json:"requested"`
		Max       any    `json:"max"`
	}
	type denial struct {
		ReasonCode       string     `json:"reason_code"`
		ReasonValue      uint32     `json:"reason_value"`
		Disposition      string     `json:"disposition"`
		RetryAfterMs     uint64     `json:"retry_after_ms"`
		RetryForbidden   bool       `json:"retry_forbidden"`
		Severity         string     `json:"severity"`
		ObservedEpoch    uint64     `json:"observed_epoch"`
		EpochEphemeral   bool       `json:"epoch_ephemeral"`
		Detail           string     `json:"detail"`
		OriginReasonCode string     `json:"origin_reason_code"`
		Exceeded         []exceeded `json:"exceeded"`
	}
	document := struct {
		Schema           string  `json:"schema"`
		PlanID           string  `json:"plan_id"`
		RobotID          string  `json:"robot_id"`
		OperationOutcome string  `json:"operation_outcome"`
		Status           string  `json:"status"`
		ChainID          string  `json:"chain_id"`
		RejectedReason   string  `json:"rejected_reason"`
		Denial           *denial `json:"denial"`
		Tokens           []token `json:"tokens"`
		TokenSource      string  `json:"token_source"`
	}{Schema: "pail.submit_plan.v1", PlanID: req.GetPlan().GetPlanId(), RobotID: req.GetRobotId(), OperationOutcome: outcome,
		Status: resp.GetStatus().String(), ChainID: resp.GetChainId(), RejectedReason: resp.GetRejectedReason(), Tokens: []token{},
		TokenSource: "action_token_bytes (the bytes the issuer signed); the signature is not verified by this tool"}
	if d := resp.GetDenial(); d != nil {
		out := &denial{ReasonCode: d.GetReasonCode(), ReasonValue: d.GetReasonValue(), Disposition: d.GetDisposition().String(),
			RetryAfterMs: d.GetRetryAfterMs(), RetryForbidden: d.GetRetryForbidden(), Severity: d.GetSeverity().String(),
			ObservedEpoch: d.GetObservedEpoch(), EpochEphemeral: d.GetEpochEphemeral(), Detail: d.GetDetail(),
			OriginReasonCode: d.GetOriginReasonCode(), Exceeded: []exceeded{}}
		for _, e := range d.GetExceeded() {
			out.Exceeded = append(out.Exceeded, exceeded{Name: e.GetName(), Requested: jsonNumber(e.GetRequested()), Max: jsonNumber(e.GetMax())})
		}
		document.Denial = out
	}
	for i, signed := range resp.GetTokens() {
		var t pb.ActionToken
		if signed == nil || len(signed.GetActionTokenBytes()) == 0 || proto.Unmarshal(signed.GetActionTokenBytes(), &t) != nil {
			return nil, fmt.Errorf("SIGNED_TOKEN_BYTES_INVALID: step %d of the answer has no readable signed token bytes", i+1)
		}
		c := t.GetConstraints()
		row := token{StepID: t.GetStepId(), SequenceIndex: t.GetSequenceIndex(), TokenID: t.GetTokenId(), ChainID: t.GetChainId(),
			SchemaVersion: t.GetSchemaVersion(), ActionType: t.GetActionType().String(), Skill: t.GetSkill(), Slot: t.GetSlot(),
			TargetObjectID: t.GetTargetObjectId(), IssuedAtUnixMs: t.GetIssuedAtUnixMs(), NotBeforeUnixMs: t.GetNotBeforeUnixMs(),
			NotAfterUnixMs: t.GetNotAfterUnixMs(), MaxLinear: jsonNumber(c.GetMaxLinearSpeedMps()), MaxAngular: jsonNumber(c.GetMaxAngularSpeedRps()),
			MaxDuration: jsonNumber(c.GetMaxDurationSec()), Guardrails: []guardrail{}, KeyIDHex: hex.EncodeToString(signed.GetKeyId())}
		for _, g := range c.GetGuardrails() {
			rail := guardrail{Name: g.GetName()}
			if _, has := g.GetMaxBound().(*pb.Guardrail_Max); has {
				rail.Max = jsonNumber(g.GetMax())
			}
			if _, has := g.GetMinBound().(*pb.Guardrail_Min); has {
				rail.Min = jsonNumber(g.GetMin())
			}
			row.Guardrails = append(row.Guardrails, rail)
		}
		document.Tokens = append(document.Tokens, row)
	}
	return json.MarshalIndent(document, "", "  ")
}

// jsonNumber keeps a finite value as a number. JSON has no NaN or infinity, and a denial may carry one (the value a
// request stated is passed on as it was): those are written as the strings "NaN", "+Inf", "-Inf".
func jsonNumber(v float64) any {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return strconv.FormatFloat(v, 'g', -1, 64)
	}
	return v
}

// parseActionSpec reads "name[:CLASS,CLASS]". Unknown class names are passed
// through as UNSPECIFIED so the issuer's refusal (ERR_UNKNOWN_ACTION_CLASS)
// can be exercised from the command line.
func parseActionSpec(v string) *pb.ActionSpec {
	if v == "" {
		return nil
	}
	name, classes, _ := strings.Cut(v, ":")
	spec := &pb.ActionSpec{Name: name}
	if classes == "" {
		return spec
	}
	for _, c := range strings.Split(classes, ",") {
		switch strings.TrimSpace(c) {
		case "MOVE":
			spec.Classes = append(spec.Classes, pb.ActionClass_ACTION_CLASS_MOVE)
		case "MANIPULATE":
			spec.Classes = append(spec.Classes, pb.ActionClass_ACTION_CLASS_MANIPULATE)
		case "ACTUATE":
			spec.Classes = append(spec.Classes, pb.ActionClass_ACTION_CLASS_ACTUATE)
		case "NONE":
			spec.Classes = append(spec.Classes, pb.ActionClass_ACTION_CLASS_NONE)
		default:
			spec.Classes = append(spec.Classes, pb.ActionClass(99))
		}
	}
	return spec
}
