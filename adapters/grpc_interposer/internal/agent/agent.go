// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// Package agent is the interposer's PAIL-facing side (the
// Microduck adapter's agent.rs in Go): the token poll, the decision reports
// (issuer-first: a failed report closes the gate), and attestation.
package agent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/glowfly/pail/services/pkg/reportcontract"
	"google.golang.org/protobuf/proto"
	"log"
	"os"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	tokenv1 "github.com/glowfly/pail/services/proto/tokenv1"
)

// TokenView is the newest GetActiveToken answer, or the fact that the issuer
// was unreachable (Reachable=false, no body) — the gate reads both.
type TokenView struct {
	Reachable bool
	Resp      *tokenv1.GetActiveTokenResponse
}

type Agent struct {
	executionID  string
	coreContract bool
	criticalLost atomic.Bool
	cc           *grpc.ClientConn
	client       tokenv1.TokenServiceClient
	robotID      string
	view         atomic.Pointer[TokenView]
	healthy      atomic.Bool
	reports      chan *tokenv1.ReportDecisionRequest
	Streak       atomic.Int32
}

// Dial connects to the PAIL agent endpoint. The connection is plaintext in this
// edition (see the limits in the README).
func Dial(ctx context.Context, addr, robotID string) (*Agent, error) {
	cc, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, err
	}
	// there is one communication contract and no setting; a set variable refuses by name
	if err := reportcontract.CheckNoContractSetting(os.Getenv("PAIL_CORE_COMM_CONTRACT")); err != nil {
		cc.Close()
		return nil, err
	}
	identity := make([]byte, 16)
	if _, err := rand.Read(identity); err != nil {
		cc.Close()
		return nil, fmt.Errorf("execution identity unavailable: %w", err)
	}
	a := &Agent{executionID: hex.EncodeToString(identity), coreContract: true, cc: cc, client: tokenv1.NewTokenServiceClient(cc), robotID: robotID, reports: make(chan *tokenv1.ReportDecisionRequest, 64)}
	a.healthy.Store(true)
	a.view.Store(&TokenView{Reachable: false})
	return a, nil
}

func (a *Agent) Close() { _ = a.cc.Close() }

// View is the latest token view (never nil).
func (a *Agent) View() *TokenView { return a.view.Load() }

// ReportHealthy is contract I-5's predicate.
func (a *Agent) ReportHealthy() bool { return a.healthy.Load() }

// TokenLoop polls GetActiveToken every `every` (the gate's recheck period) and
// hands each answer — or the unreachability — to `push`.
func (a *Agent) TokenLoop(ctx context.Context, every time.Duration, push func(*TokenView)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cctx, cancel := context.WithTimeout(ctx, every*3)
		cctx = metadata.AppendToOutgoingContext(cctx, "pail-execution-instance", a.executionID)
		var headers metadata.MD
		resp, err := a.client.GetActiveToken(cctx, &tokenv1.GetActiveTokenRequest{RobotId: a.robotID}, grpc.Header(&headers))
		cancel()
		echoed := headers.Get("pail-execution-instance")
		if err == nil && (resp == nil || a.executionID == "" || len(echoed) != 1 || echoed[0] != a.executionID) {
			err = errors.New("EXECUTION_RESTART_ACK_UNCONFIRMED")
		}

		var v *TokenView
		if err != nil {
			n := a.Streak.Add(1)
			if n == 1 || n%50 == 0 {
				log.Printf("agent: GetActiveToken failed (streak %d): %v", n, err)
			}
			v = &TokenView{Reachable: false}
		} else {
			a.Streak.Store(0)
			v = &TokenView{Reachable: true, Resp: resp}
		}
		a.view.Store(v)
		push(v)
	}
}

// Report queues a decision report. The queue is bounded: a report that cannot
// even be queued marks the ledger unreachable, which stops forwarding.
func (a *Agent) Report(req *tokenv1.ReportDecisionRequest) {
	if req == nil {
		a.healthy.Store(false)
		return
	}
	req = proto.Clone(req).(*tokenv1.ReportDecisionRequest)
	req.RobotId = a.robotID
	if a.coreContract {
		id := make([]byte, 16)
		if _, err := rand.Read(id); err != nil {
			a.healthy.Store(false)
			return
		}
		req.ReportId = hex.EncodeToString(id)
		req.ReceiptContractVersion = 1
		digest, err := reportcontract.Digest(req)
		if err != nil {
			a.healthy.Store(false)
			return
		}
		req.ReportDigest = digest
	}
	select {
	case a.reports <- req:
	default:
		if a.coreContract && (req.Fatal || req.StepComplete) {
			a.criticalLost.Store(true)
		}
		log.Printf("agent: report queue full — marking reports unhealthy")
		a.healthy.Store(false)
	}
}

// ReportLoop delivers reports in order. A failure (transport or accepted=false)
// clears ReportHealthy; the next success restores it.
func (a *Agent) ReportLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case req := <-a.reports:
			for {
				cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
				resp, err := a.client.ReportDecision(cctx, req)
				cancel()
				if err == nil {
					err = reportcontract.CheckACK(req, resp)
				}
				a.healthy.Store(err == nil && !a.criticalLost.Load())
				if err != nil {
					log.Printf("report remains unconfirmed: %v", err)
				}
				if err == nil || !a.coreContract || !(req.Fatal || req.StepComplete) || errors.Is(err, reportcontract.ErrTerminalRejected) {
					break
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(200 * time.Millisecond):
				}
			}
		}
	}
}

// AttestLoop sends the component's self-measurement (the sha256 of its own
// binary, which the caller computed) and build_info every `every` — evidence,
// not a verdict input.
func (a *Agent) AttestLoop(ctx context.Context, component, buildInfo string, measurement [sha256.Size]byte, every time.Duration) {
	sum := measurement
	t := time.NewTicker(every)
	defer t.Stop()
	send := func() {
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		r, err := a.client.Attest(cctx, &tokenv1.AttestRequest{RobotId: a.robotID, Component: component, MeasurementSha256: sum[:], BuildInfo: buildInfo})
		if err != nil {
			log.Printf("agent: Attest failed: %v", err)
			return
		}
		log.Printf("agent: Attest status=%s ttl_s=%d", r.GetStatus(), r.GetTtlS())
	}
	send()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			send()
		}
	}
}
