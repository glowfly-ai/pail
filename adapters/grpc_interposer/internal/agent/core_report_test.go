// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
package agent

import (
	"context"
	tp "github.com/glowfly/pail/services/proto/tokenv1"
	"google.golang.org/grpc"
	"sync"
	"testing"
	"time"
)

type retryReceiver struct {
	tp.TokenServiceClient
	mu   sync.Mutex
	ids  []string
	done chan struct{}
}

func (f *retryReceiver) ReportDecision(ctx context.Context, r *tp.ReportDecisionRequest, _ ...grpc.CallOption) (*tp.ReportDecisionResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ids = append(f.ids, r.ReportId)
	if len(f.ids) == 1 {
		return &tp.ReportDecisionResponse{Accepted: false}, nil
	}
	if len(f.ids) == 2 {
		close(f.done)
	}
	return &tp.ReportDecisionResponse{Accepted: true, Receipt: &tp.ReportReceipt{ContractVersion: 1, ReportId: r.ReportId, ReportDigest: r.ReportDigest, RobotId: r.RobotId, ReceiverInstanceId: "issuer", Storage: tp.StorageLevel_ISSUER_DURABLE, Effect: tp.EffectStatus_APPLIED, EffectScope: tp.EffectScope_ISSUER_CHAIN, Disposition: tp.ReceiptDisposition_NEW, JournalRecordRef: "record"}}, nil
}
func TestCoreCriticalRetryKeepsIdentity(t *testing.T) {
	f := &retryReceiver{done: make(chan struct{})}
	a := &Agent{coreContract: true, client: f, robotID: "r", reports: make(chan *tp.ReportDecisionRequest, 2)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan struct{})
	go func() { a.ReportLoop(ctx); close(finished) }()
	a.Report(&tp.ReportDecisionRequest{Fatal: true, Decision: tp.Decision_ESTOP})
	select {
	case <-f.done:
	case <-time.After(3 * time.Second):
		t.Fatal("no retry")
	}
	cancel()
	<-finished
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.ids) != 2 || f.ids[0] == "" || f.ids[0] != f.ids[1] {
		t.Fatal(f.ids)
	}
}
func TestCoreCriticalOverflowCannotHealByUnrelatedReceipt(t *testing.T) {
	a := &Agent{coreContract: true, robotID: "r", reports: make(chan *tp.ReportDecisionRequest)}
	a.Report(&tp.ReportDecisionRequest{Fatal: true, Decision: tp.Decision_ESTOP})
	if !a.criticalLost.Load() || a.ReportHealthy() {
		t.Fatal("lost obligation not latched")
	}
}
