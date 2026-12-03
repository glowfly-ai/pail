// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
package main

import (
	"context"
	"testing"

	"github.com/glowfly/pail/services/internal/corecomm"
	tp "github.com/glowfly/pail/services/proto/tokenv1"
)

// A gate that did not hear the acknowledgement in time sends the same report again, under the same
// report id. The agent queues one record for it and answers the repeat as a duplicate.

func stopReport(id, reason, detail string) *tp.ReportDecisionRequest {
	r := &tp.ReportDecisionRequest{RobotId: "robot-1", ChainId: "chain-1", TokenId: "tok-1", Decision: tp.Decision_BLOCK,
		ReasonCode: reason, Detail: detail, ReportId: id, ReceiptContractVersion: 1}
	r.ReportDigest, _ = corecomm.ReportDigest(r)
	return r
}

func dedupProxy(t *testing.T) (*tokenProxy, *reportQueue) {
	t.Helper()
	f := &coreReceiver{}
	f.down.Store(true) // nothing is forwarded: what is queued stays countable
	q, e := newReportQueue(f, reportQueueOptions{RobotID: "robot-1", Dir: t.TempDir(), ReceiptVersion: 1})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(q.close)
	return &tokenProxy{c: f, m: newTokenMirror(f, "robot-1", 0), f: q}, q
}

func TestStopReportRepeatIsQueuedOnce(t *testing.T) {
	p, q := dedupProxy(t)
	a, e := p.ReportDecision(context.Background(), stopReport("stop-1", "ERR_NO_TOKEN", "stop:issuer_answered_no_token"))
	if e != nil || !a.GetAccepted() || a.GetReceipt().GetDisposition() != tp.ReceiptDisposition_NEW {
		t.Fatalf("first: accepted=%v disposition=%v err=%v", a.GetAccepted(), a.GetReceipt().GetDisposition(), e)
	}
	b, e := p.ReportDecision(context.Background(), stopReport("stop-1", "ERR_NO_TOKEN", "stop:issuer_answered_no_token"))
	if e != nil || !b.GetAccepted() || b.GetReceipt().GetDisposition() != tp.ReceiptDisposition_DUPLICATE {
		t.Fatalf("repeat: accepted=%v disposition=%v err=%v, want accepted DUPLICATE", b.GetAccepted(), b.GetReceipt().GetDisposition(), e)
	}
	if b.GetReceipt().GetStorage() != tp.StorageLevel_LOCAL_BUFFERED || b.GetReceipt().GetEffect() != tp.EffectStatus_NOT_APPLICABLE || b.GetReceipt().GetReportId() != "stop-1" {
		t.Fatalf("repeat receipt: %+v", b.GetReceipt())
	}
	if n := q.pending(); n != 1 {
		t.Fatalf("queued records=%d, want 1 (the repeat is not queued again)", n)
	}
}

func TestStopReportSameIdOtherContentIsAnError(t *testing.T) {
	p, q := dedupProxy(t)
	if _, e := p.ReportDecision(context.Background(), stopReport("stop-2", "ERR_NO_TOKEN", "stop:issuer_answered_no_token")); e != nil {
		t.Fatal(e)
	}
	r, e := p.ReportDecision(context.Background(), stopReport("stop-2", "ERR_REVOKED", "stop:issuer_answered_revoked"))
	if e == nil {
		t.Fatalf("the same report id with other content must be an error, got accepted=%v", r.GetAccepted())
	}
	if n := q.pending(); n != 1 {
		t.Fatalf("queued records=%d, want 1", n)
	}
}

// Control: different ids are different reports.
func TestStopReportDifferentIdsAreBothQueued(t *testing.T) {
	p, q := dedupProxy(t)
	for _, id := range []string{"stop-3", "stop-4"} {
		r, e := p.ReportDecision(context.Background(), stopReport(id, "ERR_NO_TOKEN", "stop:issuer_answered_no_token"))
		if e != nil || r.GetReceipt().GetDisposition() != tp.ReceiptDisposition_NEW {
			t.Fatalf("%s: disposition=%v err=%v", id, r.GetReceipt().GetDisposition(), e)
		}
	}
	if n := q.pending(); n != 2 {
		t.Fatalf("queued records=%d, want 2", n)
	}
}
