// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/glowfly/pail/services/internal/corecomm"
	tp "github.com/glowfly/pail/services/proto/tokenv1"
	"github.com/google/uuid"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Critical reports use an independent durable ownership log. Observation FIFO
// overflow cannot remove a critical report. C1 is explicit, never inferred from
// the presence of a local file or a successful TCP response.
type coreOutbox struct {
	stopOnce             sync.Once
	lockFile             *os.File
	done                 chan struct{}
	mu                   sync.Mutex
	dir, instance, robot string
	c                    tp.TokenServiceClient
	send                 chan struct{}
	stop                 chan struct{}
	maxBytes             int64
	fault                error
	stopping             atomic.Int32 // fatal reports on the live path; completions step aside meanwhile
	onAck                func(*tp.ReportDecisionRequest)
	onRefused            func(*tp.ReportDecisionRequest) // refused for good: off the resend list, never an applied effect
	cohort               *cohortGuard                    // C1 cohort mismatch classification of delivery errors (P36-M1); nil-safe
	lastDeliverLog       time.Time                       // the replay loop's delivery failures are logged at most every 30 s
}

// pendingCount is the number of critical reports still awaiting an Issuer receipt.
func (o *coreOutbox) pendingCount() int {
	if o == nil {
		return 0
	}
	files, e := os.ReadDir(o.dir)
	if e != nil {
		return 0
	}
	n := 0
	for _, f := range files {
		if strings.HasSuffix(f.Name(), ".pending") {
			n++
		}
	}
	return n
}

func syncDirectory(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func atomicCoreFile(path string, b []byte) error {
	tmp := path + "." + uuid.NewString() + ".tmp"
	f, e := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer os.Remove(tmp)
	if _, e = f.Write(b); e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	if e = os.Rename(tmp, path); e != nil {
		return e
	}
	return syncDirectory(filepath.Dir(path))
}
func newCoreOutbox(dir, robot string, c tp.TokenServiceClient) (*coreOutbox, error) {
	path := filepath.Join(dir, "core-comm-critical")
	if e := os.MkdirAll(path, 0700); e != nil {
		return nil, e
	}
	info, e := os.Lstat(path)
	if e != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("core outbox must be private directory")
	}
	if e = syncDirectory(path); e != nil {
		return nil, e
	}
	lockFile, e := os.OpenFile(filepath.Join(path, "owner.lock"), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}
	if e = unix.Flock(int(lockFile.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		lockFile.Close()
		return nil, errors.New("core outbox already owned")
	}
	owned := false
	defer func() {
		if !owned {
			unix.Flock(int(lockFile.Fd()), unix.LOCK_UN)
			lockFile.Close()
		}
	}()
	o := &coreOutbox{lockFile: lockFile, done: make(chan struct{}), dir: path, robot: robot, instance: uuid.NewString(), c: c, send: make(chan struct{}, 1), stop: make(chan struct{}), maxBytes: 16 << 20}
	// Validate every retained record before serving. Corrupt evidence is retained.
	entries, e := os.ReadDir(path)
	if e != nil {
		return nil, e
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".pending") {
			if _, e = o.read(filepath.Join(path, entry.Name())); e != nil {
				return nil, e
			}
		}
	}
	owned = true
	go o.run()
	return o, nil
}
func (o *coreOutbox) path(r *tp.ReportDecisionRequest) string {
	h := sha256.Sum256([]byte(r.RobotId + "\x00" + r.ReportId))
	return filepath.Join(o.dir, hex.EncodeToString(h[:])+".pending")
}
func (o *coreOutbox) read(path string) (*tp.ReportDecisionRequest, error) {
	info, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !info.Mode().IsRegular() || info.Size() > corecomm.MaxCanonicalBytes {
		return nil, errors.New("invalid outbox record")
	}
	b, e := os.ReadFile(path)
	if e != nil {
		return nil, e
	}
	r := &tp.ReportDecisionRequest{}
	if e = proto.Unmarshal(b, r); e != nil {
		return nil, e
	}
	h, e := corecomm.ReportDigest(r)
	if e != nil || r.RobotId != o.robot || r.ReceiptContractVersion != 1 || !corecomm.ValidID(r.ReportId) || !bytes.Equal(h, r.ReportDigest) || o.path(r) != path {
		return nil, errors.New("outbox identity/digest mismatch")
	}
	return r, nil
}
func (o *coreOutbox) save(r *tp.ReportDecisionRequest) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.fault != nil {
		return o.fault
	}
	path := o.path(r)
	if old, e := o.read(path); e == nil {
		if !bytes.Equal(old.ReportDigest, r.ReportDigest) {
			return corecomm.ErrConflict
		}
		f, e := os.Open(path)
		if e != nil {
			return e
		}
		e = f.Sync()
		f.Close()
		if e != nil {
			return e
		}
		return syncDirectory(o.dir)
	} else if !os.IsNotExist(e) {
		return e
	}
	entries, e := os.ReadDir(o.dir)
	if e != nil {
		return e
	}
	var size int64
	count := 0
	for _, x := range entries {
		if strings.HasSuffix(x.Name(), ".pending") || strings.HasSuffix(x.Name(), ".rejected") {
			i, e := x.Info()
			if e != nil {
				return e
			}
			size += i.Size()
			count++
		}
	}
	b, e := proto.Marshal(r)
	if e != nil {
		return e
	}
	if len(b) > corecomm.MaxCanonicalBytes || size+int64(len(b)) > o.maxBytes || count >= 4096 {
		return corecomm.ErrCapacity
	}
	return atomicCoreFile(path, b)
}
func (o *coreOutbox) deliver(ctx context.Context, r *tp.ReportDecisionRequest) (*tp.ReportDecisionResponse, error) {
	return o.sendOne(ctx, r, false)
}

// resend is deliver for a report taken from a list read earlier: when its file is gone by the time the send slot is
// free, the other sender has its answer, and nil, nil is returned.
func (o *coreOutbox) resend(ctx context.Context, r *tp.ReportDecisionRequest) (*tp.ReportDecisionResponse, error) {
	return o.sendOne(ctx, r, true)
}
func (o *coreOutbox) sendOne(ctx context.Context, r *tp.ReportDecisionRequest, onlyWaiting bool) (*tp.ReportDecisionResponse, error) {
	select {
	case o.send <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-o.send }()
	if !r.Fatal && o.stopping.Load() > 0 {
		return nil, errStopFirst
	}
	if onlyWaiting {
		if _, e := os.Lstat(o.path(r)); os.IsNotExist(e) {
			return nil, nil
		}
	}
	response, err := o.c.ReportDecision(ctx, r)
	if err != nil {
		return response, err
	}
	err = corecomm.CheckReportACK(r, response, true)
	if err != nil && !errors.Is(err, corecomm.ErrTerminalRejected) {
		return response, err
	}
	o.mu.Lock()
	if errors.Is(err, corecomm.ErrTerminalRejected) {
		record, _ := json.Marshal(struct {
			Request  *tp.ReportDecisionRequest  `json:"request"`
			Response *tp.ReportDecisionResponse `json:"response"`
		}{r, response})
		if e := atomicCoreFile(o.path(r)+".rejected", record); e != nil {
			o.mu.Unlock()
			return response, e
		}
	}
	// A durably recorded rejection is not an applied effect. Keep its receipt
	// in quarantine, then remove only the active delivery copy.
	if e := os.Remove(o.path(r)); e != nil && !os.IsNotExist(e) {
		o.mu.Unlock()
		return response, e
	}
	if e := syncDirectory(o.dir); e != nil {
		o.mu.Unlock()
		return response, e
	}
	callback := o.onAck
	if err != nil {
		callback = o.onRefused
	}
	o.mu.Unlock()
	if callback != nil {
		callback(r)
	}
	return response, err
}

// waiting returns the reports still awaiting an Issuer receipt in the order they must leave (0.2.11, list row 147):
// fatal reports first, then by arrival. The Issuer refuses a step completion behind the last one it accepted, so
// completions have to reach it in step order; the file names are hashes and say nothing about it. Arrival is
// agent_seq within one run of the agent, which no clock step changes; runs go by the earliest decision time in them.
// Unreadable records are left out and returned as the error.
func (o *coreOutbox) waiting() ([]*tp.ReportDecisionRequest, error) {
	files, fault := os.ReadDir(o.dir)
	if fault != nil {
		return nil, fault
	}
	var out []*tp.ReportDecisionRequest // in file name order, which the stable sort keeps between equals
	began := map[string]int64{}
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".pending") {
			continue
		}
		r, e := o.read(filepath.Join(o.dir, f.Name()))
		if os.IsNotExist(e) {
			continue // delivered meanwhile
		}
		if e != nil {
			fault = e
			continue
		}
		out = append(out, r)
		if t, ok := began[r.AgentRunId]; !ok || r.DecidedUnixMs < t {
			began[r.AgentRunId] = r.DecidedUnixMs
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Fatal != b.Fatal {
			return a.Fatal
		}
		if a.AgentRunId != b.AgentRunId {
			if x, y := began[a.AgentRunId], began[b.AgentRunId]; x != y {
				return x < y
			}
			return a.AgentRunId < b.AgentRunId
		}
		return a.AgentSeq < b.AgentSeq
	})
	return out, fault
}

// errStopFirst: a completion was not sent because a fatal report is waiting to go.
var errStopFirst = errors.New("a fatal report goes first")

// settledDelivery says whether the reports behind this one may go: it was confirmed, it was refused for good, or
// the Issuer's answer is about the report itself and would be the same next time.
func settledDelivery(e error) bool {
	if e == nil || errors.Is(e, corecomm.ErrTerminalRejected) {
		return true
	}
	c := status.Code(e) // not corecomm.ReportOutcomeUnknown: see there
	return c == codes.InvalidArgument || c == codes.AlreadyExists
}

// deliverBehind sends the completions of r's chain that arrived before r, then r itself. When one of them gets no
// answer r is not sent: its error is returned, r stays in the outbox and the replay loop goes on from there.
func (o *coreOutbox) deliverBehind(ctx context.Context, r *tp.ReportDecisionRequest) (*tp.ReportDecisionResponse, error) {
	queued, e := o.waiting()
	if e != nil {
		log.Printf("robot-agent: critical outbox: %v", e) // the replay loop raises the fault; what can be read goes
	}
	for _, x := range queued {
		if x.ReportId == r.ReportId {
			break
		}
		if !x.StepComplete || x.ChainId != r.ChainId {
			continue
		}
		if _, e := o.resend(ctx, x); !settledDelivery(e) {
			return nil, e
		}
	}
	return o.deliver(ctx, r)
}
func (o *coreOutbox) close() {
	o.stopOnce.Do(func() { close(o.stop) })
	<-o.done
}
func (o *coreOutbox) run() {
	defer close(o.done)
	defer o.lockFile.Close()
	defer unix.Flock(int(o.lockFile.Fd()), unix.LOCK_UN)
	timer := time.NewTicker(250 * time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case <-o.stop:
			return
		case <-timer.C:
		}
		queued, e := o.waiting()
		if e != nil {
			o.mu.Lock()
			o.fault = e
			o.mu.Unlock()
		}
		held := map[string]bool{} // chains with a completion that got no answer in this pass: the later ones wait
		for _, r := range queued {
			if r.StepComplete && held[r.ChainId] {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_, e = o.resend(ctx, r)
			cancel()
			if r.StepComplete && !settledDelivery(e) {
				held[r.ChainId] = true
			}
			// P36-M1: this loop used to discard every delivery result, so a critical report that the Issuer could
			// not receive was retried every 250 ms in silence until the outbox filled. A cohort mismatch enters the
			// guard's hold (not this outbox's fault: the hold clears itself when the Issuer answers v1 again); any
			// other repeated failure is logged at most every 30 s.
			if e != nil && !errors.Is(e, corecomm.ErrTerminalRejected) && !errors.Is(e, errStopFirst) && !o.cohort.rpcError(e) {
				o.mu.Lock()
				due := time.Since(o.lastDeliverLog) >= cohortWarnEvery
				if due {
					o.lastDeliverLog = time.Now()
				}
				o.mu.Unlock()
				if due {
					log.Printf("robot-agent: critical report %s not confirmed by the Issuer: %v — retrying from the outbox (%d pending)", r.ReportId, e, o.pendingCount())
					if status.Convert(e).Message() == corecomm.ReportOutcomeUnknown {
						log.Printf("robot-agent: the later steps of chain=%s wait behind report %s until an operator cancels the plan (CancelPlan)", r.ChainId, r.ReportId)
					}
				}
			}
			select {
			case <-o.stop:
				return
			default:
			}
		}
	}
}
func (o *coreOutbox) healthy() bool { o.mu.Lock(); defer o.mu.Unlock(); return o.fault == nil }

// raiseFault records a critical fault the outbox did not detect itself (the rejection quarantine is full
// and a refused effect report could not be retained). The first fault stands until the process restarts.
// A cohort mismatch is not a storage fault and never comes here (cohortGuard owns that hold, P37-M1).
func (o *coreOutbox) raiseFault(e error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.fault == nil {
		o.fault = e
	}
}
func (p *tokenProxy) reportCoreDecision(ctx context.Context, req *tp.ReportDecisionRequest) (*tp.ReportDecisionResponse, error) {
	if req.ReceiptContractVersion != 1 || !corecomm.ValidID(req.ReportId) {
		return nil, errors.New("CORE_REPORT_ID_OR_VERSION_INVALID")
	}
	h, e := corecomm.ReportDigest(req)
	if e != nil || !bytes.Equal(h, req.ReportDigest) {
		return nil, errors.New("CORE_REPORT_DIGEST_INVALID")
	}
	if req.RobotId != p.m.robotID {
		return nil, errors.New("CORE_REPORT_ROBOT_MISMATCH")
	}
	if p.f.core == nil {
		return nil, errors.New("CORE_REPORT_CONTRACT_UNAVAILABLE")
	}
	if !req.Fatal && !req.StepComplete {
		// A resend of a report already queued (same id, same bytes) is answered as a duplicate and
		// not queued again; the lease reaction below has run for it once. The same id with other
		// content is a caller error.
		if known, same := p.seen.check(req.ReportId, h); known {
			if !same {
				return nil, errors.New("CORE_REPORT_ID_REUSED")
			}
			return &tp.ReportDecisionResponse{Accepted: true, Receipt: &tp.ReportReceipt{ContractVersion: 1, ReportId: req.ReportId, ReportDigest: h, RobotId: req.RobotId, ReceiverInstanceId: p.f.core.instance, Storage: tp.StorageLevel_LOCAL_BUFFERED, Effect: tp.EffectStatus_NOT_APPLICABLE, EffectScope: tp.EffectScope_SCOPE_NONE, Disposition: tp.ReceiptDisposition_DUPLICATE}}, nil
		}
	}
	req = proto.Clone(req).(*tp.ReportDecisionRequest)
	p.f.stamp(req)
	if !req.Fatal && !req.StepComplete {
		p.m.expiredLeased(req)
		p.f.push(req)
		return &tp.ReportDecisionResponse{Accepted: true, Receipt: &tp.ReportReceipt{ContractVersion: 1, ReportId: req.ReportId, ReportDigest: h, RobotId: req.RobotId, ReceiverInstanceId: p.f.core.instance, Storage: tp.StorageLevel_LOCAL_BUFFERED, Effect: tp.EffectStatus_NOT_APPLICABLE, EffectScope: tp.EffectScope_SCOPE_NONE, Disposition: tp.ReceiptDisposition_NEW}}, nil
	}
	o := p.f.core
	if req.Fatal {
		// A stop waits for the one delivery already on its way, not for the completions behind it.
		o.stopping.Add(1)
		defer o.stopping.Add(-1)
	}
	o.mu.Lock()
	o.onAck = func(r *tp.ReportDecisionRequest) {
		if r.StepComplete {
			p.m.forwarded(r)
		}
	}
	o.onRefused = func(r *tp.ReportDecisionRequest) {
		if r.StepComplete {
			p.m.forwarded(r)
		}
	}
	o.mu.Unlock()
	// Do not let the replay sender confirm/remove a step before its local
	// lease bookkeeping has recorded the same event.
	select {
	case o.send <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	staged := true
	release := func() {
		if staged {
			<-o.send
			staged = false
		}
	}
	defer release()
	if req.Fatal && req.ChainId == "" {
		req.Attribution = &tp.ReportAttribution{ChainId: p.m.servedChain(), Basis: "gateway-served-chain", GatewayInstanceId: o.instance}
	}
	if e = o.save(req); e != nil {
		o.mu.Lock()
		o.fault = e
		o.mu.Unlock()
		return nil, fmt.Errorf("CORE_REPORT_NOT_DURABLE: %w", e)
	}
	// Retry uses the first persisted attribution, not whichever chain is active now.
	if saved, err := o.read(o.path(req)); err != nil {
		return nil, err
	} else {
		req = saved
	}
	leased := false
	if req.StepComplete {
		p.m.mu.Lock()
		for _, pending := range p.m.pendingRep {
			if pending.GetReportId() == req.ReportId && bytes.Equal(pending.GetReportDigest(), req.ReportDigest) {
				leased = true
				break
			}
		}
		p.m.mu.Unlock()
		if !leased {
			leased = p.m.consumed(req)
		}
		if leased {
			p.m.invalidateCache()
		} else {
			p.m.invalidateReportedChain(req.ChainId)
		}
	}
	if req.Fatal {
		p.m.Invalidate()
	}
	release()
	call := ctx
	cancel := func() {}
	if req.Fatal {
		call, cancel = context.WithTimeout(context.WithoutCancel(ctx), fatalForwardTimeout)
	}
	defer cancel()
	send := o.deliver
	if req.StepComplete {
		send = o.deliverBehind
	}
	response, e := send(call, req)
	if e == nil || errors.Is(e, corecomm.ErrTerminalRejected) || (response != nil && corecomm.CheckReportACK(req, response, true) == nil) {
		return response, nil
	}
	effect := tp.EffectStatus_PENDING
	scope := tp.EffectScope_SCOPE_NONE
	if leased {
		effect = tp.EffectStatus_APPLIED
		scope = tp.EffectScope_LOCAL_LEASE
	}
	return &tp.ReportDecisionResponse{Accepted: leased, Receipt: &tp.ReportReceipt{ContractVersion: 1, ReportId: req.ReportId, ReportDigest: h, RobotId: req.RobotId, ReceiverInstanceId: o.instance, Storage: tp.StorageLevel_LOCAL_DURABLE, Effect: effect, EffectScope: scope, Disposition: tp.ReceiptDisposition_RETRYABLE, Reason: "upstream effect not confirmed"}}, nil
}

// Quarantine bound (preview.35 evaluation P35-L2): the critical outbox is bounded (4096 entries, 16 MiB)
// but the rejection quarantine beside the report log was not, and every refused observation became one
// more file for as long as the robot ran. The same bound applies here. Beyond it a refused observation is
// counted (refusedNotRetained) and not retained — the Issuer has journaled what it refused — and a refused
// effect report (fatal, step_complete) additionally raises the C1 critical fault, so new authority is not
// served until an operator looks. The queue advances in every case: a blocked head is the defect class
// preview.35 fixed. Registered in spec/DURABLE_STORES.tsv.
const quarantineMaxFiles = 4096
const quarantineMaxBytes int64 = 16 << 20

// errNoQuarantine: the queue is in memory, there is no folder to keep a refused report in.
var errNoQuarantine = errors.New("rejection quarantine storage unavailable")

// quarantineUsageLocked counts the retained rejections once per process (they survive restarts), then
// maintains the counters. Caller holds q.mu.
func (q *reportQueue) quarantineUsageLocked() (int, int64) {
	if !q.quarantineCounted {
		files, _ := filepath.Glob(filepath.Join(q.disk.dir, "rejected-*.json"))
		var size int64
		for _, f := range files {
			if st, e := os.Stat(f); e == nil {
				size += st.Size()
			}
		}
		q.quarantineFiles, q.quarantineBytes, q.quarantineCounted = len(files), size, true
	}
	return q.quarantineFiles, q.quarantineBytes
}

// quarantine preserves rejected evidence before advancing the active queue.
// It never tells the fatal tracker that the report's requested effect applied.
func (q *reportQueue) quarantine(it queueItem, response *tp.ReportDecisionResponse) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.disk == nil {
		return errNoQuarantine
	}
	b, e := json.Marshal(struct {
		Request  *tp.ReportDecisionRequest  `json:"request"`
		Response *tp.ReportDecisionResponse `json:"response"`
	}{it.req, response})
	if e != nil {
		return e
	}
	files, size := q.quarantineUsageLocked()
	if files >= quarantineMaxFiles || size+int64(len(b)) > quarantineMaxBytes {
		n := q.refusedNotRetained.Add(1)
		if it.req.Fatal || it.req.StepComplete {
			fault := fmt.Errorf("REJECTION_QUARANTINE_FULL: %d files, %d bytes; refused effect report %s not retained", files, size, it.req.ReportId)
			if q.core != nil {
				q.core.raiseFault(fault)
			}
			log.Printf("robot-agent: %v", fault)
		} else if n == 1 || n%1000 == 0 {
			log.Printf("robot-agent: rejection quarantine full (%d files, %d bytes): refused observations not retained so far: %d (decision=%v reason=%s)", files, size, n, it.req.Decision, it.req.ReasonCode)
		}
	} else {
		hash := sha256.Sum256([]byte(it.req.ReportId + "\x00" + it.req.RobotId))
		if e = atomicCoreFile(filepath.Join(q.disk.dir, "rejected-"+hex.EncodeToString(hash[:])+".json"), b); e != nil {
			return e
		}
		q.quarantineFiles++
		q.quarantineBytes += int64(len(b))
	}
	if it.isGap {
		return errors.New("gap receipt cannot be quarantined as ordinary event") // setAsideGap takes a gap summary
	}
	_, _ = q.disk.advance() // the report is out of the queue also when the head could not be saved
	q.disk.saveHeadInPlace()
	q.attempted = false // this attempt is over: drain waits again
	q.gapBehind = false // the report went, whatever the answer: the grown summary is next
	q.ackLocked(it.req, false)
	q.settledLocked()
	return nil
}

// setAsideGap takes a gap summary the Issuer refused (0.2.11, list row 143): it is kept as rejected evidence beside
// the report log, within the bound above, and the summary is cleared, so the queue goes on. Beyond the bound it is
// counted and not kept; the queue goes on all the same. The log says which it was, once per summary.
func (q *reportQueue) setAsideGap(it queueItem, response *tp.ReportDecisionResponse) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.gapsOut++
	clear := q.gapIsSentLocked() // more drops meanwhile: the refusal is kept, the larger summary still goes out
	kept := "not kept (no report log)"
	if q.disk != nil {
		b, e := json.Marshal(struct {
			Request  *tp.ReportDecisionRequest  `json:"request"`
			Response *tp.ReportDecisionResponse `json:"response"`
		}{it.req, response})
		files, size := q.quarantineUsageLocked()
		switch {
		case e != nil:
			kept = "not kept (" + e.Error() + ")"
		case files >= quarantineMaxFiles || size+int64(len(b)) > quarantineMaxBytes:
			q.refusedNotRetained.Add(1)
			kept = "not kept (the rejection quarantine is full)"
		default:
			hash := sha256.Sum256([]byte(it.req.ReportId + "\x00" + it.req.RobotId + "\x00" + it.req.Detail))
			if e = atomicCoreFile(filepath.Join(q.disk.dir, "rejected-"+hex.EncodeToString(hash[:])+".json"), b); e != nil {
				kept = "not kept (" + e.Error() + ")"
			} else {
				q.quarantineFiles++
				q.quarantineBytes += int64(len(b))
				kept = "kept as rejected"
			}
		}
		if clear {
			_ = q.disk.clearGap()
		}
	}
	if clear {
		q.gap = nil
	} else {
		q.gapBehind = true // grown while on its way: the larger summary goes after one queued report
	}
	q.attempted = false
	if q.emptyLocked() {
		q.degraded = false
	}
	q.refused.Add(1)
	var dropped, first, last uint64
	_, _ = fmt.Sscanf(it.req.Detail, "gap:dropped=%d;first_seq=%d;last_seq=%d;", &dropped, &first, &last)
	log.Printf("robot-agent: report gap summary refused by the Issuer (dropped=%d first_seq=%d last_seq=%d): %s, queue continues", dropped, first, last, kept)
}

// C0 fatal handoff also requires a real sync, not merely the existence of a
// queue filename. Keep the original WAL if the queue falls back to memory,
// drops the record, or fails to sync.
func (q *reportQueue) pushFatalWithAck(req *tp.ReportDecisionRequest, ack func(bool)) bool {
	var outcome atomic.Int32
	q.pushWithAck(req, func(delivered bool) {
		if delivered {
			outcome.Store(1)
		} else {
			outcome.Store(-1)
		}
		if ack != nil {
			ack(delivered)
		}
	})
	q.mu.Lock()
	defer q.mu.Unlock()
	if outcome.Load() == 1 {
		return true
	}
	if outcome.Load() < 0 || q.disk == nil || !q.durable {
		return false
	}
	if err := q.disk.f.Sync(); err != nil {
		return false
	}
	return syncDirectory(q.disk.dir) == nil
}
