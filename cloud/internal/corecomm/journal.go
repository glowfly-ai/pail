// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
package corecomm

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/glowfly/pail/services/internal/blackbox"
	pb "github.com/glowfly/pail/services/proto/pailv1"
	"google.golang.org/protobuf/proto"
	"sort"
	"sync"
	"time"
)

var ErrConflict = errors.New("CORE_OPERATION_CONFLICT")
var ErrCapacity = errors.New("CORE_OPERATION_CAPACITY")
var ErrPersistenceUncertain = errors.New("CORE_JOURNAL_PERSISTENCE_UNCERTAIN: verified recovery required")

const DefaultMaxEntries = 4096
const DefaultMaxBytes = 64 << 20

// Entry is a receipt/tombstone in the existing authenticated blackbox chain.
// A prepared entry with no final record is UNKNOWN after a crash, never absent.
type Entry struct {
	// ResolvedBy and EndedBy name the cancel (its Key) that released an operation without an outcome: ResolvedBy
	// when that cancel ended the plan, EndedBy when it did not (the plan had ended before, or the operation belongs
	// to no plan). They are two fields because an Issuer up to 0.2.10 refuses to start on a ResolvedBy whose cancel
	// answered cancelled=false; it skips EndedBy and goes on holding the robot.
	ResolvedBy string `json:"resolved_by,omitempty"`
	EndedBy    string `json:"ended_by,omitempty"`
	// RefusedFor, on a submission, lists the reports without a plan (their Keys) it was refused for. Cancelling
	// this plan releases them.
	RefusedFor []string `json:"refused_for,omitempty"`
	Chain      string   `json:"chain,omitempty"`
	Payload    []byte   `json:"payload,omitempty"`
	Version    int      `json:"v"`
	Key        string   `json:"key"`
	Scope      string   `json:"scope"`
	Robot      string   `json:"robot"`
	Plan       string   `json:"plan,omitempty"`
	Kind       string   `json:"kind"`
	ID         string   `json:"id"`
	Digest     []byte   `json:"digest"`
	Phase      string   `json:"phase"`
	Response   []byte   `json:"response,omitempty"`
	Critical   bool     `json:"critical,omitempty"`
	AtMS       int64    `json:"at_ms"`
	Recovered  bool     `json:"-"`
}
type Journal struct {
	mu                   sync.Mutex
	writer               *blackbox.Writer
	persistenceErr       error
	entries              map[string]Entry
	legacyPlans          map[string]bool
	blocked              map[string]int
	bytes                int
	maxEntries, maxBytes int
}

func Key(scope, robot, kind, id string) string {
	b, _ := json.Marshal([]string{scope, robot, kind, id})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func clone(e Entry) Entry {
	e.Digest = append([]byte(nil), e.Digest...)
	e.Response = append([]byte(nil), e.Response...)
	e.Payload = append([]byte(nil), e.Payload...)
	return e
}
func OpenJournal(w *blackbox.Writer) (*Journal, error) {
	if w == nil {
		return nil, errors.New("CORE_JOURNAL_UNAVAILABLE")
	}
	j := &Journal{writer: w, entries: map[string]Entry{}, legacyPlans: map[string]bool{}, maxEntries: DefaultMaxEntries, maxBytes: DefaultMaxBytes}
	_, err := blackbox.WalkDir(w.Dir(), func(r blackbox.Record) error {
		if r.Type == blackbox.RecordPlanAccepted {
			var plan struct {
				Robot string `json:"robot_id"`
				Plan  string `json:"plan_id"`
			}
			if err := json.Unmarshal(r.Payload, &plan); err != nil {
				return err
			}
			// A legacy plan ID is not a new operation just because its receipt
			// predates this protocol. A later matching core entry supersedes this guard.
			if plan.Robot != "" && plan.Plan != "" {
				j.legacyPlans[Key("", plan.Robot, "PLAN", plan.Plan)] = true
			}
		}
		if r.Type != blackbox.RecordCoreOperation && r.Type != blackbox.RecordCoreReport {
			return nil
		}
		var e Entry
		if err := json.Unmarshal(r.Payload, &e); err != nil {
			return err
		}
		if e.Version != 1 || e.Key != Key(e.Scope, e.Robot, e.Kind, e.ID) || len(e.Digest) != 32 {
			return errors.New("invalid core-comm journal record")
		}
		old, ok := j.entries[e.Key]
		if ok && (!bytes.Equal(old.Digest, e.Digest) || old.Robot != e.Robot) {
			return ErrConflict
		}
		if ok && old.Phase != "IN_PROGRESS" && old.Phase != "OUTCOME_UNKNOWN" {
			return errors.New("core receipt rewritten after terminal result")
		}
		if e.Phase != "IN_PROGRESS" && e.Phase != "COMMITTED" && e.Phase != "REJECTED" && e.Phase != "OUTCOME_UNKNOWN" {
			return errors.New("unknown core receipt phase")
		}
		if err := CheckRelease(e, j.entries); err != nil {
			return err
		}
		e.Recovered = true
		j.put(e)
		j.bytes += len(r.Payload)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return j, nil
}
func (j *Journal) append(e *Entry) error {
	e.Version = 1
	e.AtMS = time.Now().UnixMilli()
	b, err := json.Marshal(*e)
	if err != nil {
		return err
	}
	typ := blackbox.RecordCoreOperation
	if e.Kind == "REPORT" {
		typ = blackbox.RecordCoreReport
	}
	if err = j.writer.AppendDurable(typ, uint64(e.AtMS), b); err != nil {
		// Local bytes may exist even when replication ACK/checkpoint failed.
		// Do not append a contradictory history until verified recovery.
		j.persistenceErr = fmt.Errorf("%w: %v", ErrPersistenceUncertain, err)
		return j.persistenceErr
	}
	j.bytes += len(b)
	return nil
}
func (j *Journal) Begin(e Entry) (Entry, bool, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.persistenceErr != nil {
		return Entry{}, false, j.persistenceErr
	}
	e.Key = Key(e.Scope, e.Robot, e.Kind, e.ID)
	if old, ok := j.entries[e.Key]; ok {
		if !bytes.Equal(old.Digest, e.Digest) {
			return Entry{}, false, ErrConflict
		}
		return clone(old), false, nil
	}
	// A different operation ID cannot issue another incarnation of the same plan.
	if e.Kind == "SUBMIT" {
		for _, old := range j.entries {
			if old.Robot == e.Robot && old.Plan == e.Plan && old.Kind == "SUBMIT" {
				if old.Scope != e.Scope || old.ID != e.ID || !bytes.Equal(old.Digest, e.Digest) {
					return Entry{}, false, ErrConflict
				}
				return clone(old), false, nil
			}
		}
	}
	if e.Kind == "SUBMIT" && j.legacyPlans[Key("", e.Robot, "PLAN", e.Plan)] {
		return Entry{}, false, errors.New("LEGACY_PLAN_RECONCILIATION_REQUIRED")
	}
	if len(j.entries) >= j.maxEntries || j.bytes+2*MaxCanonicalBytes+4096 > j.maxBytes {
		return Entry{}, false, ErrCapacity
	}
	if e.ID == "" || e.Robot == "" || len(e.Digest) != 32 {
		return Entry{}, false, errors.New("invalid operation identity")
	}
	e.Version = 1
	e.Phase = "IN_PROGRESS"
	e.Recovered = false
	if err := j.append(&e); err != nil {
		e.Phase = "OUTCOME_UNKNOWN"
		e.Recovered = true
		j.put(clone(e))
		return Entry{}, false, err
	}
	j.put(clone(e))
	return e, true, nil
}
func (j *Journal) Finish(e Entry, phase string, response []byte) (Entry, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.persistenceErr != nil {
		return Entry{}, j.persistenceErr
	}
	old, ok := j.entries[e.Key]
	// A cancel whose outcome is unknown may be repeated and finished, also when another cancel has released it;
	// nothing else may (its effect could double).
	open := old.Phase == "IN_PROGRESS" || (old.Kind == "CANCEL" && old.Unfinished())
	if !ok || !open || !bytes.Equal(old.Digest, e.Digest) {
		return Entry{}, ErrConflict
	}
	old.Chain = e.Chain
	e = old
	if len(response) > MaxCanonicalBytes {
		return Entry{}, errors.New("receipt too large")
	}
	e.ResolvedBy, e.EndedBy = "", "" // a released cancel that is finished now has its own result
	e.Phase = phase
	e.Response = append([]byte(nil), response...)
	if phase != "COMMITTED" && phase != "REJECTED" && phase != "OUTCOME_UNKNOWN" {
		return Entry{}, errors.New("invalid terminal phase")
	}
	if err := j.append(&e); err != nil {
		old.Phase = "OUTCOME_UNKNOWN"
		j.put(old)
		return Entry{}, err
	}
	j.put(clone(e))
	return e, nil
}
func (j *Journal) Lookup(scope, plan, kind, id string) (Entry, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, e := range j.entries {
		if e.Scope == scope && e.Plan == plan && e.Kind == kind && (id == "" || e.ID == id) {
			return clone(e), true
		}
	}
	return Entry{}, false
}

// Record returns the operation with this Key. Lookup finds by plan and operation id, and two robots can have a cancel
// with the same ones; whoever has locked the robot of a record reads that record again with Record.
func (j *Journal) Record(key string) (Entry, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	e, ok := j.entries[key]
	return clone(e), ok
}
func isBlocking(e Entry) bool {
	return !e.Released() && (e.Kind == "SUBMIT" || e.Critical) && (e.Phase == "IN_PROGRESS" || e.Phase == "OUTCOME_UNKNOWN")
}

// Called under the journal mutex (or during single-threaded startup).
// Token reads never walk the growing receipt history.
func (j *Journal) put(e Entry) {
	if j.blocked == nil {
		j.blocked = map[string]int{}
	}
	if old, ok := j.entries[e.Key]; ok && isBlocking(old) {
		j.blocked[old.Robot]--
	}
	j.entries[e.Key] = e
	if isBlocking(e) {
		j.blocked[e.Robot]++
	}
}
func (j *Journal) Blocked(robot string) bool { return j.BlockedExcept(robot, "") }
func (j *Journal) BlockedExcept(robot, except string) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.persistenceErr != nil {
		return true
	}
	n := j.blocked[robot]
	if e, ok := j.entries[except]; ok && e.Robot == robot && isBlocking(e) {
		n--
	}
	return n > 0
}

// Fault is the write failure after which the journal takes no record until the Issuer is started again.
func (j *Journal) Fault() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.persistenceErr
}

// SubmissionUnfinished: the robot's submission of the plan has no result, and no cancel found the plan ended.
func (j *Journal) SubmissionUnfinished(robot, plan string) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, e := range j.entries {
		if e.Kind == "SUBMIT" && e.Robot == robot && e.Plan == plan && e.Unfinished() && e.EndedBy == "" {
			return true
		}
	}
	return false
}

// PlanOnOtherRobot: the journal holds an operation of another robot under this plan id.
func (j *Journal) PlanOnOtherRobot(robot, plan string) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, e := range j.entries {
		if e.Plan == plan && e.Robot != robot {
			return true
		}
	}
	return false
}

// Unresolved lists the operations that hold the robot, oldest first.
func (j *Journal) Unresolved(robot string) []Entry {
	j.mu.Lock()
	defer j.mu.Unlock()
	var out []Entry
	if j.blocked[robot] == 0 {
		return out
	}
	for _, e := range j.entries {
		if e.Robot == robot && isBlocking(e) {
			out = append(out, clone(e))
		}
	}
	oldestFirst(out)
	return out
}

// Submission returns the submission the journal holds for this operation or this plan of the robot.
func (j *Journal) Submission(scope, robot, plan, id string) (Entry, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if e, ok := j.entries[Key(scope, robot, "SUBMIT", id)]; ok {
		return clone(e), true
	}
	for _, e := range j.entries {
		if e.Kind == "SUBMIT" && e.Robot == robot && e.Plan == plan {
			return clone(e), true
		}
	}
	return Entry{}, false
}
func (e Entry) Reference() string { return fmt.Sprintf("core-comm:v1:%s", e.Key) }

// Released says whether a cancel has released the operation. Its outcome stays unknown.
func (e Entry) Released() bool { return e.ResolvedBy != "" || e.EndedBy != "" }

// ReleasedBy is the Key of the cancel that released the operation, "" when none has.
func (e Entry) ReleasedBy() string {
	if e.ResolvedBy != "" {
		return e.ResolvedBy
	}
	return e.EndedBy
}

// WithoutPlan: a report that arrived when its robot had no plan. No cancel of a plan of its own can release it.
func (e Entry) WithoutPlan() bool { return e.Kind == "REPORT" && e.Plan == "" && e.Chain == "" }

// Unfinished: begun, and no result known. A released operation stays so.
func (e Entry) Unfinished() bool { return e.Phase == "IN_PROGRESS" || e.Phase == "OUTCOME_UNKNOWN" }

// CheckRelease verifies the proof of a released entry against the entries read before it. A journal in which it
// fails was not written by an Issuer.
func CheckRelease(e Entry, entries map[string]Entry) error {
	if !e.Released() {
		return nil
	}
	bad := errors.New("invalid withdrawal resolution")
	proof, ok := entries[e.ReleasedBy()]
	var response pb.CancelPlanResponse
	if !ok || (e.ResolvedBy != "" && e.EndedBy != "") || e.Phase != "OUTCOME_UNKNOWN" || proof.Kind != "CANCEL" || proof.Phase != "COMMITTED" ||
		proof.Robot != e.Robot || proto.Unmarshal(proof.Response, &response) != nil {
		return bad
	}
	if e.EndedBy != "" && (e.WithoutPlan() || (e.byList() && proof.Plan != e.Plan)) {
		for _, s := range entries {
			if s.refusedFor(e.Key) && s.Robot == e.Robot && s.Plan == proof.Plan {
				return nil
			}
		}
		return bad
	}
	if proof.Plan != e.Plan || (e.Kind == "REPORT" && proof.Chain != e.Chain) || response.Cancelled != (e.ResolvedBy != "") {
		return bad
	}
	return nil
}

// byList: released by the cancel of the refused plan that lists it (RefusedFor), not by a cancel of its own plan: a
// report without a plan, or a refused plan kept earlier whose id another robot has come to use.
func (e Entry) byList() bool { return e.WithoutPlan() || len(e.RefusedFor) > 0 }

func (e Entry) refusedFor(key string) bool {
	if e.Kind != "SUBMIT" {
		return false
	}
	for _, k := range e.RefusedFor {
		if k == key {
			return true
		}
	}
	return false
}

// ResolveWithdrawn is Release for a cancel that ended its plan.
func (j *Journal) ResolveWithdrawn(cancel Entry) error {
	_, err := j.Release(cancel, false)
	return err
}

// Release clears the *admission hold* of the operations of the cancelled plan that have no outcome, and of the reports
// without a plan that the plan was refused for. It never labels an operation a success or permits its replay. The
// proof is a durable, authorized cancel of the same robot and plan: one that ended the plan, or, with planEnded, one
// that found the plan ended (the caller has looked). It returns what it released, oldest first.
func (j *Journal) Release(cancel Entry, planEnded bool) ([]Entry, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.persistenceErr != nil {
		return nil, j.persistenceErr
	}
	proof, ok := j.entries[cancel.Key]
	if !ok || proof.Kind != "CANCEL" || proof.Phase != "COMMITTED" {
		return nil, errors.New("durable cancellation proof required")
	}
	var result pb.CancelPlanResponse
	if proto.Unmarshal(proof.Response, &result) != nil || (!result.Cancelled && !planEnded) {
		return nil, errors.New("cancellation effect not confirmed")
	}
	listed := map[string]bool{}
	for _, e := range j.entries {
		if e.Kind == "SUBMIT" && e.Robot == proof.Robot && e.Plan == proof.Plan {
			for _, k := range e.RefusedFor {
				listed[k] = true
			}
		}
	}
	var out []Entry
	for _, e := range j.entries {
		if e.Robot != proof.Robot || e.Released() || !e.Unfinished() {
			continue
		}
		switch {
		case e.byList() && listed[e.Key]:
			e.EndedBy = proof.Key
		case e.Plan != proof.Plan || (e.Kind == "REPORT" && (!e.Critical || e.Chain != proof.Chain)):
			continue
		case result.Cancelled:
			e.ResolvedBy = proof.Key
		default:
			e.EndedBy = proof.Key
		}
		out = append(out, e)
	}
	oldestFirst(out)
	for i := range out {
		out[i].Phase = "OUTCOME_UNKNOWN"
		if err := j.append(&out[i]); err != nil {
			return out[:i], err
		}
		j.put(out[i])
	}
	return out, nil
}
func oldestFirst(es []Entry) {
	sort.Slice(es, func(a, b int) bool {
		if es[a].AtMS != es[b].AtMS {
			return es[a].AtMS < es[b].AtMS
		}
		return es[a].Key < es[b].Key
	})
}

func (j *Journal) UncertainPlan(plan string) (Entry, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, e := range j.entries {
		if e.Plan == plan && (e.Phase == "IN_PROGRESS" || e.Phase == "OUTCOME_UNKNOWN") {
			return clone(e), true
		}
	}
	return Entry{}, false
}

// Blocking says whether the operation holds its robot.
func (e Entry) Blocking() bool { return isBlocking(e) }
