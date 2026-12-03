# Completion journal contract — semantic version 10

한국어: [COMPLETION_JOURNAL.ko.md](COMPLETION_JOURNAL.ko.md).
This changes completion interpretation; an older reader ignoring new JSON fields
is **not** operationally compatible. Segment framing and signed token bytes are
unchanged. Use [COMPATIBILITY.md](COMPATIBILITY.md) for deployment boundaries.

## Report, acceptance and consumption

`decision`, `step_complete`, `detail` are the gate's original report.
They are not rewritten to conceal a rejected completion.
For `GATE_DECISION` journal v10 the issuer additionally records:

| Field | Meaning |
|---|---|
| `completion_result` | `not_requested`, `rejected`, `accepted` |
| `completion_reason` | Stable issuer result reason, distinct from the gate's `reason_code`: `NOT_COMPLETION`, `COMPLETION_SIGNAL_MATCHED`, `COMPLETION_NOT_ACCEPTED`, `COMPLETION_WHILE_WITHHELD` |
| `withheld_by` | Only with `COMPLETION_WHILE_WITHHELD`: the hold in force — `SAFE_STOP`, `LOCKDOWN`, `ATTESTATION` or `OPS_HOLD` |
| `consumed_sequence_index` | Required only for accepted completion; actual consumed token index |
| `next_expected_index` | Required only for accepted completion; consumed index + 1 |
| `lease_reported_at_after` | Required only for accepted completion; 0 for no lease, otherwise the consumed index |

A valid accepted record must be an attributed, nonfatal `PERMIT` completion.
Absent or inconsistent required fields and future semantic versions are refused.
A legacy record without acceptance information is **unknown**, not accepted.

The issuer checks token/chain/lease bounds and the skill completion rule BEFORE
writing an accepted consumption record. Rejected signal reports remain in the
journal with `completion_result: rejected` and no consumption indices.

A completion that passes those checks is still not accepted while the issuer withholds
tokens from the robot (safe stop or lockdown, attestation required and not valid, a management
hold). It is journaled as rejected with reason
`COMPLETION_WHILE_WITHHELD`, and the chain is revoked in the same step (`CHAIN_REVOKED`,
trigger `COMPLETION_WHILE_WITHHELD`, which also carries `withheld_by`): a step that ended under
a hold is not counted as done and the plan does not continue from it. The lease position is not
part of this judgement.

What follows from that rule:

- The judgement is made when the report arrives. A step that ended just before the hold and
  whose report is delivered during it is refused in the same way.
- A safe stop is the reported robot's own: a robot named in a forgery-class report (a bad or
  tampered token, an unknown key id, an incomplete token view, a schema mismatch) is stopped
  until an operator unlocks that robot, and a step of it that ends in that time loses its plan.
  Other robots are not affected. The stop covers every robot when it cannot be scoped to one
  (`API_SURFACES.md` §5.2 lists the cases) and under lockdown. A lapse of a required attestation
  has the same effect for that robot.
- The fleet census of a promoted issuer is not one of these holds. While a robot's census is
  pending, its completion is accepted as usual and the plan goes on: the completion and the
  census travel over the same gateway connection and may arrive in either order. A declared
  position the issuer's journal cannot explain revokes the chain at the census itself, so a
  completion after that is refused as on any chain that is no longer active. A robot whose own
  operation is uncertain after an issuer restart is not held by this rule either.
- A report that only records a stop (a non-completing `BLOCK`) is never subject to this rule
  and has no authority effect.

## One authoritative state effect

The accepted `GATE_DECISION` carries the entire completion effect, including the
lease consumption position. A second `LEASE_RECONCILED OK` is not required or
emitted for that v10 completion. Historical lease records and `OVER_LEASE`
revocations retain their read semantics.

The accepted completion uses an explicit local fsync boundary before success.
Other report writes retain their existing batching/flush policy; do not read this
as changing the durability guarantee of every PAIL record.

An append can fail AFTER bytes have been written. The issuer then
returns an unavailable/indeterminate RPC error and enters its existing journal
failure guard; it does not claim that consumption definitely did not happen.
Reconcile before assuming whether to retry. A crash after a valid completion
record but before the response can legitimately replay ahead of old memory.
A definitive rejection — for an invalid completion signal, or for a completion reported
while tokens were withheld — never consumes a step.

`TOKEN_ISSUED` v10 also stores `completion_signal`: the issuance-time skill rule.
An empty string is permitted only for the explicit legacy/no-skill path. The
restorer uses the recorded rule rather than silently reinterpreting the old
plan using today's edited skill registry.

## Reading and display

Operational replay checks token/index binding, authorized range and exact
resulting position. Replaying the same committed effect does not increment
again. Read-side plan completion uses issuer acceptance, not the gate's boolean.
Decision history distinguishes accepted/rejected/unknown completion.
An accepted completion is a supported protocol result, not proof of physical
success, braking performance or the truth of an external sensor.

The UIR report counts issuer-confirmed completion only. Old reported completions
without that result are not silently included in a confirmed denominator.
