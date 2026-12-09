# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
"""Read-only planner example: turn gate observations into a planner disposition.

A disposition says what the planner may do next; none of them authorizes motion:

  HOLD_UNKNOWN      the observation cannot be matched or ordered; keep holding
  HOLD_SAFETY       an enforced safety stop was observed; no release is inferred
  WAIT_LINK         the Issuer is unreachable for the current step; wait for the link
  NEED_REPLAN       the step's token expired or was revoked; ask once for a new plan
  WAIT_NEW_PLAN     a replan was requested; wait for an approved replacement plan
  WAIT_NEW_PERMIT   a replacement plan exists; wait for its current verified permit
  WAIT_NEW_COMMAND  the replacement permit is current; wait for a fresh command
  STEP_ENDED        the current step's token was consumed (local completion only)

The caller owns the per-subscription sequence watermark. run, robot, route,
generation and seq are receiver metadata, not GateState fields. Candidates are the
current local step token IDs, never a substitute for a wire ID.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Reading:
    raw_reason: object
    disposition: str
    correlation: str
    diagnostic: str
    observation: object


def interpret(context, observation):
    o = dict(observation or {})
    reason = o.get('reason')

    def result(note, disposition='HOLD_UNKNOWN', correlation='UNKNOWN'):
        return Reading(reason, disposition, correlation, note, o if observation is not None else None)

    if not o:
        return result('no observation')
    for key in ('robot', 'run', 'route', 'generation'):
        if context.get(key) in (None, '') or context[key] != o.get(key):
            return result('unmatched ' + key)
    seq, last = o.get('seq'), context.get('last_seq')
    if type(seq) is not int or type(last) is not int or seq < 0 or seq <= last:
        return result('unknown order or stale observation')
    if o.get('effective_mode') != 'enforce':
        return result('not an enforced decision')
    if o.get('state') == 'ESTOP':
        return result('safety stop; no release inferred', 'HOLD_SAFETY')
    if o.get('state') not in ('BLOCK', 'PERMIT'):
        return result('unknown gate state')
    steps = context.get('candidates')
    if not isinstance(steps, (tuple, list)) or len(steps) != 1 or not isinstance(steps[0], str) or not steps[0]:
        return result('no unique current step')
    step = steps[0]
    if reason == 'ERR_TOKEN_CONSUMED':
        if o['state'] != 'BLOCK':
            return result('consumption inconsistent with gate state')
        if o.get('completed_token_id') != step:
            return result('unmatched completion')
        return result('local consumption only', 'STEP_ENDED', step)
    if o.get('active_token_id') not in (None, '', step):
        return result('other active step')
    if reason in ('ERR_EXPIRED', 'ERR_REVOKED'):
        return result('plan requires replacement', 'NEED_REPLAN', step)
    if reason == 'ERR_ISSUER_UNREACHABLE':
        return result('issuer unavailable', 'WAIT_LINK', step)
    return result('unmapped reason')


class LinkEpisode:
    """Local intent only. A serialized receiver creates this on matched WAIT_LINK.

    Retain the instance across duplicate observations. Only supply status from
    a fresh authoritative check for this episode; this never grants motion.
    """
    def __init__(self, episode_id):
        if not (isinstance(episode_id, tuple) and len(episode_id) == 4
                and all(isinstance(x, str) and x for x in episode_id[:2])
                and all(type(x) is int and x >= 0 for x in episode_id[2:])):
            raise ValueError('expected robot, run, generation, stop sequence')
        self.episode_id = episode_id
        self._requested = False
        self._replacement = None
        self._safety_stop = False

    @classmethod
    def from_wait_link(cls, context, observation):
        """Cold-start path: never restore persisted decisions. None means no
        link episode established (not safety clearance). The receiver supplies
        its new generation and live sequence watermark, then retains the result.
        """
        reading = interpret(context, observation)
        if reading.disposition != 'WAIT_LINK' or reading.observation['state'] != 'BLOCK':
            return None
        try:
            return cls((context['robot'], context['run'], context['generation'],
                        reading.observation['seq']))
        except ValueError:
            return None

    def observe_gate(self, context, observation):
        """Latch a correlated enforced stop for the lifetime of this episode."""
        if not self._safety_stop:
            owner = tuple(context.get(k) for k in ('robot', 'run', 'generation'))
            if owner == self.episode_id[:3]:
                reading = interpret(context, observation)
                if (reading.disposition == 'HOLD_SAFETY'
                        and reading.observation['seq'] >= self.episode_id[3]):
                    self._safety_stop = True
        return 'HOLD_SAFETY' if self._safety_stop else 'HOLD_UNKNOWN'

    def replacement_plan(self, episode_id, old, new, approved):
        """Caller supplies stopped plan ID and fresh external approval evidence.
        This records local intent only; it neither issues permits nor sends commands.
        """
        if episode_id != self.episode_id:
            return 'HOLD_UNKNOWN'
        if self._safety_stop:
            return 'HOLD_SAFETY'
        if not self._requested:
            return 'HOLD_UNKNOWN'
        if self._replacement is None:
            if (approved is not True or not all(isinstance(x, str) and x.strip()
                                                for x in (old, new)) or old == new):
                return 'WAIT_NEW_PLAN'
            self._replacement = new
        return 'WAIT_NEW_PERMIT'

    def permit_status(self, episode_id, plan, token, verified_current):
        """Classify a live observation, never cache permission. Caller verifies
        issuance for this plan after approval and current token validity.
        WAIT_NEW_COMMAND is a wait, not authorization to replay or drive.
        """
        if episode_id != self.episode_id:
            return 'HOLD_UNKNOWN'
        if self._safety_stop:
            return 'HOLD_SAFETY'
        if not self._requested:
            return 'HOLD_UNKNOWN'
        if self._replacement is None:
            return 'WAIT_NEW_PLAN'
        if (plan != self._replacement or verified_current is not True
                or not isinstance(token, str) or not token.strip()):
            return 'WAIT_NEW_PERMIT'
        return 'WAIT_NEW_COMMAND'

    def command_status(self, episode_id, plan, token, verified_current,
                       command_plan, command_token, verified_fresh):
        """Observe command provenance only; never forward or cache commands.

        Caller verifies creation after the current permit (not receipt time).
        """
        status = self.permit_status(episode_id, plan, token, verified_current)
        if status != 'WAIT_NEW_COMMAND':
            return status
        if command_plan == plan and command_token == token and verified_fresh is True:
            return 'NEW_COMMAND_OBSERVED'
        return 'WAIT_NEW_COMMAND'

    def recovered(self, episode_id, plan_status):
        if episode_id != self.episode_id:
            return 'HOLD_UNKNOWN'
        if self._safety_stop:
            return 'HOLD_SAFETY'
        if self._replacement is not None:
            return 'WAIT_NEW_PERMIT'
        if self._requested:
            return 'WAIT_NEW_PLAN'
        if plan_status == 'INVALID':
            self._requested = True
            return 'NEED_REPLAN'
        if plan_status == 'VALID':
            return 'VALID_NO_REPLAY'
        return 'HOLD_UNKNOWN'


class LinkEpisodeOwner:
    """One serialized stop window, one fixed step/subscription. Discard on replan
    or generation change. None means no accepted link notice, never clearance.
    """
    def __init__(self, context):
        self._context = dict(context)
        if isinstance(context.get('candidates'), list):
            self._context['candidates'] = tuple(context['candidates'])
        self._episode = None

    def wait_link(self, observation):
        previous = self._context.copy()
        reading = interpret(previous, observation)
        o = reading.observation or {}
        # Sequence is receiver metadata for this stream, not a stop counter.
        seq, last = o.get('seq'), previous.get('last_seq')
        if (type(seq) is int and type(last) is int and seq >= 0 and seq > last
                and all(previous.get(k) not in (None, '') and o.get(k) == previous[k]
                        for k in ('robot', 'run', 'route', 'generation'))):
            self._context['last_seq'] = seq
        if reading.disposition != 'WAIT_LINK' or o['state'] != 'BLOCK':
            return None
        if self._episode is None:
            self._episode = LinkEpisode.from_wait_link(previous, o)
        return self._episode


def emit_command_sample(episode, episode_id, plan, token, verified_current,
                        candidate, verified_fresh, emit):
    """Planner example: emit a command ID to a test sink, never an actuator.

    Supply (plan, permit, sample ID) from one command observation. Verification
    belongs to the caller. Rejected candidates are not queued for later replay.
    """
    command_plan, command_token, sample_id = candidate
    status = episode.command_status(episode_id, plan, token, verified_current,
                                    command_plan, command_token, verified_fresh)
    if status == 'NEW_COMMAND_OBSERVED':
        emit(sample_id)
    return status


def bounded_candidate(request, limits):
    """Bound a (linear m/s, angular rad/s) candidate, never authorize motion.

    Pass only the current verified reader's pair, or None for UNKNOWN.
    No previous result is retained.
    """
    from math import isfinite
    if limits is None:
        return None
    linear, angular = request
    vmax, wmax = limits
    if not all(isfinite(x) for x in (linear, angular, vmax, wmax)) or min(vmax, wmax) <= 0:
        return None
    return (max(-vmax, min(vmax, linear)), max(-wmax, min(wmax, angular)))


def candidate_from_reader_report(request, report):
    """Consume one current trusted limits-reader report, not a motion permit.

    The report is "KNOWN <linear> <angular> <token_ref>"; anything else, including an
    UNKNOWN report, yields None. Reports that also carry a deadline (step_limits.cpp
    deferred_report) go through PlannerReaderSession.deferred_candidate.
    """
    fields = report.split() if isinstance(report, str) else []
    if len(fields) != 4 or fields[0] != 'KNOWN':
        return None
    try:
        limits = float(fields[1]), float(fields[2])
    except ValueError:
        return None
    return bounded_candidate(request, limits)


class PlannerReaderSession:
    """Create at planner startup. Never restore the generation from cache.

    Carry the generation from the original reader request alongside its report;
    do not label an incoming report with the receiver's current generation.
    This correlates trusted limits-reader reports; it does not verify a permit.
    """
    def __init__(self):
        self._cancelled = False
        self.step_changed()

    def step_changed(self):
        """Invalidate outstanding reader requests on a confirmed step transition."""
        from uuid import uuid4
        self._generation = uuid4().hex

    def cancel(self):
        """Close this session on correlated plan cancellation; never reopen it."""
        self._cancelled = True

    @property
    def generation(self):
        return self._generation

    def candidate(self, report_generation, request, report):
        if self._cancelled or report_generation != self._generation:
            return None
        return candidate_from_reader_report(request, report)

    def deferred_candidate(self, report_generation, request, report):
        """For asynchronous delivery use the deadline-bearing report
        (step_limits.cpp deferred_report: the four fields plus not_after in Unix ms).
        """
        import time
        fields = report.split() if isinstance(report, str) else []
        if len(fields) != 5:
            return None
        deadline = fields[-1]
        if not (len(deadline) <= 19 and deadline.isascii() and deadline.isdecimal()):
            return None
        result = self.candidate(report_generation, request, ' '.join(fields[:4]))
        now = time.time_ns() // 1_000_000
        return result if 0 < now <= int(deadline) <= 2**63-1 else None


class FleetReaderSessions:
    """Own planner readers for configured robot IDs on a serialized event loop.

    Cancelling or restarting one robot's reader never touches another robot's.
    """
    def __init__(self, robot_ids):
        self._readers = {robot: PlannerReaderSession() for robot in robot_ids}

    def reader(self, robot_id):
        return self._readers[robot_id]

    def cancel(self, robot_id):
        self.reader(robot_id).cancel()

    def restart(self, robot_id):
        self.cancel(robot_id)
        current = self._readers[robot_id] = PlannerReaderSession()
        return current
