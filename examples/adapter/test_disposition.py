# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
"""Tests for disposition.py: gate observation -> planner disposition.

Run from this directory: python3 -Bm unittest discover -p 'test_*.py' -v
"""
import unittest
from unittest.mock import patch

import disposition

R1, R2 = 'robot-1', 'robot-2'


class Interpret(unittest.TestCase):
    def check(self, expected, reason, ctx=None, **override):
        c = dict(robot=R1, run='run1', route='/robot-1/state', generation=2,
                 last_seq=4, candidates=('step-token',))
        o = dict(robot=R1, run='run1', route='/robot-1/state', generation=2,
                 seq=5, stamp=(123, 45), reason=reason, state='BLOCK',
                 effective_mode='enforce', completed_token_id='', active_token_id='',
                 detail='ERR_TOKEN_CONSUMED')
        c.update(ctx or {})
        o.update(override)
        r = disposition.interpret(c, o if reason is not None else None)
        self.assertEqual((expected, reason), (r.disposition, r.raw_reason))
        if reason is not None:
            self.assertEqual(o, r.observation)
        if len(c['candidates']) != 1:
            self.assertEqual('UNKNOWN', r.correlation)

    def test_matched_reasons(self):
        for reason, action in [('ERR_EXPIRED', 'NEED_REPLAN'), ('ERR_REVOKED', 'NEED_REPLAN'),
                               ('ERR_ISSUER_UNREACHABLE', 'WAIT_LINK'), ('ERR_TOKEN_CONSUMED', 'STEP_ENDED')]:
            with self.subTest(reason=reason):
                self.check(action, reason, completed_token_id='step-token' if action == 'STEP_ENDED' else '')

    def test_unmatched_or_unknown_holds(self):
        for changes in [dict(robot=R2), dict(run='old'), dict(route='/robot-2/state'), dict(generation=1),
                        dict(seq=4), dict(seq=None), dict(effective_mode='observe'), dict(state='invalid')]:
            with self.subTest(changes=changes):
                self.check('HOLD_UNKNOWN', 'ERR_EXPIRED', **changes)
        for reason in ['NEW_REASON', None, 'ERR_TOKEN_CONSUMED']:
            with self.subTest(reason=reason):
                self.check('HOLD_UNKNOWN', reason)
        self.check('HOLD_UNKNOWN', 'ERR_TOKEN_CONSUMED', completed_token_id='old')
        self.check('HOLD_UNKNOWN', 'ERR_REVOKED', ctx={'candidates': ('a', 'b')})
        self.check('HOLD_SAFETY', 'ERR_EXPIRED', state='ESTOP')

    def test_consumption_needs_block(self):
        ctx = dict(robot=R1, run='r', route='/robot-1/state', generation=3, last_seq=0, candidates=['step'])
        for state, expected in [('BLOCK', 'STEP_ENDED'), ('PERMIT', 'HOLD_UNKNOWN')]:
            o = dict(ctx, seq=1, state=state, effective_mode='enforce',
                     reason='ERR_TOKEN_CONSUMED', completed_token_id='step')
            reading = disposition.interpret(ctx, o)
            self.assertEqual((reading.disposition, reading.raw_reason), (expected, 'ERR_TOKEN_CONSUMED'))


class LinkEpisodeRecovery(unittest.TestCase):
    key = (R1, 'run1', 2, 5)

    def test_duplicate_invalid_requests_one_replan(self):
        e = disposition.LinkEpisode(self.key)
        self.assertEqual('HOLD_UNKNOWN', e.recovered((R2, *self.key[1:]), 'INVALID'))
        self.assertEqual('HOLD_UNKNOWN', e.recovered(self.key, None))
        actions = [e.recovered(self.key, 'INVALID') for _ in range(3)]
        self.assertEqual(['NEED_REPLAN', 'WAIT_NEW_PLAN', 'WAIT_NEW_PLAN'], actions)
        self.assertEqual('WAIT_NEW_PLAN', e.recovered(self.key, 'VALID'))

    def test_recheck_status(self):
        e = disposition.LinkEpisode(self.key)
        for status in (None, '', 'STALE'):
            self.assertEqual('HOLD_UNKNOWN', e.recovered(self.key, status))
        self.assertEqual('VALID_NO_REPLAY', e.recovered(self.key, 'VALID'))

    def test_episode_id_shape(self):
        for bad in [None, (R1, 'run1', 2), ('', 'run1', 2, 5), (R1, 'run1', -1, 5), (R1, 'run1', 2, '5')]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                disposition.LinkEpisode(bad)

    def test_safety_precedes_link_recovery(self):
        key = (R1, 'run', 2, 5)
        episode = disposition.LinkEpisode(key)
        ctx = dict(robot=R1, run='run', generation=2, route='lane', last_seq=5)
        obs = dict(ctx, seq=6, effective_mode='enforce', state='ESTOP')
        self.assertEqual('HOLD_UNKNOWN', episode.observe_gate(ctx, dict(obs, robot=R2)))
        self.assertEqual('VALID_NO_REPLAY', episode.recovered(key, 'VALID'))
        self.assertEqual('HOLD_SAFETY', episode.observe_gate(ctx, obs))
        # A scene notification is not a gate release or a new permit.
        self.assertEqual('HOLD_SAFETY', episode.observe_gate(ctx, {'event': 'PERSON_EXIT'}))
        for status in ('VALID', 'INVALID', None):
            self.assertEqual('HOLD_SAFETY', episode.recovered(key, status))

    def test_restart_requires_fresh_wait_link(self):
        ctx = dict(robot=R1, run='r', route='/robot-1/state', generation=2,
                   last_seq=0, candidates=['step'])
        obs = dict(ctx, seq=1, state='BLOCK', effective_mode='enforce',
                   reason='ERR_ISSUER_UNREACHABLE')
        for stale in [None, dict(obs, generation=1), dict(obs, seq=0),
                      dict(obs, robot=R2), dict(obs, effective_mode='observe'),
                      dict(obs, reason='ERR_EXPIRED'), dict(obs, state='ESTOP')]:
            self.assertIsNone(disposition.LinkEpisode.from_wait_link(ctx, stale))
        episode = disposition.LinkEpisode.from_wait_link(ctx, obs)
        self.assertEqual((R1, 'r', 2, 1), episode.episode_id)
        self.assertEqual('HOLD_UNKNOWN', episode.recovered((R1, 'r', 1, 1), 'VALID'))
        self.assertEqual('VALID_NO_REPLAY', episode.recovered(episode.episode_id, 'VALID'))


class ReplacementPermitCommand(unittest.TestCase):
    def test_approved_replacement_alone_waits_for_permit(self):
        key = (R1, 'run', 2, 1)
        e = disposition.LinkEpisode(key)

        def offer(old='p0', new='p1', approved=True, episode=key):
            return e.replacement_plan(episode, old, new, approved)
        self.assertEqual(offer(), 'HOLD_UNKNOWN')
        self.assertEqual(e.recovered(key, 'INVALID'), 'NEED_REPLAN')
        for args in [('p0', 'p0', True), ('p0', '', True), ('', 'p1', True), ('p0', 'p1', 1)]:
            self.assertEqual(offer(*args), 'WAIT_NEW_PLAN')
        self.assertEqual(offer(episode=(R2, 'run', 2, 1)), 'HOLD_UNKNOWN')
        self.assertEqual(offer(), 'WAIT_NEW_PERMIT')
        self.assertEqual(e.recovered(key, 'INVALID'), 'WAIT_NEW_PERMIT')
        c = dict(robot=R1, run='run', generation=2, route='r', last_seq=1)
        e.observe_gate(c, dict(c, seq=2, state='ESTOP', effective_mode='enforce'))
        self.assertEqual(offer(), 'HOLD_SAFETY')

    def test_only_current_verified_replacement_permit_waits_for_new_command(self):
        key = (R1, 'run', 2, 1)
        ep = disposition.LinkEpisode(key)

        def observe(plan='new', token='fresh', verified=True, episode=key):
            return ep.permit_status(episode, plan, token, verified)
        self.assertEqual(observe(), 'HOLD_UNKNOWN')
        ep.recovered(key, 'INVALID')
        self.assertEqual(observe(), 'WAIT_NEW_PLAN')
        ep.replacement_plan(key, 'old', 'new', True)
        self.assertEqual(observe(episode=(R2, 'run', 2, 1)), 'HOLD_UNKNOWN')
        for plan, token, verified in [('old', 'fresh', True), ('new', ' ', True), ('new', 'fresh', 1)]:
            self.assertEqual(observe(plan, token, verified), 'WAIT_NEW_PERMIT')
        self.assertEqual(observe(), 'WAIT_NEW_COMMAND')
        self.assertEqual(observe(verified=False), 'WAIT_NEW_PERMIT')
        c = dict(robot=R1, run='run', generation=2, route='r', last_seq=1)
        ep.observe_gate(c, dict(c, seq=2, state='ESTOP', effective_mode='enforce'))
        self.assertEqual(observe(), 'HOLD_SAFETY')

    def test_command_observation_requires_live_binding_and_freshness(self):
        key = (R1, 'run', 2, 1)
        ep = disposition.LinkEpisode(key)
        ep.recovered(key, 'INVALID')
        ep.replacement_plan(key, 'old', 'new', True)
        for plan, token, fresh, current, expected in [
                ('new', 'p', True, False, 'WAIT_NEW_PERMIT'),
                ('old', 'p', True, True, 'WAIT_NEW_COMMAND'),
                ('new', 'q', True, True, 'WAIT_NEW_COMMAND'),
                ('new', 'p', False, True, 'WAIT_NEW_COMMAND'),
                ('new', 'p', 1, True, 'WAIT_NEW_COMMAND'),
                ('new', 'p', True, True, 'NEW_COMMAND_OBSERVED')]:
            with self.subTest(plan=plan, token=token, fresh=fresh, current=current):
                self.assertEqual(ep.command_status(key, 'new', 'p', current, plan, token, fresh), expected)

    def test_rejected_candidates_are_not_buffered_or_sent(self):
        key = (R1, 'run', 2, 1)
        ep = disposition.LinkEpisode(key)
        ep.recovered(key, 'INVALID')
        ep.replacement_plan(key, 'old', 'new', True)
        rx = []
        for live, candidate, fresh in [(False, ('old', 'q', 'previous'), False),
                                       (False, ('new', 'p', 'too_early'), True),
                                       (True, ('old', 'q', 'previous'), True),
                                       (True, ('new', 'p', 'replacement'), True)]:
            disposition.emit_command_sample(ep, key, 'new', 'p', live, candidate, fresh, rx.append)
        self.assertEqual(rx, ['replacement'])


class Owner(unittest.TestCase):
    def test_duplicate_stop_keeps_request_latch(self):
        ctx = dict(robot=R1, run='r', generation=3, route='/g', candidates=['step'], last_seq=0)
        owner = disposition.LinkEpisodeOwner(ctx)
        stop = dict(ctx, seq=1, state='BLOCK', effective_mode='enforce', reason='ERR_ISSUER_UNREACHABLE')
        episode = owner.wait_link(stop)
        self.assertEqual(episode.recovered(episode.episode_id, 'INVALID'), 'NEED_REPLAN')
        self.assertIsNone(owner.wait_link(dict(stop, robot=R2, seq=90)))
        self.assertIsNone(owner.wait_link(stop))
        again = owner.wait_link(dict(stop, seq=2))
        self.assertIs(again, episode)
        self.assertEqual(again.episode_id, (R1, 'r', 3, 1))
        self.assertEqual(again.recovered(again.episode_id, 'INVALID'), 'WAIT_NEW_PLAN')

    def test_newer_normal_disqualifies_older_stop_on_same_stream(self):
        ctx = dict(robot=R1, run='r', generation=3, route='/g', candidates=['step'], last_seq=0)
        normal = dict(ctx, seq=10, state='PERMIT', reason='OK', effective_mode='enforce')
        stop = dict(normal, seq=9, state='BLOCK', reason='ERR_ISSUER_UNREACHABLE')
        owner = disposition.LinkEpisodeOwner(ctx)
        self.assertIsNone(owner.wait_link(normal))
        self.assertIsNone(owner.wait_link(stop))
        self.assertIsNone(owner.wait_link(dict(normal, robot=R2, seq=99)))
        self.assertEqual(owner.wait_link(dict(stop, seq=11)).episode_id, (R1, 'r', 3, 11))


class Candidates(unittest.TestCase):
    def test_bounded_candidate(self):
        for request, limits, expected in [
                ((.8, -.9), (.30, .50), (.30, -.50)),
                ((-.8, .9), (.30, .50), (-.30, .50)),
                ((.1, -.2), (.30, .50), (.1, -.2)),
                ((.8, -.9), None, None),
                ((float('inf'), 0.), (.30, .50), None),
                ((.1, .2), (float('nan'), .50), None),
                ((.1, .2), (0., .50), None)]:
            with self.subTest(request=request, limits=limits):
                self.assertEqual(disposition.bounded_candidate(request, limits), expected)

    def test_unknown_report_after_known(self):
        candidate = disposition.candidate_from_reader_report
        for unknown in [None, 'UNKNOWN absent NO_TOKEN', 'KNOWN .30 .50',
                        'KNOWN x .50 tok', 'KNOWN .30 nan tok']:
            self.assertEqual(candidate((.8, -.9), 'KNOWN .30 .50 tok'), (.3, -.5))
            self.assertIsNone(candidate((.8, -.9), unknown))


class ReaderSession(unittest.TestCase):
    args = (.8, -.9), 'KNOWN .30 .50 tok'

    def test_old_report_after_restart(self):
        old, current = disposition.PlannerReaderSession(), disposition.PlannerReaderSession()
        self.assertNotEqual(old.generation, current.generation)
        self.assertIsNone(current.candidate(old.generation, *self.args))
        self.assertEqual(current.candidate(current.generation, *self.args), (.30, -.50))

    def test_inflight_report_across_step_boundary(self):
        session = disposition.PlannerReaderSession()
        old = session.generation
        self.assertEqual(session.candidate(old, *self.args), (.30, -.50))
        session.step_changed()
        self.assertIsNone(session.candidate(old, *self.args))
        self.assertEqual(session.candidate(session.generation, *self.args), (.30, -.50))
        session.cancel()
        session.step_changed()
        self.assertIsNone(session.candidate(session.generation, *self.args))

    def test_late_report_after_cancel(self):
        session = disposition.PlannerReaderSession()
        args = (session.generation,) + self.args
        self.assertEqual(session.candidate(*args), (.30, -.50))
        for _ in range(2):
            session.cancel()
            self.assertIsNone(session.candidate(*args))
            self.assertIsNone(session.candidate(session.generation, *args[1:]))

    def test_deferred_candidate_honours_deadline(self):
        s = disposition.PlannerReaderSession()
        args = (s.generation, (.8, -.9))
        report = 'KNOWN .30 .50 tok 1000'
        with patch('time.time_ns', return_value=1000000000):
            self.assertEqual(s.deferred_candidate(*args, report), (.30, -.50))
            for bad in ['KNOWN .30 .50 tok', 'KNOWN .30 .50 tok nan']:
                self.assertIsNone(s.deferred_candidate(*args, bad))
        with patch('time.time_ns', return_value=1001000000):
            self.assertIsNone(s.deferred_candidate(*args, report))

    def test_robot_scoped_restart(self):
        fleet = disposition.FleetReaderSessions([R1, R2])
        a, b = fleet.reader(R1), fleet.reader(R2)
        args = (a.generation, (.1, 0), 'KNOWN .05 .1 tok1')
        barg = (b.generation, (.1, 0), 'KNOWN .05 .1 tok2')
        self.assertEqual(a.candidate(*args), (.05, 0))
        fleet.cancel(R1)
        self.assertIsNone(a.candidate(*args))
        self.assertEqual(fleet.reader(R2).candidate(*barg), (.05, 0))
        fresh = fleet.restart(R1)
        self.assertIs(fleet.reader(R1), fresh)
        self.assertIsNone(fresh.candidate(*args))
        self.assertEqual(fresh.candidate(fresh.generation, *args[1:]), (.05, 0))
        fleet.restart(R1)
        self.assertIsNone(fresh.candidate(fresh.generation, *args[1:]))
        with self.assertRaises(KeyError):
            fleet.restart('unknown')
        self.assertIs(fleet.reader(R2), b)
        self.assertEqual(b.candidate(*barg), (.05, 0))


if __name__ == '__main__':
    unittest.main()
