# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
"""Tests for plan_explanation.py: explain an ERR_NO_TOKEN block by a plan lookup.

Run from this directory: python3 -Bm unittest discover -p 'test_*.py' -v
"""
import unittest
from unittest.mock import Mock, patch

from plan_explanation import explain

CTX = ('run', 'plan', 1)
G = dict(mode='enforce', state='BLOCK', reason='ERR_NO_TOKEN')
NO, YES = 'no permit; cause not confirmed', 'plan cancelled'


class Case(unittest.TestCase):
    def setUp(self):
        self.current = Mock(return_value=CTX)
        self.rpc = Mock(return_value=dict(plan_id='plan', status='CANCELLED'))

    def check(self, text=NO, ctx=CTX, gate=G):
        self.assertEqual(explain(gate.copy(), ctx, self.current, self.rpc),
                         dict(reason=gate['reason'], explanation=text))


class Eligibility(Case):
    def test_no_plan(self):
        self.check(ctx=('run', '', 1))
        self.rpc.assert_not_called()

    def test_wrong_gate(self):
        for delta in [dict(mode='observe'), dict(state='PERMIT'), dict(reason='OTHER')]:
            self.check(gate=dict(G, **delta))
            self.rpc.assert_not_called()


class Response(Case):
    def test_exact(self):
        self.check(YES)
        self.rpc.assert_called_once_with('plan', 2.0)

    def test_not_status(self):
        for r in [None, {'cancelled': True}, dict(plan_id='other', status='CANCELLED'),
                  dict(plan_id='plan', status='ACTIVE')]:
            self.rpc.return_value = r
            self.check()

    def test_failure(self):
        for e in [PermissionError(), TimeoutError(), ConnectionError()]:
            self.rpc.side_effect = e
            self.check()


class Freshness(Case):
    def test_change_during_rpc(self):
        for c in [('other', 'plan', 1), ('run', 'other', 1), ('run', 'plan', 2)]:
            self.current.side_effect = [CTX, c]
            self.check()

    def test_already_stale(self):
        self.current.return_value = ('other', 'plan', 1)
        self.check()
        self.rpc.assert_not_called()

    def test_deadline(self):
        with patch('time.monotonic', side_effect=[10., 12.]):
            self.check()


if __name__ == '__main__':
    unittest.main()
