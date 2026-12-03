# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
"""Rotate a single software demo. The client names neither the folder nor a command."""
import json
import tempfile
import threading
import uuid
from pathlib import Path
from raw_retention import policy


def applied_mode(state):
    p = policy(state / 'evidence/runtime')
    if not p:
        raise RuntimeError('Recorder has no applied policy')
    return 'continuous' if p['automatic_delete'] else 'preserve'


class RecordingRuns:
    def __init__(self, state, mode, stop, start):
        self.parent = Path(state).parent
        self.stop, self.start = stop, start
        self.lock = threading.Lock()
        self.controls = 0
        self.current = dict(mode=mode, run_id=uuid.uuid4().hex)

    def enter_control(self):
        if not self.lock.acquire(False):
            return False
        try:
            if self.current is None:
                return False
            self.controls += 1
            return True
        finally:
            self.lock.release()

    def leave_control(self):
        with self.lock:
            self.controls -= 1

    def snapshot(self):
        current = self.current
        if current is None:
            return 503, {'error': 'Recorder unavailable; check launcher output'}
        return 200, dict(current)

    def switch(self, req):
        if (not isinstance(req, dict) or set(req) != {'mode', 'run_id', 'confirmed'}
                or req['confirmed'] is not True or req['mode'] not in ('continuous', 'preserve')):
            return 400, {'error': 'Expected only mode, current run_id and explicit confirmation'}
        if not self.lock.acquire(False):
            return 409, {'error': 'Another operation is in progress'}
        try:
            if self.controls:
                return 409, {'error': 'Control operation in progress'}
            if self.current is None:
                return self.snapshot()
            if req['run_id'] != self.current['run_id'] or req['mode'] == self.current['mode']:
                return 409, {'error': 'Stale run or already active mode'}
            state = Path(tempfile.mkdtemp(prefix='recording-', dir=self.parent))
            self.current = None
            self.stop()
            if self.start(state, req['mode']) != req['mode']:
                raise RuntimeError('Recorder policy did not match requested mode')
            self.current = dict(mode=req['mode'], run_id=uuid.uuid4().hex)
            return self.snapshot()
        except Exception as exc:
            return 503, {'error': str(exc)}
        finally:
            self.lock.release()


def recording_post(handler, runs):
    try:
        n = int(handler.headers.get('Content-Length', 0))
        if not 0 < n <= 1024 or handler.headers.get_content_type() != 'application/json':
            raise ValueError('Expected a small JSON object')
        req = json.loads(handler.rfile.read(n))
    except (ValueError, UnicodeError) as exc:
        return handler.send(400, {'error': str(exc)})
    return handler.send(*runs.switch(req))
