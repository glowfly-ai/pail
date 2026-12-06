# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
"""Floor-run measurements on the robot clock (used by floor_run.py).

Robot rows reach the console up to about a second late, and the console's own clock is another host's. A time or a
distance "after" an event is therefore read between robot rows of ONE monotonic clock (`clock_id`, `mono`): never the
console's wall time against a robot stamp, never "the newest pose the console has" as the position at that moment.
A value that cannot be read that way is NOT_MEASURED: the step fails, it is never passed on a missing sample.
"""
import math

POSE_GAP_S = 0.25   # a pose further than this from the wanted moment is not a reading of that moment
DRIVE_ROWS = ('drive', 'drive_state', 'drive_observer')


class NotMeasured(AssertionError):
    def __init__(self, why):
        super().__init__('NOT_MEASURED: ' + why)


def _same_clock(rows, anchor, events):
    clock = anchor.get('clock_id')
    if not clock or clock == 'unavailable' or not isinstance(anchor.get('mono'), (int, float)):
        raise NotMeasured('the anchor row has no robot monotonic clock')
    return [r for r in rows if r.get('event') in events and r.get('clock_id') == clock and isinstance(r.get('mono'), (int, float))]


def _pose_at(poses, mono):
    best = min(poses, key=lambda p: abs(p['mono'] - mono), default=None)
    if best is None or abs(best['mono'] - mono) > POSE_GAP_S:
        raise NotMeasured('no encoder pose within %.2f s of robot time %.3f' % (POSE_GAP_S, mono))
    return best


def travel(rows, anchor, span):
    """Distance between the poses nearest to the anchor's robot time and to span seconds later."""
    poses = _same_clock(rows, anchor, ('pose',))
    a, b = _pose_at(poses, anchor['mono']), _pose_at(poses, anchor['mono'] + span)
    return round(math.hypot(b['x'] - a['x'], b['y'] - a['y']), 4)


def drives_after(rows, anchor, grace, span):
    """Nonzero drive commands with robot time in (anchor + grace, anchor + span]; the drive log must reach anchor + span."""
    drive = _same_clock(rows, anchor, DRIVE_ROWS)
    if not any(r['mono'] >= anchor['mono'] + span for r in drive):
        raise NotMeasured('the robot drive log does not reach %.1f s after the anchor' % span)
    return sum(1 for r in drive if r['event'] == 'drive' and (abs(r.get('x', 0)) > 1e-8 or abs(r.get('z', 0)) > 1e-8)
               and anchor['mono'] + grace < r['mono'] <= anchor['mono'] + span)


def covered(rows, anchor, span):
    """True when both the pose log and the drive log of the anchor's clock reach anchor + span."""
    try:
        clock_rows = _same_clock(rows, anchor, ('pose',) + DRIVE_ROWS)
    except NotMeasured:
        return False
    end = anchor['mono'] + span
    return (any(r['event'] == 'pose' and r['mono'] >= end for r in clock_rows) and
            any(r['event'] in DRIVE_ROWS and r['mono'] >= end for r in clock_rows))


def estop_after_safety(rows):
    """(safety row, gate ESTOP row, seconds): the first UNSAFE publication and the first ESTOP after it, one clock."""
    safety = next((r for r in rows if r.get('event') == 'safety' and r.get('level') == 'UNSAFE'), None)
    if safety is None:
        raise NotMeasured('no UNSAFE publication by the safety feed in the log')
    gates = [r for r in _same_clock(rows, safety, ('gate',)) if r.get('state') == 'ESTOP' and r['mono'] >= safety['mono']]
    if not gates:
        raise NotMeasured('no gate ESTOP on the robot clock after the UNSAFE publication')
    estop = min(gates, key=lambda r: r['mono'])
    return safety, estop, estop['mono'] - safety['mono']
