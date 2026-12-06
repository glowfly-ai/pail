# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
"""Per-robot precision limits and test space of the floor run (used by floor_run.py --tolerances).

How far a base drifts, overshoots or coasts depends on its hardware: the deploying side sets these from its own
robot's measurements. The defaults are the reference TurtleBot3's (the values the tool used through 0.2.6).

The safety limits cannot be set here: no drive command after a refusal, a stop, an E-stop, a wrong tag or while the
gate blocks a planner; the driver never above the policy speed; the next plan on its own token; the ledger verifies.
A name this file does not know is refused, so a safety limit cannot be widened by naming it.
"""
import hashlib
import json
import math
from pathlib import Path

DEFAULTS = {
    'straight_error_m': 0.15,     # F2: |encoder distance - 1 m|, each way
    'turn_error_deg': 15,         # F6: |heading change - 90 deg|, each way
    'turn_translation_m': 0.05,   # F6: translation during a turn in place
    'rest_motion_m': 0.005,       # F0, F1, F3/F4, F7, F8, F8b: motion that still counts as at rest
    'stop_travel_m': 0.10,        # F8b: travel in the 2 s after the planner took the stop (robot clock)
    'space_ahead_m': 1.45,        # agreed space along the start heading
    'space_behind_m': 0.45,
}
# upper bounds: a precision limit above these no longer tells a working base from a broken one
MAXIMA = {'straight_error_m': 0.5, 'turn_error_deg': 45, 'turn_translation_m': 0.2, 'rest_motion_m': 0.05,
          'stop_travel_m': 0.5, 'space_ahead_m': 20.0, 'space_behind_m': 20.0}


def rest_wait_m(limits):
    """stop() waits for less motion than this per 1.2 s: 2 mm for the reference, in proportion to rest_motion_m."""
    return 0.002 * limits['rest_motion_m'] / DEFAULTS['rest_motion_m']


def heading_guard_deg(limits):
    """guard() stops the run when the heading drifts beyond this from the start line (straight moves would leave the
    space): 20 deg for the reference, in proportion to turn_error_deg, which the turns of F6 may leave behind."""
    return 20 * limits['turn_error_deg'] / DEFAULTS['turn_error_deg']


def _unique(pairs):
    names = [k for k, _ in pairs]
    if len(names) != len(set(names)):
        raise ValueError('TOLERANCES_INVALID: a name appears twice: %s' % ', '.join(sorted({n for n in names if names.count(n) > 1})))
    return dict(pairs)


def _number(name, v):
    if type(v) not in (int, float) or not math.isfinite(v):
        raise ValueError('TOLERANCES_INVALID: %s must be a number, got %r' % (name, v))
    if not 0 < v <= MAXIMA[name]:
        raise ValueError('TOLERANCES_INVALID: %s=%r outside (0, %s]' % (name, v, MAXIMA[name]))
    return v


def load(path, clear_space=None):
    """(limits, 'file'|'default', sha256 of the file or None). A space larger than the default needs clear_space
    'AHEAD,BEHIND' equal to it: the operator's own statement of the space that is clear now."""
    limits = dict(DEFAULTS)
    if path is None:
        if clear_space:
            raise ValueError('CLEAR_SPACE_WITHOUT_TOLERANCES: --clear-space confirms the space a --tolerances file sets')
        return limits, 'default', None
    raw = Path(path).read_bytes()
    try:
        data = json.loads(raw, object_pairs_hook=_unique)
    except OverflowError as ex:
        raise ValueError('TOLERANCES_INVALID: %s' % ex) from ex
    if not isinstance(data, dict):
        raise ValueError('TOLERANCES_INVALID: a JSON object of names to numbers is required')
    unknown = sorted(set(data) - set(DEFAULTS))
    if unknown:
        raise ValueError('TOLERANCES_INVALID: not a settable limit: %s (safety limits cannot be set)' % ', '.join(unknown))
    for name, v in data.items():
        limits[name] = _number(name, v)
    ahead, behind = limits['space_ahead_m'], limits['space_behind_m']
    if ahead > DEFAULTS['space_ahead_m'] or behind > DEFAULTS['space_behind_m']:
        try:
            stated = [float(x) for x in (clear_space or '').split(',')]
        except ValueError:
            stated = []
        if stated != [ahead, behind]:
            raise ValueError('CLEAR_SPACE_REQUIRED: the file sets %.2f m ahead / %.2f m behind, more than the reference '
                             'space; confirm the floor is clear that far and pass --clear-space %s,%s' % (ahead, behind, ahead, behind))
    return limits, 'file', hashlib.sha256(raw).hexdigest()
