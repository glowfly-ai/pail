# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
"""Read-only planner diagnostic: explain an enforced ERR_NO_TOKEN block by a plan lookup.

The transport must authenticate the Issuer and the caller and enforce its RPC deadline.
The planner owns the context generation. The result never produces a command or a replan.
"""
import math
import time

NO_PERMIT_UNCONFIRMED = 'no permit; cause not confirmed'
PLAN_CANCELLED = 'plan cancelled'


def explain(gate, context, current, lookup, timeout=2.0):
    """Keep the enforcement reason; add an explanation only from a fresh, matching lookup.

    gate: the gate observation (mode, state, reason). context: (run, plan_id, generation).
    current: returns the planner's current context. lookup(plan_id, timeout): the plan status
    RPC, returning a dict with plan_id and status.
    """
    reason = gate.get('reason')
    result = dict(reason=reason, explanation=NO_PERMIT_UNCONFIRMED)
    if (gate.get('mode'), gate.get('state'), reason) != ('enforce', 'BLOCK', 'ERR_NO_TOKEN'):
        return result
    if not (isinstance(context, tuple) and len(context) == 3 and
            all(isinstance(s, str) and s.strip() for s in context[:2]) and
            type(context[2]) is int and context[2] >= 0 and
            type(timeout) in (int, float) and math.isfinite(timeout) and timeout > 0):
        return result
    try:
        deadline = time.monotonic() + timeout
        if current() != context:
            return result
        response = lookup(context[1], timeout)
        if (current() == context and time.monotonic() < deadline and
                isinstance(response, dict) and response.get('plan_id') == context[1] and
                response.get('status') == 'CANCELLED'):
            result['explanation'] = PLAN_CANCELLED
    except Exception:
        # A diagnostic failure cannot grant anything. The transport owns logging.
        pass
    return result
