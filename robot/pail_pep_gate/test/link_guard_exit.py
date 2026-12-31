# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd

"""T-LG-G5 (start-up and link robustness test LLD v1): the built gate and bridge, started alone, leave with exit status 75.

Run directly with the built programs in an isolated ROS dev fixture (like shutdown_signals.py):
  link_guard_exit.py <pep_gate_node> <motion_bridge_node> <policy file>
Nobody else is on the ROS domain, so the link each program needs never comes. Expected, from the rule in
pail_deploy_guard/link_guard.hpp: nothing for 90 s after the start, then the line PAIL_<X>_RELINK attempt=1/3 ...
and exit status 75; a second start in the same boot leaves as attempt 2; a program stopped by SIGTERM before that
ends with 0. The real 1 s timer and the real exit path are what this measures (the batteries hand the time in)."""
import os
import signal
import subprocess
import sys
import tempfile
import time

GATE, BRIDGE, POLICY = sys.argv[1], sys.argv[2], sys.argv[3]
BASE = dict(os.environ, PAIL_PROFILE='dev', PAIL_SEAL_DEADLINE_MS='50', PAIL_GRPC_TLS='off',
            PAIL_GRPC_INSECURE_ACK='i-accept-plaintext')
BASE.pop('PAIL_LINK_GUARD', None)
BASE.pop('RUNTIME_DIRECTORY', None)
ARGS = {'gate': [GATE, '--ros-args', '-p', 'token_provider_mode:=notoken', '-p', 'robot_id:=exit-robot', '-p', 'policy_file:=' + POLICY],
        'bridge': [BRIDGE]}
MISSING = {'gate': 'bridge,evidence,safety', 'bridge': 'driver'}


def start(kind, state, domain, extra=None):
    env = dict(BASE, PAIL_LINK_GUARD_STATE=state, ROS_DOMAIN_ID=str(domain), **(extra or {}))
    return subprocess.Popen(ARGS[kind], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT), time.monotonic()


def finish(p, t0, limit):
    try:
        out = p.communicate(timeout=limit)[0].decode(errors='replace')
    except subprocess.TimeoutExpired:
        p.kill()
        return None, p.communicate()[0].decode(errors='replace'), time.monotonic() - t0
    return p.returncode, out, time.monotonic() - t0


def main():
    ok = True
    with tempfile.TemporaryDirectory() as d:
        # attempt 1 of both programs side by side, each on a ROS domain of its own
        runs = {k: start(k, '%s/%s.state' % (d, k), 71 + i) for i, k in enumerate(('gate', 'bridge'))}
        # meanwhile: a gate stopped by SIGTERM after 5 s ends with 0, not 75
        p, t0 = start('gate', d + '/term.state', 73)
        time.sleep(5)
        p.send_signal(signal.SIGTERM)
        rc, out, took = finish(p, t0, 20)
        good = rc == 0 and '_RELINK' not in out
        print('%s a gate stopped by SIGTERM ends with 0 (rc=%s after %.1f s)' % ('PASS' if good else 'FAIL', rc, took))
        ok &= good
        for kind, (p, t0) in runs.items():
            rc, out, took = finish(p, t0, 130)
            prefix = 'PAIL_GATE' if kind == 'gate' else 'PAIL_BRIDGE'
            line = '%s_RELINK attempt=1/3 missing=%s waited_s=90 — leaving to be started again (exit 75)' % (prefix, MISSING[kind])
            good = rc == 75 and line in out and 88 <= took <= 100
            print('%s the %s alone leaves with 75 after 90 s (rc=%s after %.1f s, line %s)' % ('PASS' if good else 'FAIL', kind, rc, took, 'found' if line in out else 'MISSING'))
            if not good:
                print(out[-1500:])
            ok &= good
            state = open('%s/%s.state' % (d, kind)).read().split()
            good = len(state) == 4 and state[0] == 'v1' and state[2:] == ['1', '0']
            print('%s the %s stored attempt 1 before it left (%s)' % ('PASS' if good else 'FAIL', kind, ' '.join(state)))
            ok &= good
        # switched off: the bridge alone is still running after 100 s
        p, t0 = start('bridge', d + '/off.state', 74, {'PAIL_LINK_GUARD': 'off'})
        time.sleep(100)
        alive = p.poll() is None
        p.send_signal(signal.SIGTERM)
        rc, out, took = finish(p, t0, 20)
        good = alive and rc == 0 and 'PAIL_BRIDGE_LINK_GUARD off (PAIL_LINK_GUARD=off)' in out
        print('%s PAIL_LINK_GUARD=off: the bridge alone is still up after 100 s and says the guard is off (rc=%s)' % ('PASS' if good else 'FAIL', rc))
        ok &= good
    print('passed' if ok else 'FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
