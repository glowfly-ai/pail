#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
"""Trial of the experimental dual signature (Ed25519 + ML-DSA-65). No robot moves: the inputs are stand-in nodes.

What one run does, with the evaluation Issuer image and the ROS 2 Lyrical gate image (Ubuntu 26.04) of the bundle:

  1. makes the keys of this run in a directory of this run: a root key pair of each kind and the ML-DSA-65 key of the
     Issuer, with `pail-keyring-sign` of the Issuer image, offline; signs the key list twice (the trust bundle);
  2. starts the Issuer in the development profile, the robot agent and the gate node; no port is published;
  3. submits one plan and waits for the gate to PERMIT it; the Issuer log names the two signers of the permit, and the
     Issuer's record of that permit is read for its dual-signature envelope: the key names and the lengths of the two
     signatures (read, not verified: the gate verifies);
  4. gives the gate a copy of the trust bundle with ONE character of its Ed25519 root signature changed, then a copy
     with one character of its ML-DSA-65 root signature changed: the gate refuses each bundle for its own reason and
     permits nothing; with the signed bundle back it permits again;
  5. removes the containers, the network and the keys, also when a step failed.

It does not show the refusal of a changed permit signature (the gate's own tests cover that): this example has no
checker that gives a changed permit to the gate.

usage: python3 pail-core/examples/pqc/run.py            in an extracted bundle whose optional Lyrical gate archive is loaded
       python3 run.py --issuer-image REF --gate-image REF     with two images named by the caller
exit code: 0 PASS, 1 FAIL, 2 the run could not be set up (images, folder), 3 BLOCKED (Docker could not start the stack)
"""
import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True      # a run leaves no file in the bundle it is started from (the modules it imports from it)
HERE = Path(__file__).resolve().parent
CORE = HERE.parents[1]
ROBOT = 'robot-01'
OBJECT = 'trial-box'
# What the gate says when it refuses a trust bundle (libpail_gate/src/keyring_bundle.cpp): one reason for each signature.
REFUSALS = {'ed25519-root-signature-changed': 'ERR_BUNDLE_SIG', 'mldsa-root-signature-changed': 'ERR_BUNDLE_PQ_SIG'}
FIELDS = {'ed25519-root-signature-changed': 'root_sig_b64', 'mldsa-root-signature-changed': 'root_pq_sig_b64'}
SIGNERS = {'1': 'ed25519', '2': 'ml-dsa-65'}           # the algorithm numbers of the Issuer's signer log line
ISSUER_KEY_IDS = ('dev-key-1', 'pq-key-1')             # the names this run gives the two keys of the Issuer (prepare)
SIGNATURE_BYTES = (64, 3309)                           # the length of an Ed25519 and of an ML-DSA-65 signature
ENVELOPE_MARK = b'PAIL-SIG'
SITE_MODEL = """site: pqc-trial
schema: v3
zones:
  - id: trial-zone
    type: work_area
    adjacent: []
objects:
  - id: %s
    at: trial-zone
robots:
  - id: %s
    capabilities: [move]
    schema: v3
    home: trial-zone
    robot_class: diff_drive_amr
""" % (OBJECT, ROBOT)


class Failed(Exception):
    """A step did not do what the run needs; the message is the verdict line."""


class Blocked(Failed):
    """Docker could not start what the run needs: the run could not be made, which is not a verdict on the product."""


def daemon_condition(text):
    """'CODE — cause — next action' when the output of a failed Docker command names a known condition of the host
    (the table every runner of the Core reads: examples/common/compose_failure.py), else ''."""
    common = str(CORE / 'examples/common')
    if common not in sys.path:
        sys.path.insert(0, common)
    try:
        import compose_failure
    except ImportError:
        return ''
    return compose_failure.explain(text)


def change_signature(text, field):
    """The bundle text with ONE character of one signature field changed. The field stays base64 of the same length,
    so the gate reaches its signature check instead of stopping at the parser. Nothing else of the text changes."""
    if field not in FIELDS.values():
        raise ValueError('only a root signature field is changed: ' + field)
    old = json.loads(text)[field]
    at = len(old) // 2
    new = old[:at] + ('A' if old[at] != 'A' else 'B') + old[at + 1:]
    if text.count('"%s"' % old) != 1 or len(base64.b64decode(new, validate=True)) != len(base64.b64decode(old, validate=True)):
        raise ValueError('the signature field %s cannot be changed in place' % field)
    return text.replace('"%s"' % old, '"%s"' % new)


def bundle_refusal(log):
    """The reason the gate gave for refusing its trust bundle, or '' when its log names none."""
    found = re.search(r'\bERR_BUNDLE_[A-Z_]+\b', log)
    return found.group(0) if found else ''


def issued_permit(log, chain):
    """The bytes of the permit the Issuer recorded for this chain (its audit line TOKEN_ISSUED), or None."""
    for line in log.splitlines():
        if ' AUDIT {' not in line:
            continue
        try:
            record = json.loads(line[line.index('{'):])
            if record.get('kind') == 'TOKEN_ISSUED' and record.get('chain_id') == chain and record.get('signed_token_b64'):
                return base64.b64decode(record['signed_token_b64'], validate=True)
        except ValueError:
            continue
    return None


def _varint(data, at):
    value = shift = 0
    while True:
        if at >= len(data) or shift > 63:
            raise ValueError('not a varint')
        byte = data[at]
        at += 1
        value |= (byte & 0x7f) << shift
        if not byte & 0x80:
            return value, at
        shift += 7


def permit_envelope(token):
    """What the bytes of a permit say about its dual-signature envelope: the names of its keys and the lengths of its
    signatures. The envelope is one length-delimited field of the permit message and must fill that field exactly;
    None when there is no such field. Nothing is verified here: the gate verifies."""
    at = 0
    try:
        while at < len(token):
            tag, at = _varint(token, at)
            kind = tag & 7
            if kind == 2:
                size, at = _varint(token, at)
                field = token[at:at + size]
                if len(field) != size:
                    return None
                at += size
                if field.startswith(ENVELOPE_MARK):
                    return _envelope(field)
            elif kind == 0:
                _, at = _varint(token, at)
            elif kind in (1, 5):
                at += 8 if kind == 1 else 4
            else:
                return None
    except ValueError:
        return None
    return None


def _envelope(token):
    try:
        at = len(ENVELOPE_MARK) + 3 + 8                      # format version, purpose, policy generation
        count = token[at]
        at += 1
        keys, sizes = [], []
        for _ in range(count):                               # slot (2), key generation (8), length of the name (1), the name
            n = token[at + 10]
            name = token[at + 11:at + 11 + n]
            if len(name) != n:
                return None
            keys.append(name.decode('ascii'))
            at += 11 + n
        if at + 4 > len(token):
            return None
        at += 4 + int.from_bytes(token[at:at + 4], 'big')    # the signed body
        for _ in range(count):
            if at + 2 > len(token):
                return None
            n = int.from_bytes(token[at:at + 2], 'big')
            if at + 2 + n > len(token):
                return None
            sizes.append(n)
            at += 2 + n
    except (IndexError, UnicodeDecodeError):
        return None
    if at != len(token):                                     # bytes after the last signature: not the envelope the Issuer writes
        return None
    return {'key_ids': keys, 'signature_bytes': sizes}


def issuer_signers(log):
    """The signers the Issuer log names as having signed: ['ed25519', 'ml-dsa-65'] for a dual-signed permit."""
    seen = {m.group(1) for m in re.finditer(r'issuer provider kind=\S+ algorithm=(\d+) generation=\d+ success=true', log)}
    return [SIGNERS[n] for n in sorted(SIGNERS) if n in seen]


def judge(result):
    """[] when the run showed everything it is for; otherwise one sentence for each fact that is missing or wrong."""
    problems = []
    if result.get('issuer_signers') != ['ed25519', 'ml-dsa-65']:
        problems.append('the Issuer log does not name two signers of the permit: %s' % result.get('issuer_signers'))
    envelope = result.get('permit_envelope') or {}
    if result.get('permit_recorded') is not True:
        problems.append('the Issuer log has no TOKEN_ISSUED record of the permitted plan')
    elif envelope.get('key_ids') != list(ISSUER_KEY_IDS) or envelope.get('signature_bytes') != list(SIGNATURE_BYTES):
        problems.append('the permit of the plan does not carry a dual-signature envelope with the two keys of this run: %s' % (envelope or 'no envelope'))
    checks = result.get('checks') or []
    by = {}
    for row in checks:
        by.setdefault(row.get('case'), []).append(row)
    for case in ('good-bundle', 'good-bundle-again'):
        rows = by.get(case, [])
        if len(rows) != 1 or rows[0].get('permit') is not True:
            problems.append('%s: the gate did not permit the plan with the signed bundle' % case)
    for case, reason in REFUSALS.items():
        rows = by.get(case, [])
        if len(rows) != 1:
            problems.append('%s: the check was not made exactly once' % case)
        elif rows[0].get('permit') is not False:
            problems.append('%s: the gate permitted a plan with the changed bundle' % case)
        elif rows[0].get('reason') != reason:
            problems.append('%s: the gate refused the bundle with %r, not with %s' % (case, rows[0].get('reason'), reason))
    return problems


def value(output, key):
    for line in (output or '').splitlines():
        if line.startswith(key + '='):
            return line.split('=', 1)[1].strip()
    raise Failed('pail-keyring-sign did not print %s' % key)


class Trial:
    def __init__(self, issuer, gate, work, project, run, out):
        self.issuer, self.gate, self.work, self.project, self.run_, self.out = issuer, gate, Path(work), project, run, out
        self.config = self.work / 'config'
        self.user = '%d:%d' % (os.getuid(), os.getgid())
        self.env = dict(os.environ, PAIL_PQC_STATE=str(self.work), PAIL_PQC_ISSUER_IMAGE=issuer, PAIL_PQC_GATE_IMAGE=gate,
                        PAIL_PQC_EXAMPLE=str(HERE), PAIL_PQC_USER=self.user)
        self.compose = ['docker', 'compose', '-p', project, '-f', str(HERE / 'compose.yaml')]
        self.plans = 0

    # ---- commands

    def call(self, argv, what, timeout=600, check=True, starts=False):
        """starts: the command makes Docker start something; when it fails for a known condition of the host, the run is BLOCKED."""
        try:
            done = self.run_([str(a) for a in argv], capture_output=True, text=True, timeout=timeout, env=self.env)
        except FileNotFoundError:
            if str(argv[0]) != 'docker':
                raise
            raise Blocked('DOCKER_NOT_FOUND — this computer has no `docker` command — install Docker with Compose, then run this example again')
        if check and done.returncode:
            text = ((done.stderr or '') + (done.stdout or '')).strip()
            cause = daemon_condition(text) if starts else ''
            if cause:
                raise Blocked(cause)
            raise Failed('%s: exit code %d: %s' % (what, done.returncode, text[-300:]))
        return done.stdout or ''

    def sign(self, mounts, args, what):
        return self.call(['docker', 'run', '--rm', '--pull', 'never', '-u', self.user, '--network', 'none'] + mounts + ['--entrypoint', 'pail-keyring-sign', self.issuer] + args, what, starts=True)

    def say(self, step, **facts):
        self.out('%s %s' % (step, json.dumps(facts, sort_keys=True)))

    # ---- step 1: the keys and the configuration of this run

    def prepare(self):
        for name in ('config/keys', 'root-keys', 'issuer-keys', 'scripts', 'blackbox', 'keyring-state-issuer', 'keyring-state-gate', 'agent-state', 'log'):
            (self.work / name).mkdir(parents=True)
        # the two root keys, offline, in the directory of this run
        root = self.sign(['-v', '%s:/root-keys' % (self.work / 'root-keys')], ['gen-root', '--pq', '--out', '/root-keys/root.json', '--key-id', 'pqc-trial-root'], 'the root keys')
        (self.config / 'keys/root_pub.b64').write_text(value(root, 'ROOT_PUBKEY_B64') + '\n')
        (self.config / 'keys/root_pq_pub.b64').write_text(value(root, 'ROOT_PQ_PUBKEY_B64') + '\n')
        # the ML-DSA-65 key of the Issuer: the tool writes the seed and prints the public key (its Ed25519 half is not used)
        issuer = self.sign(['-v', '%s:/issuer-keys' % (self.work / 'issuer-keys')], ['gen-root', '--pq', '--out', '/issuer-keys/issuer-pq.json', '--key-id', 'unused'], 'the ML-DSA-65 key of the Issuer')
        issuer_pq = value(issuer, 'ROOT_PQ_PUBKEY_B64')
        # the Ed25519 development keys and the public key list, as every example of the Core makes them
        shutil.copy2(CORE / 'scripts/gen_dev_keys.py', self.work / 'scripts/gen_dev_keys.py')
        self.call([sys.executable, '-B', self.work / 'scripts/gen_dev_keys.py'], 'the development keys')
        for name in ('policy.yaml', 'sros2_policy.xml', 'skills.diff_drive_amr.yaml'):
            shutil.copy2(CORE / 'config' / name, self.config / name)
        (self.config / 'site_model.yaml').write_text(SITE_MODEL)
        # SROS2 keystore, the mTLS certificates and the robot registry, made inside the Lyrical gate image
        self.call(['docker', 'run', '--rm', '--pull', 'never', '-u', self.user, '-e', 'HOME=/tmp', '--network', 'none', '-v', '%s:/src:ro' % CORE, '-v', '%s:/state' % self.work,
                   '--entrypoint', 'bash', self.gate, '-c', 'source /opt/ros/$ROS_DISTRO/setup.bash && bash /src/scripts/sros2_provision.sh /state/config %s' % ROBOT],
                  'sros2_provision.sh in the gate image', starts=True)
        pem = (self.config / 'grpc_certs' / ROBOT / 'client.crt').read_text()
        der = base64.b64decode(''.join(re.search(r'-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----', pem, re.S).group(1).split()))
        (self.config / 'requesters.yaml').write_text('version: 1\nrequesters:\n  - match: {caller: mtls, cert_sha256: "%s"}\n    kind: agentic_ai\n    id: pqc-trial\n    skills: [twist]\n'
                                                     % hashlib.sha256(der).hexdigest())
        registry = (self.config / 'robot_registry.yaml').read_text()
        if registry.count('version: 1\n') != 1 or registry.count('    role: robot\n') != 1:
            raise Failed('the robot registry of this Core has another shape; the signature profile cannot be added')
        # this robot gets dual-signed permits
        (self.config / 'robot_registry.yaml').write_text(registry.replace('version: 1\n', 'version: 2\n').replace('    role: robot\n', '    role: robot\n    signature_profile: dual\n'))
        # the key list: the Issuer key with both of its public keys, and the operator key (a schema-2 list takes these roles)
        keys = [k for k in json.loads((self.config / 'keys/keyring.json').read_text())['keys'] if k['key_id'] in ('dev-key-1', 'op-key-1')]
        for key in keys:
            if key['key_id'] == 'dev-key-1':
                key.update(ed_generation=1, ml_generation=1, ml_key_id='pq-key-1', mldsa65_spki_base64=issuer_pq)
        if [k['key_id'] for k in keys] != ['dev-key-1', 'op-key-1']:
            raise Failed('the development keyring of this Core has other keys than this example expects')
        now = int(time.time())
        (self.config / 'keys/payload.json').write_text(json.dumps(dict(policy_generation=1, bundle_version=1, issued_at_unix=now, expires_at_unix=now + 8 * 3600, keys=keys)))
        # one payload, two bundles: the Ed25519-signed form, and the form that also carries the ML-DSA-65 root signature
        self.sign(['-v', '%s:/config' % self.config, '-v', '%s:/root-keys' % (self.work / 'root-keys')],
                  ['sign', '--both', '--root', '/root-keys/root.json', '--root-pq', '/root-keys/root.json.pq', '--payload', '/config/keys/payload.json',
                   '--out', '/config/keys/keyring_bundle.json'], 'the signature of the trust bundle')
        self.good = (self.config / 'keys/keyring_bundle.json.v2').read_text()
        bundle = json.loads(self.good)
        self.say('KEYS', directory=str(self.work), bundle_schema=bundle['schema_version'], ed25519_root_signature_bytes=len(base64.b64decode(bundle['root_sig_b64'])),
                 mldsa_root_signature_bytes=len(base64.b64decode(bundle['root_pq_sig_b64'])))
        (self.config / 'keys/gate_bundle.json').write_text(self.good)

    # ---- step 2: the Issuer, the agent and the gate

    def up(self):
        self.call(self.compose + ['up', '-d'], 'docker compose up', timeout=900, starts=True)       # class-pin: compose-cause (read in call)
        self.wait_for(lambda: bool(self.states()), 90, 'the gate node did not report a state')
        self.say('STARTED', project=self.project, profile='dev', published_ports=0)

    def states(self):
        path = self.work / 'log/planner.log'
        rows = []
        for line in (path.read_text().splitlines() if path.is_file() else []):
            if line.startswith('{') and '"state"' in line:
                try:
                    rows.append(json.loads(line))
                except ValueError:                    # the node is writing this line right now; the next reading has it
                    continue
        return rows

    def wait_for(self, done, seconds, message):
        end = time.time() + seconds
        while time.time() < end:
            if done():
                return
            time.sleep(1)
        raise Failed(message)

    def submit(self):
        self.plans += 1
        answer = self.call(self.compose + ['exec', '-T', 'issuer', '/usr/local/bin/submit_plan', '-addr', '127.0.0.1:50061', '-robot', ROBOT,
                                           '-plan', 'pqc-trial-%d' % self.plans, '-target', OBJECT, '-step-type', 'twist', '-json'], 'submit_plan')
        try:
            data = json.loads(answer[answer.index('{'):])
        except ValueError:
            raise Failed('submit_plan did not answer with its JSON document')
        if data.get('status') != 'ACCEPTED' or not data.get('chain_id'):
            raise Failed('the Issuer did not accept the plan: %s %s' % (data.get('status'), data.get('rejected_reason')))
        return data['chain_id']

    def logs(self, service):
        return self.call(self.compose + ['logs', '--no-color', service], 'docker compose logs ' + service, check=False)

    # ---- steps 3 and 4: a permit with the signed bundle, a refusal with each changed copy

    def with_bundle(self, case, text, first=False):
        """Give the gate this bundle, start it again, submit a plan and see what the gate does with it."""
        loaded = lambda: [l for l in self.logs('robot').splitlines() if 'PAIL_GATE_TRUST loaded' in l]
        before = 0
        if not first:
            before = len(loaded())
            # stopped while its bundle and its state record change hands: nothing of the earlier check is read as this one's
            self.call(self.compose + ['stop', 'robot'], 'stop of the gate')
            (self.config / 'keys/gate_bundle.json').write_text(text)
            (self.work / 'log/planner.log').write_text('')
            self.call(self.compose + ['start', 'robot'], 'start of the gate')
        self.wait_for(lambda: len(loaded()) > before and bool(self.states()), 90, '%s: the gate node did not load a trust bundle and report a state' % case)
        reason = bundle_refusal(loaded()[-1])
        if reason and case not in REFUSALS:
            # the signed bundle itself was refused: say why at once (a gate that does not check the dual signature answers ERR_BUNDLE_SCHEMA)
            raise Failed('%s: the gate refused the signed trust bundle with %s; this example needs the ROS 2 Lyrical gate image' % (case, reason))
        chain = self.submit()
        if case in REFUSALS:
            # the record of the gate was emptied when the bundle changed hands: ANY permit in it is a permit with the changed bundle
            permitted = lambda: any(r.get('state') == 'PERMIT' for r in self.states())
        else:
            permitted = lambda: any(r.get('state') == 'PERMIT' and r.get('chain') == chain for r in self.states())
        if case in REFUSALS:
            # the plan is accepted and its permit reaches the gate: the gate has to answer it for lack of trust, never permit it
            self.wait_for(lambda: any(r.get('reason') == 'ERR_TRUST_UNAVAILABLE' for r in self.states()) or permitted(), 60,
                          '%s: the gate did not answer the accepted plan' % case)
            time.sleep(5)
        else:
            self.wait_for(permitted, 60, '%s: the gate did not permit the accepted plan %s' % (case, chain))
        row = {'case': case, 'permit': permitted(), 'reason': reason, 'chain': chain, 'gate_states': sorted({'%s %s' % (r.get('state'), r.get('reason')) for r in self.states()})}
        self.say('CHECK', **row)
        return row

    def checks(self):
        before = len(self.logs('issuer').splitlines())          # the Issuer names both signers once at its start: not the signers of a permit
        rows = [self.with_bundle('good-bundle', self.good, first=True)]
        log = self.logs('issuer')
        signers = issuer_signers('\n'.join(log.splitlines()[before:]))
        token = issued_permit(log, rows[0]['chain'])
        envelope = permit_envelope(token) if token is not None else None
        self.say('PERMIT', chain=rows[0]['chain'], issuer_signers=signers, permit_bytes=len(token) if token is not None else 0,
                 envelope_key_ids=(envelope or {}).get('key_ids', []), envelope_signature_bytes=(envelope or {}).get('signature_bytes', []))
        for case, field in FIELDS.items():
            rows.append(self.with_bundle(case, change_signature(self.good, field)))
        rows.append(self.with_bundle('good-bundle-again', self.good))
        return {'issuer_signers': signers, 'permit_recorded': token is not None, 'permit_envelope': envelope, 'checks': rows}

    # ---- step 5: nothing is left

    def cleanup(self, logs=None):
        if logs:
            try:
                Path(logs).mkdir(parents=True, exist_ok=True)
                for service in ('issuer', 'robot'):
                    (Path(logs) / (service + '.log')).write_text(self.logs(service))
                if (self.work / 'log/planner.log').is_file():
                    shutil.copy2(self.work / 'log/planner.log', Path(logs) / 'planner.log')
            except Exception as exc:              # the logs are a convenience; the cleanup below is not
                self.out('CLEANUP could not copy the logs: %s' % exc)
        not_run = []

        def quiet(argv, timeout):
            """A cleanup command that cannot be run (no Docker, a timeout) must not keep the keys from being removed."""
            try:
                return self.run_([str(a) for a in argv], capture_output=True, text=True, timeout=timeout, env=self.env)
            except Exception as exc:
                not_run.append('%s: %s' % (' '.join(str(a) for a in argv[:2] + argv[-1:]), type(exc).__name__))
                return None
        down = quiet(self.compose + ['down', '--volumes', '--remove-orphans'], 600)
        shutil.rmtree(self.work, ignore_errors=True)
        left = {}
        for kind, argv in (('containers', ['docker', 'ps', '-a', '-q', '--filter', 'label=com.docker.compose.project=' + self.project]),
                           ('networks', ['docker', 'network', 'ls', '-q', '--filter', 'label=com.docker.compose.project=' + self.project]),
                           ('volumes', ['docker', 'volume', 'ls', '-q', '--filter', 'label=com.docker.compose.project=' + self.project])):
            listed = quiet(argv, 120)
            # -1: could not be listed (the command did not run, or it failed): that is not "nothing left"
            left[kind] = len((listed.stdout or '').split()) if listed is not None and listed.returncode == 0 else -1
        facts = dict(left, down_exit_code=down.returncode if down is not None else -1, keys_directory_removed=not self.work.exists())
        if not_run:
            facts['could_not_run'] = not_run
        self.out('CLEANUP %s' % json.dumps(facts, sort_keys=True))
        return facts['down_exit_code'] == 0 and not any(left.values()) and not self.work.exists()


def bundle_images():
    """The Issuer image and the Lyrical gate image of the extracted bundle this file is in, as its lock pins them."""
    sys.path.insert(0, str(CORE / 'examples/common'))
    import evaluation_runtime
    import ros_distro
    import target_platform
    images = evaluation_runtime.runtime_images(CORE)
    lock = json.loads((CORE.parent / 'images.lock.json').read_text())
    archives = target_platform.image_archives(lock['release_id'], lock['architecture'])
    # the profile of this example: ROS 2 Lyrical. A bundle whose optional gate archive is not loaded says which file to fetch.
    role = ros_distro.select_gate({'platform': {'ros': 'lyrical'}}, images, archives)
    return images['issuer'], images[role]


def main(argv=None, run=subprocess.run, out=print):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--issuer-image', help='the evaluation Issuer image (default: the one the lock of this bundle pins)')
    ap.add_argument('--gate-image', help='the ROS 2 Lyrical gate image (default: the one the lock of this bundle pins)')
    ap.add_argument('--work', help='a directory that does not exist yet, for the keys of this run (default: a new temporary directory); it is removed at the end')
    ap.add_argument('--logs', help='copy the logs of the containers to this directory before they are removed')
    ap.add_argument('--project', default='pail-pqc-%d' % os.getpid(), help='docker compose project name')
    a = ap.parse_args(argv)
    if bool(a.issuer_image) != bool(a.gate_image):
        ap.error('name both images or neither')
    try:
        issuer, gate = (a.issuer_image, a.gate_image) if a.issuer_image else bundle_images()
    except Exception as exc:
        out('PQC_EXAMPLE: FAIL the images of this bundle: %s' % exc)
        return 2
    if a.work:
        work = Path(a.work)
        if work.exists():
            out('PQC_EXAMPLE: FAIL %s exists; the keys of a run get a directory of their own' % work)
            return 2
        work.mkdir(parents=True, mode=0o700)
    else:
        work = Path(tempfile.mkdtemp(prefix='pail-pqc-'))
    trial = Trial(issuer, gate, work, a.project, run, out)
    problems, blocked = ['the run did not finish'], ''
    try:
        trial.prepare()
        trial.up()
        problems = judge(trial.checks())
    except Blocked as exc:
        blocked = str(exc)
    except Failed as exc:
        problems = [str(exc)]
    except Exception as exc:                          # a tool that could not be started, a file that is not there
        problems = ['%s: %s' % (type(exc).__name__, exc)]
    finally:
        clean = trial.cleanup(a.logs)
    if blocked:
        out('PQC_EXAMPLE: BLOCKED %s%s' % (blocked, '' if clean else '; the cleanup left something behind (see the CLEANUP line)'))
        return 3
    if not clean:
        problems = list(problems) + ['the cleanup left something behind (see the CLEANUP line)']
    if problems:
        out('PQC_EXAMPLE: FAIL ' + '; '.join(problems))
        return 1
    out('PQC_EXAMPLE: PASS a dual-signed permit was accepted by the ROS 2 Lyrical gate; a trust bundle with either root signature changed was refused')
    return 0


if __name__ == '__main__':
    sys.exit(main())
