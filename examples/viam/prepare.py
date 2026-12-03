# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
"""Container-side preparation of the Viam conformance rig (pvs-public/conformance/rig_viam.sh).

Runs once per `up`, as root, inside the Core tools image of an evaluation bundle, with no network. It writes fresh
development keys and the configuration the rig's containers read into the rig's own volumes:

  /state/private   read by the Issuer only: signing keys, the agent key, the blackbox directory
  /state/public    read by the robot agent and the interposer: verification keyring, policy, registries
  /run/viam        shared run directory: gate log, tap log, case rows

Nothing here is a production key or a customer configuration, and nothing is read from the source tree's own
key directories. Inputs are mounted read-only under /core and /rig by the rig script.
"""
import hashlib
import importlib.util
import os
import shutil
import sys
from pathlib import Path

import yaml

STATE = Path('/state')
CORE = Path('/core')
RIG = Path('/rig')
RUN = Path('/run/viam')
SERVICE_UID = 10001
INPUTS = {
    'policy.yaml': CORE / 'policy.yaml',
    'skills.viam_base.yaml': CORE / 'skills.viam_base.yaml',
    'interposer.yaml': CORE / 'interposer.yaml',
    'site_model.yaml': RIG / 'fixtures/site.yaml',
}


def prepare():
    for name, source in INPUTS.items():
        if not source.is_file():
            raise SystemExit('RIG_INPUT_MISSING: %s (%s) is not mounted' % (name, source))
    private, public = STATE / 'private/config', STATE / 'public/config'
    for path, mode in [(STATE / 'private', 0o700), (private, 0o700), (STATE / 'private/blackbox', 0o700),
                       (STATE / 'private/agent-key', 0o700), (STATE / 'public', 0o755), (public, 0o755),
                       (public / 'keys', 0o755), (RUN, 0o755)]:
        path.mkdir(parents=True, exist_ok=True)
        path.chmod(mode)
    spec = importlib.util.spec_from_file_location('keygen', '/opt/pail/keygen.py')
    keygen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(keygen)
    keygen.KEYS = str(private / 'keys')
    keygen.selftest()
    keygen.generate(False)
    agent_key = STATE / 'private/agent-key/agent_ed25519.json'
    shutil.copyfile(private / 'keys/agent_ed25519.json', agent_key)
    agent_key.chmod(0o600)
    for base in (private, public):
        for name, source in INPUTS.items():
            shutil.copyfile(source, base / name)
            (base / name).chmod(0o644)
    # Synthetic, unused TLS fingerprint: the rig's transport is plaintext on isolated container networks.
    registry = {'version': 1, 'robots': [{'robot_id': 'robot-1', 'role': 'robot',
                                          'fingerprints': [hashlib.sha256(b'viam-rig-software-only-unused-tls-binding').hexdigest()]}]}
    for base in (private, public):
        (base / 'robot_registry.yaml').write_text(yaml.safe_dump(registry))
        (base / 'robot_registry.yaml').chmod(0o644)
    shutil.copyfile(private / 'keys/keyring.json', public / 'keys/keyring.json')
    (public / 'keys/keyring.json').chmod(0o644)
    for base in (STATE / 'private', RUN):
        for path in [base] + list(base.rglob('*')):
            if path.is_symlink():
                raise SystemExit('RIG_STATE_SYMLINK: unexpected symlink in generated state: %s' % path)
            os.chown(path, SERVICE_UID, SERVICE_UID)
    print('PREPARED: fresh development keys, public verification material, run directory')


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    prepare()
