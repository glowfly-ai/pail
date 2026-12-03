# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
"""Check a declared Jazzy/6.2 manifest, not runtime compatibility or SDK consent."""
import argparse
import hashlib
import json
import re
from pathlib import Path

TEXT = 'pail_commit sdk_version sdk_build sdk_source os cpu gpu driver ros rmw dds python rclpy bridge_kind bridge_version security_mode scene_id'.split()
CLEARANCES = ('sdk_access', 'terms_cleared', 'gpu_budget_cleared')
TARGET = {'os': 'ubuntu-24.04', 'cpu': 'amd64', 'ros': 'jazzy', 'sdk_version': '6.2'}


def identified(value):
    return isinstance(value, str) and value.strip().lower() not in ('', 'unknown', 'tbd', 'unverified', 'pending', 'n/a')


def evaluate(manifest):
    missing, invalid = [], []
    for key in TEXT + list(CLEARANCES) + ['topics']:
        if manifest.get(key) is None or manifest[key] == '':
            missing.append(key)
            continue
        value = manifest[key]
        if key in TEXT:
            ok = identified(value) and (key not in TARGET or value == TARGET[key])
            if ok and key == 'pail_commit':
                ok = re.fullmatch('[0-9a-f]{40}', value)
        elif key in CLEARANCES:
            ok = value is True
        else:
            ok = isinstance(value, list) and value and all(isinstance(t, dict) and all(identified(t.get(f)) for f in ('name', 'type', 'qos')) for t in value)
        if not ok:
            invalid.append(key)
    return dict(status='BLOCKED' if missing or invalid else 'READY', missing=missing, invalid=invalid)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('manifest', type=Path)
    path = p.parse_args().manifest
    try:
        raw = path.read_bytes()
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError('expected JSON object')
        result = evaluate(data)
        result['manifest_sha256'] = hashlib.sha256(raw).hexdigest()
    except (ValueError, OSError) as exc:
        result = dict(status='BLOCKED', missing=[], invalid=['manifest'], error=str(exc))
    print(json.dumps(result, sort_keys=True))
    return 0 if result['status'] == 'READY' else 2


if __name__ == '__main__':
    raise SystemExit(main())
