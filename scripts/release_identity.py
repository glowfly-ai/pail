#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
"""Check/generate current delivery instructions from release.json; never embed ZIP's own hash.

release.json schema 2 names three archives of one candidate: `full` (the complete tree),
`core` (PAIL-Core, Apache-2.0) and `issuer` (PAIL-Issuer, an overlay over core under its own licence file).
"""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True

ARTIFACT_KEYS = ('full', 'core', 'issuer')
# schema-3 release id: the final public release `x.y.z`, or `x.y.z-preview.n` during the run-up to
# it. The rc form (`x.y.z-rc.<yyyymmdd>.<n>`) belongs to schema 2 and is not accepted here.
# fullmatch, not match: a trailing space or newline must stay a rejection.
SCHEMA3_RELEASE = re.compile(r'\d+\.\d+\.\d+(?:-preview\.\d+)?')
# The ROS 2 packages built from this source, each with its directory in the development tree (beside the identity
# root, which is `oss/` there) and in the public Core (under the identity root). The `<version>` of each `package.xml`
# is the release identifier; `--write` sets it. A ROS package version is three numbers, so a preview identifier cannot
# be carried by a manifest.
PACKAGE_DIRECTORIES = (
    ('pail_proto', 'proto', 'sdk/proto'),
    ('pail_gate', 'libpail_gate', 'libpail_gate'),
    ('pail_msgs', 'pail_ws/src/pail_msgs', 'robot/pail_msgs'),
    ('pail_deploy_guard', 'pail_ws/src/pail_deploy_guard', 'robot/pail_deploy_guard'),
    ('pail_pep_gate', 'pail_ws/src/pail_pep_gate', 'robot/pail_pep_gate'),
    ('pail_motion_bridge', 'pail_ws/src/pail_motion_bridge', 'robot/pail_motion_bridge'),
    ('pail_action_observer', 'pail_ws/src/pail_action_observer', 'robot/pail_action_observer'),
    ('pail_robot', 'pail_ws/src/pail_robot', 'robot/pail_robot'),
)
MANIFEST_VERSION = re.compile(rb'<version>[^<]*</version>')
ROS_PACKAGE_VERSION = re.compile(r'\d+\.\d+\.\d+')


def optional_archives(release):
    """File names of the optional image archives of one release: the ROS 2 Jazzy gate of the Linux amd64 delivery and,
    since 0.2.9, the ROS 2 Lyrical gate of the Linux ARM64 delivery.

    These are NOT identity artifacts. release.json keeps naming the four of the Linux ARM64 set; an optional archive is
    a separate, optional delivery that a bundle is complete without. Its name is made in one place, the role table
    `examples/common/target_platform.py` of the tree this script belongs to (beside `scripts/` in the public Core,
    under `oss/` in the development tree), and is read from there so that RELEASE.md cannot spell it another way."""
    return [row['name'] for row in _optional_rows(_role_table(), release)]


def _role_table():
    here = Path(__file__).resolve().parents[1]
    for base in (here, here / 'oss'):
        path = base / 'examples' / 'common' / 'target_platform.py'
        if path.is_file():
            spec = importlib.util.spec_from_file_location('pail_release_identity_target_platform', path)
            table = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(table)
            return table
    raise ValueError('examples/common/target_platform.py is not beside scripts/: the name of the optional image archive cannot be read')


def _optional_rows(table, release):
    return [{'name': row['name'], 'architecture': arch, 'role': role}
            for arch in table.ARCHITECTURES for row in table.image_archives(release, arch) if row['optional'] for role in row['roles']]


def optional_archive_rows(release):
    """Every optional image archive of one release with the architecture whose delivery has it and its image role."""
    return _optional_rows(_role_table(), release)


def optional_archive_sentences(release):
    """One line per optional archive for RELEASE.md, so that a document without it differs by exactly that line. What
    the archive holds and who needs it are the role's own sentences (target_platform.OPTIONAL_PURPOSE)."""
    table = _role_table()
    label = {'arm64': 'ARM64', 'amd64': 'amd64'}
    return ['The Linux %s delivery also has an optional image archive, `%s`: %s. It is a separate download, not inside the offline bundle, '
            'and it is verified and loaded like the other image archives. %s\n'
            % (label[row['architecture']], row['name'], table.OPTIONAL_PURPOSE[row['role']]['release'], table.OPTIONAL_PURPOSE[row['role']]['release_need'])
            for row in _optional_rows(table, release)]


def is_final_release(release):
    """True for a public release id, False for a preview one. The pattern above admits no other form."""
    return '-preview.' not in release


def unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError('Duplicate identity field: ' + key)
        obj[key] = value
    return obj


def safe_name(value, key):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', value):
        raise ValueError('Unsafe release identity: ' + key)


def load_identity(root):
    value = json.loads((root / 'release.json').read_text(), object_pairs_hook=unique)
    if value.get('schema_version') == 3:
        if set(value) != {'schema_version', 'release_id', 'root_directory', 'artifacts'}:
            raise ValueError('Unexpected distribution identity fields')
        release = value['release_id']
        if not isinstance(release, str) or not SCHEMA3_RELEASE.fullmatch(release):
            raise ValueError('Expected a semantic release identifier: x.y.z or x.y.z-preview.n')
        safe_name(value['root_directory'], 'root_directory')
        expected = {'core': f'PAIL-Core-{release}-src.zip',
                    'issuer': f'PAIL-Issuer-Eval-{release}-linux-arm64-image.tar',
                    'evaluation': f'PAIL-Evaluation-{release}.zip',
                    'offline': f'PAIL-Evaluation-{release}-linux-arm64-offline.zip'}
        if value['artifacts'] != expected or value['root_directory'] != 'pail-core':
            raise ValueError('Distribution artifact names/root disagree with release identity')
        value['artifact'] = expected['core']
        return value
    if set(value) != {'schema_version', 'release_id', 'root_directory', 'artifacts'} or value['schema_version'] != 2:
        raise ValueError('Unsupported release identity schema')
    for key in ['release_id', 'root_directory']:
        safe_name(value[key], key)
    arts = value['artifacts']
    if not isinstance(arts, dict) or set(arts) != set(ARTIFACT_KEYS):
        raise ValueError('artifacts must name exactly full, core and issuer')
    # <major>.<minor>.<patch>-rc.<yyyymmdd>.<n>[.<fix>] — the optional fourth field is a
    # documentation/packaging follow-up of the same candidate (first used by rc21.1).
    rc = re.fullmatch(r'\d+\.\d+\.\d+-rc\.(\d{8})\.(\d+)(?:\.(\d+))?', value['release_id'])
    for key in ARTIFACT_KEYS:
        safe_name(arts[key], 'artifacts.' + key)
        if not arts[key].endswith('.zip'):
            raise ValueError('Expected a ZIP artifact basename for ' + key)
        if rc and not arts[key].endswith('-' + rc[1] + '-rc' + rc[2] + ('.' + rc[3] if rc[3] else '') + '.zip'):
            raise ValueError('RC artifact date/number disagrees with release_id: ' + key)
    if len(set(arts.values())) != len(ARTIFACT_KEYS):
        raise ValueError('artifact basenames must be distinct')
    # Compatibility field for callers that address the complete tree.
    value['artifact'] = arts['full']
    return value


def block(identity, kind):
    # The schema-2 'one archive, both bundles' wording below is FROZEN: an earlier immutable archive's RELEASE.md was
    # generated from it and is still verified byte for byte by a maintainer test.
    # It describes that earlier delivery form, not the terms of a split Core delivery (see ISSUER_EVALUATION.md).
    release, folder = identity['release_id'], identity['root_directory']
    if identity['schema_version'] == 3:
        names = identity['artifacts']
        if kind == 'delivery':
            # A published release is not a local candidate; only the wording of this first sentence
            # differs between the two forms. Both keep the four-artifact sentence.
            opening = (f"Public release: **`{release}`**." if is_final_release(release)
                       else f"Current local candidate: **`{release}`**.")
            body = (f"{opening} Four separate artifacts per architecture; the Linux ARM64 set:\n\n"
                    f"- `{names['core']}` — Apache-2.0 Core source, including the complete robot gateway (one source ZIP for both architectures).\n"
                    f"- `{names['issuer']}` — Issuer evaluation image, executable only (Linux ARM64).\n"
                    f"- `{names['evaluation']}` — evaluation bootstrap; the runtime images are the separate TAR downloads of the same release.\n"
                    f"- `{names['offline']}` — same evaluation with the pinned Issuer and Microduck images included: the Microduck demo, no ROS 2.\n\n"
                    "The Microduck image is the separate download `PAIL-Core-Microduck-…-linux-arm64-image.tar` for the bootstrap bundle.\n"
                    "The TurtleBot3 demo is the offline bundle plus the optional ROS 2 Humble gate archive named below.\n"
                    "The Linux amd64 delivery uses the same names with `linux-amd64` in place of `linux-arm64`:\n"
                    "the evaluation bootstrap `…-linux-amd64.zip`, the offline bundle `…-linux-amd64-offline.zip`,\n"
                    "the Microduck image `PAIL-Core-Microduck-…-linux-amd64-image.tar` and the Issuer image `…-linux-amd64-image.tar`;\n"
                    "its `images.lock.json` says `amd64` and its VALIDATION names its own image identities.\n"
                    + ''.join(optional_archive_sentences(release)) +
                    "Each ZIP and TAR travels with a `.sha256` and a `.manifest.json`. Which set to use is decided by the\n"
                    "Docker daemon's CPU architecture, not by preference (the launcher refuses the other one).\n\n"
                    "Core builds and tests without the Issuer; the gate runs fail-closed until an issuer is present.\n"
                    "Evaluation uses the real single-node Issuer executable under separate evaluation terms.\n"
                    "The bootstrap bundle pulls nothing from a registry: load the image archives.\n"
                    "Offline means runtime, not rebuilding all source without dependencies.\n\n"
                    f"```sh\nshasum -a 256 -c {names['core']}.sha256\n```")
        elif kind == 'verify':
            body = (f"```sh\npython3 {folder}/scripts/verify_release.py \\\n"
                    f"  --root {folder} \\\n  --manifest {names['core']}.manifest.json \\\n"
                    f"  --zip {names['core']} \\\n  --expected-release {release} \\\n"
                    '  --expected-fingerprint "${PAIL_EXPECTED_FINGERPRINT:?Obtain the fingerprint independently from the publisher}"\n```\n\n'
                    "Obtain the manifest through a trusted channel. Set `PAIL_EXPECTED_FINGERPRINT` to the\n"
                    "fingerprint published outside every archive (above); the command refuses an unset or empty\n"
                    "value. The evaluation launcher checks its image lock before starting services; checksums\n"
                    "alone do not authenticate a publisher.")
        else:
            raise ValueError('Unknown identity block')
        return f'<!-- release-identity:{kind}:start -->\n{body}\n<!-- release-identity:{kind}:end -->'
    full, core, issuer = (identity['artifacts'][k] for k in ARTIFACT_KEYS)
    if kind == 'delivery':
        # The delivery is ONE archive. What makes the license boundary is not the split into
        # archives but four things — the cloud/issuer/ directory, the per-file SPDX header,
        # cloud/issuer/LICENSE and NOTICE — and this one archive carries all four. The manifest's
        # source_files_bundle names the bundle of every path, so a recipient of this archive
        # alone can decide the license of any file mechanically.
        body = (f'Current candidate: **`{release}`**. The delivery is **one archive** with a `.sha256`\n'
                f'and a `.manifest.json` beside it (three files):\n\n'
                f'- `{full}` — the complete tree. It carries **both license bundles**: PAIL-Core\n'
                f'  (Apache-2.0) and PAIL-Issuer (BUSL-1.1, under `cloud/issuer/`). The demos, the\n'
                f'  E2E runner and the Linux release gate consume this archive.\n\n'
                f'Which license covers a given file is answered three ways inside this one archive:\n'
                f'the `cloud/issuer/` directory with its own `LICENSE`, the per-file SPDX header, and\n'
                f'the manifest field `source_files_bundle` (`core` or `issuer` for every path, with\n'
                f'`bundle_file_counts` as the totals). See `README.md` §License and `NOTICE`.\n\n'
                f'**Split archives on request.** `{core}`\n'
                f'(PAIL-Core only, Apache-2.0) and `{issuer}`\n'
                f'(PAIL-Issuer only, BUSL-1.1) can be produced from the same source selection for\n'
                f'recipients who must not receive non-OSI-licensed source. They are not published by\n'
                f'default. PAIL-Core alone does **not** build or run the demos, the E2E runner or the\n'
                f'Linux gate — those build the issuing services from `cloud/issuer/`, and each runner\n'
                f'refuses with that reason. Extracting the PAIL-Issuer archive **over** PAIL-Core into\n'
                f'the same `{folder}` root reproduces this archive byte for byte.\n\n'
                'Run beside these files, even when older releases are also present:\n\n'
                f'```sh\nshasum -a 256 -c {full}.sha256\n```')
    elif kind == 'verify':
        body = (f'```sh\npython3 {folder}/scripts/verify_release.py \\\n'
                f'  --root {folder} \\\n  --manifest {full}.manifest.json \\\n'
                f'  --zip {full} \\\n  --expected-release {release}\n```\n\n'
                f'The `.manifest.json` must travel with the archive; the verifier reads it out of band\n'
                f'and refuses when it is absent. If you received the split archives instead, use\n'
                f'`{core}.manifest.json` with `--zip {core}`, and for the\n'
                f'PAIL-Issuer archive extracted on its own (not over core) add\n'
                f'`--identity-root <extracted PAIL-Core root>` — the overlay carries no `release.json`.\n'
                f'Extracted over core, the tree verifies against the complete-tree manifest above.')
    else:
        raise ValueError('Unknown identity block')
    return f'<!-- release-identity:{kind}:start -->\n{body}\n<!-- release-identity:{kind}:end -->'


def generated_document(text, identity):
    for kind in ['delivery', 'verify']:
        pattern = rf'<!-- release-identity:{kind}:start -->.*?<!-- release-identity:{kind}:end -->'
        text, count = re.subn(pattern, lambda _: block(identity, kind), text, flags=re.S)
        if count != 1:
            raise ValueError('Missing/duplicate generated identity block: ' + kind)
    return text


def manifest_paths(root):
    """The seven `package.xml` files of the tree that `root` is the identity root of; an empty list for a tree without
    the packages (an evaluation bundle, a test tree of the identity files alone).

    A tree that holds one of them has to hold all seven: a layout with a manifest missing is refused, not written in part."""
    base = Path(root).resolve()  # resolved: the parent of a relative `.` is `.`, not the directory above
    for column, top in ((2, base), (1, base.parent)):
        found = [(row[column], top.joinpath(row[column], 'package.xml')) for row in PACKAGE_DIRECTORIES]
        if any(path.is_file() for _, path in found):
            missing = [directory + '/package.xml' for directory, path in found if not path.is_file()]
            if missing:
                raise ValueError('Package manifest missing: ' + ', '.join(missing))
            return [path for _, path in found]
    return []


def manifests_with_release(root, release):
    """{path: bytes} of every package manifest with its version set to `release`. Only the version element changes.
    Nothing is written here: the caller writes after every input has been accepted."""
    paths = manifest_paths(root)
    if paths and not ROS_PACKAGE_VERSION.fullmatch(release):
        raise ValueError('Release identifier %r is not a ROS package version (x.y.z): the package manifests '
                         'cannot carry it' % release)
    out = {}
    for path in paths:
        data = path.read_bytes()
        count = len(MANIFEST_VERSION.findall(data))
        if count != 1:
            raise ValueError('%s: %d version elements, expected exactly one' % (path, count))
        out[path] = MANIFEST_VERSION.sub(lambda _: b'<version>' + release.encode() + b'</version>', data)
    return out


def validate_identity(root):
    identity = load_identity(root)
    if (root / 'VERSION').read_text().strip() != identity['release_id']:
        raise ValueError('VERSION disagrees with release.json')
    doc = (root / 'RELEASE.md').read_text()
    if generated_document(doc, identity) != doc:
        raise ValueError('RELEASE.md delivery commands disagree with release.json')
    artifacts = set(re.findall(r'PAIL-[A-Za-z0-9._-]+\.(?:zip|tar)', doc))
    # The four identity names of release.json, and beside them the optional image archives of this release (schema 3
    # only), each spelled exactly as the role table makes it for this release id. Every one of them has to be named,
    # and no other name may appear: another release's file, another spelling, a file that does not exist.
    expected = set(identity['artifacts'].values())
    if identity['schema_version'] == 3:
        expected |= set(optional_archives(identity['release_id']))
    if artifacts != expected:
        raise ValueError('RELEASE.md names a different set of artifact basenames')
    # RELEASE.md points at CHANGELOG.md as the source of this candidate's changes, so the
    # top section has to carry this candidate's name. An external review (2026-09-18) found an
    # rc whose top section was `## Unreleased`: the candidate's own changes were filed under
    # "things not released yet".
    changelog = (root / 'CHANGELOG.md').read_text()
    heads = re.findall(r'^##\s+(.+?)\s*$', changelog, re.M)
    if not heads:
        raise ValueError('CHANGELOG.md has no "## " section heading — the check measured nothing')
    if heads[0] != identity['release_id']:
        raise ValueError('CHANGELOG.md top section is %r, not this candidate %r'
                         % (heads[0], identity['release_id']))
    return identity


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    ap.add_argument('--write', action='store_true',
                    help='Maintainer: update VERSION, the marked RELEASE.md blocks and the version of the ROS 2 package manifests')
    args = ap.parse_args()
    try:
        manifests = None
        if args.write:
            identity = load_identity(args.root)
            path = args.root / 'RELEASE.md'
            doc = generated_document(path.read_text(), identity)
            # The manifests and RELEASE.md are read and accepted before the first file is written: a manifest that is
            # refused leaves the tree as it was. The agreement of the whole identity is checked after the write, as before.
            manifests = manifests_with_release(args.root, identity['release_id'])
            for manifest, data in manifests.items():
                manifest.write_bytes(data)
            path.write_text(doc)
            (args.root / 'VERSION').write_text(identity['release_id'] + '\n')
        identity = validate_identity(args.root)
        print('RELEASE_IDENTITY: PASS ' + json.dumps(identity))
        if manifests is not None:
            print('RELEASE_IDENTITY: package manifests set to %s: %d' % (identity['release_id'], len(manifests)))
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print('RELEASE_IDENTITY: FAIL ' + str(exc))
        return 1


if __name__ == '__main__':
    sys.exit(main())
