# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
"""Explicit delivery targets; server architecture is not the operator's Mac."""
import struct

ARCHITECTURES = ('arm64', 'amd64')
# Image roles. This file stays importable on its own (a guide step reads a tag with nothing else on the path), so the
# role table lives here and ros_distro.py reads it. The distribution belongs to a gate ROLE: every bundle carries the
# Humble gate; the amd64 bundle can also carry the Jazzy gate, as one optional image archive.
BASE_ROLES = ('issuer', 'microduck', 'tb3_gate')
GATE_ROLES = {'humble': 'tb3_gate', 'jazzy': 'tb3_gate_jazzy'}
GATE_ARCHITECTURES = {'humble': ('arm64', 'amd64'), 'jazzy': ('amd64',)}
OPTIONAL_ROLES = ('tb3_gate_jazzy',)
# optional image role -> (artifact key, file name). Written out so that the name a recipient sees can be searched for.
OPTIONAL_ARCHIVES = {'tb3_gate_jazzy': ('gate_jazzy', 'PAIL-Core-Gate-Jazzy-{version}-{platform}-image.tar')}


def architecture(value):
    if value not in ARCHITECTURES:
        raise ValueError('Unsupported target architecture: ' + str(value))
    return value


def build_architecture(build):
    # Legacy receipts were exclusively arm64; never infer amd64 from the host.
    return architecture(build.get('architecture', 'arm64'))


def image_roles(arch):
    """Image roles of one architecture's bundle, in build order: the three every bundle has, then the gates of the
    other distributions built for this architecture."""
    architecture(arch)
    return BASE_ROLES + tuple(role for name, role in sorted(GATE_ROLES.items()) if role not in BASE_ROLES and arch in GATE_ARCHITECTURES[name])


def role_distro(role):
    """Distribution of a gate role; None for a role without ROS 2; an unknown role is refused."""
    for name, gate in GATE_ROLES.items():
        if gate == role:
            return name
    if role in BASE_ROLES:
        return None
    raise ValueError('unknown image role: %r' % (role,))


def image_tags(version, arch):
    """Local image tags of one release, one per image role of the architecture. The three roles every bundle has keep
    the tags every earlier release used; a gate of another distribution names it in its tag."""
    suffix = '' if architecture(arch) == 'arm64' else '-amd64'
    names = {'issuer': 'issuer-eval', 'microduck': 'core-microduck', 'tb3_gate': 'core-tb3-gate'}
    return {role: 'pail/' + names[role] + ':' + version + suffix if role in names
            else 'pail/' + names['tb3_gate'] + ':' + version + '-' + role_distro(role) + suffix for role in image_roles(arch)}


def artifact_names(version, arch):
    """File names of one architecture's artifacts. This is the one place a name is made: tools and documents read it."""
    platform = 'linux-' + architecture(arch)
    names = {'issuer': f'PAIL-Issuer-Eval-{version}-{platform}-image.tar',
             'runtime': f'PAIL-Core-Runtime-{version}-{platform}-images.tar',
             'evaluation': f'PAIL-Evaluation-{version}' + ('' if arch == 'arm64' else '-' + platform) + '.zip',
             'offline': f'PAIL-Evaluation-{version}-{platform}-offline.zip'}
    for role in image_roles(arch):
        if role in OPTIONAL_ROLES:
            key, pattern = OPTIONAL_ARCHIVES[role]
            names[key] = pattern.format(version=version, platform=platform)
    return names


def image_archives(version, arch):
    """The image archives of one architecture: which roles each holds and whether a bundle is complete without it.
    The optional archive is fetched separately and is not inside the offline ZIP."""
    names = artifact_names(version, arch)
    rows = [{'key': 'issuer', 'name': names['issuer'], 'roles': ['issuer'], 'optional': False},
            {'key': 'runtime', 'name': names['runtime'], 'roles': ['microduck', 'tb3_gate'], 'optional': False}]
    for role in image_roles(arch):
        if role in OPTIONAL_ROLES:
            key = OPTIONAL_ARCHIVES[role][0]
            rows.append({'key': key, 'name': names[key], 'roles': [role], 'optional': True})
    return rows


def native_targets(arch):
    return [('darwin', 'arm64'), ('linux', architecture(arch))]


# Every native helper a bundle ships for each target of native_targets(): the host dashboard and the standalone
# release verifier (so the mandatory signature verification needs no python `cryptography` or OpenSSL 3 on the
# recipient host). Both are built from the release's own staged cloud/ tree.
NATIVE_BINARIES = ('pail_telemetryd', 'pail_verify')


def native_binaries():
    return NATIVE_BINARIES


def native_keys(arch):
    """`<binary>-<os>-<arch>` for every shipped native helper of a bundle architecture."""
    return [name + '-' + host + '-' + host_arch for name in native_binaries() for host, host_arch in native_targets(arch)]


def validate_native(path, os_name, arch):
    """Inspect executable headers, not executable names. Does not execute binaries."""
    architecture(arch)
    with path.open('rb') as stream:
        head = stream.read(64)
    if os_name == 'linux':
        if len(head) < 64 or head[:6] != b'\x7fELF\x02\x01':
            raise ValueError('Expected ELF64 little-endian native helper')
        if struct.unpack_from('<H', head, 18)[0] != {'arm64': 183, 'amd64': 62}[arch]:
            raise ValueError('Native helper architecture mismatch')
    elif os_name == 'darwin':
        if len(head) < 32 or head[:4] != b'\xcf\xfa\xed\xfe' or struct.unpack_from('<I', head, 4)[0] != {'arm64': 0x100000c, 'amd64': 0x1000007}[arch]:
            raise ValueError('Expected matching Mach-O64 native helper')
    else:
        raise ValueError('Unsupported native helper OS')
