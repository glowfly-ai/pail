# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
"""Explicit delivery targets; server architecture is not the operator's Mac."""
import struct

ARCHITECTURES = ('arm64', 'amd64')
# Image roles. This file stays importable on its own (a guide step reads a tag with nothing else on the path), so the
# role table lives here and ros_distro.py reads it. The distribution belongs to a gate ROLE: every bundle carries the
# Humble gate; the amd64 bundle can also carry the Jazzy gate and the arm64 bundle the Lyrical gate (0.2.9), each as
# one optional image archive. Since 0.2.11 the Humble gate is an optional archive too: the offline ZIP is the Microduck
# demo (Issuer + Microduck, no ROS 2) and the TurtleBot3 demo is that ZIP plus the Humble gate archive.
BASE_ROLES = ('issuer', 'microduck', 'tb3_gate')
GATE_ROLES = {'humble': 'tb3_gate', 'jazzy': 'tb3_gate_jazzy', 'lyrical': 'tb3_gate_lyrical'}
GATE_ARCHITECTURES = {'humble': ('arm64', 'amd64'), 'jazzy': ('amd64',), 'lyrical': ('arm64',)}
OPTIONAL_ROLES = ('tb3_gate', 'tb3_gate_jazzy', 'tb3_gate_lyrical')
# optional image role -> (artifact key, file name). Written out so that the name a recipient sees can be searched for.
OPTIONAL_ARCHIVES = {'tb3_gate': ('gate', 'PAIL-Core-Gate-Humble-{version}-{platform}-image.tar'),
                     'tb3_gate_jazzy': ('gate_jazzy', 'PAIL-Core-Gate-Jazzy-{version}-{platform}-image.tar'),
                     'tb3_gate_lyrical': ('gate_lyrical', 'PAIL-Core-Gate-Lyrical-{version}-{platform}-image.tar')}
# optional image role -> what the archive holds and who needs it. The one place these sentences are written: the
# loader (load), the diagnosis (doctor) and the release page (release, release_need) print the role's own.
OPTIONAL_PURPOSE = {
    'tb3_gate': {
        'load': 'It holds the ROS 2 Humble gate image, which the TurtleBot3 demo (tb3, test-tb3) and the NVIDIA examples need; '
                'the Microduck demo does not. Fetch it and run load again to use the TurtleBot3 demo.',
        'doctor': 'the TurtleBot3 demo (tb3, test-tb3) and the NVIDIA examples need it; the Microduck demo does not',
        'release': 'the ROS 2 Humble gate image for the TurtleBot3 demo and the NVIDIA examples',
        'release_need': 'The Microduck demo does not need it; the TurtleBot3 demo (tb3, test-tb3) and the NVIDIA examples need it.'},
    'tb3_gate_jazzy': {
        'load': 'It holds the ROS 2 Jazzy gate image, which only an Isaac Sim 6.2.0 profile needs; fetch it and run load again to use that profile.',
        'doctor': 'only an Isaac Sim 6.2.0 (ROS 2 Jazzy) profile needs it',
        'release': 'the ROS 2 Jazzy gate image for the Isaac Sim 6.2.0 example',
        'release_need': 'A TurtleBot3 evaluation does not need it; an Isaac Sim 6.2.0 (Jazzy) profile needs it.'},
    'tb3_gate_lyrical': {
        'load': 'It holds the ROS 2 Lyrical gate image for Ubuntu 26.04, which is needed only to try the experimental dual-signature '
                'verification (examples/pqc) or to integrate on Ubuntu 26.04; fetch it and run load again to use it.',
        'doctor': 'it is needed only to try the experimental dual-signature verification (examples/pqc) or to integrate on Ubuntu 26.04 (ROS 2 Lyrical)',
        'release': 'the ROS 2 Lyrical gate image for Ubuntu 26.04',
        'release_need': 'The evaluations of this bundle do not need it; it is needed only to try the experimental dual-signature '
                        'verification (examples/pqc) or to integrate on Ubuntu 26.04 (ROS 2 Lyrical).'},
}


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
             'microduck': f'PAIL-Core-Microduck-{version}-{platform}-image.tar',
             'evaluation': f'PAIL-Evaluation-{version}' + ('' if arch == 'arm64' else '-' + platform) + '.zip',
             'offline': f'PAIL-Evaluation-{version}-{platform}-offline.zip'}
    for role in image_roles(arch):
        if role in OPTIONAL_ROLES:
            key, pattern = OPTIONAL_ARCHIVES[role]
            names[key] = pattern.format(version=version, platform=platform)
    return names


def image_archives(version, arch):
    """The image archives of one architecture: which roles each holds and whether a bundle is complete without it.
    An optional archive is fetched separately and is not inside the offline ZIP."""
    names = artifact_names(version, arch)
    rows = [{'key': 'issuer', 'name': names['issuer'], 'roles': ['issuer'], 'optional': False},
            {'key': 'microduck', 'name': names['microduck'], 'roles': ['microduck'], 'optional': False}]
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
