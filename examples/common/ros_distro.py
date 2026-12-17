# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
"""The ROS 2 distributions a PAIL gate image is built for, and what each one binds.

Humble is the default: the TurtleBot3 hardware and CPU rigs and the Isaac Sim 6.0.x rig. Jazzy is built for
linux/amd64 only and is for the Isaac Sim rig only (Isaac Sim 6.2.0): the TurtleBot3 rigs name Humble in their own
commands. One run has one distribution: the profile, the gate image named by the lock, and the ROS 2 inside the
simulator image must agree, and `select_gate` refuses a run where they do not.

Base images are pinned by digest. The Humble reference is the multi-architecture index the gate has been built
from since 0.2.0; the Jazzy reference is the linux/amd64 manifest of `ros:jazzy-ros-base` (Ubuntu 24.04).

Lyrical (0.2.9) is built for linux/arm64 only, on Ubuntu 26.04 with the gRPC and the OpenSSL 3.5 of that Ubuntu; its
reference is the linux/arm64 manifest of `ros:lyrical-ros-base`. A Lyrical gate verifies dual signatures (Ed25519 and
ML-DSA-65), which is experimental. No simulator rig and no TurtleBot3 rig of this tree runs on Lyrical.
"""

BASE_IMAGES = {
    'humble': 'ros:humble-ros-base@sha256:3a72f759499e2d5e858df326c164a3c88b37760a41db03543b48fe2399cb9e87',
    'jazzy': 'ros:jazzy-ros-base@sha256:3f3a309d342b0f8a9212d195a416d5c50deb1716edc8bdfe5e134bcaa38d708c',
    'lyrical': 'ros:lyrical-ros-base@sha256:89d43402cd463f9fcbcac38412e502dcd65a3e77d77c693cd52a9a9020c07c9d',
}
# the package build (release/deb_build.py) runs on each architecture natively: Jazzy needs its linux/arm64 manifest
# beside the linux/amd64 one above (the Humble reference is an index of both). The gate images keep BASE_IMAGES.
PACKAGE_BUILD_IMAGES = {
    ('humble', 'arm64'): BASE_IMAGES['humble'],
    ('humble', 'amd64'): BASE_IMAGES['humble'],
    ('jazzy', 'amd64'): BASE_IMAGES['jazzy'],
    ('jazzy', 'arm64'): 'ros:jazzy-ros-base@sha256:4e87b8d41933cc8a93ab3a4f5dced9b787d66121d1faebc01c0781974d86441f',
}
# the role table (which gate role carries which distribution, on which architectures) is target_platform.py's
from target_platform import BASE_ROLES, GATE_ROLES, OPTIONAL_ROLES, image_roles, role_distro  # noqa: E402,F401
from target_platform import GATE_ARCHITECTURES as ARCHITECTURES  # noqa: E402
DEFAULT = 'humble'
# the ROS 2 inside each Isaac Sim image this rig was run with (isaacsim.ros2.core/<distribution>)
ISAAC_SIM = {'humble': ('6.0.0', '6.0.1'), 'jazzy': ('6.2.0',)}
# first libbrotli1 with the fix of Ubuntu security notice USN-8956-1, by the Ubuntu a gate image is built on
BROTLI_FLOOR = {'jammy': '1.0.9-2ubuntu0.1', 'noble': '1.1.0-2ubuntu0.1', 'resolute': '1.2.0-3ubuntu0.1'}


def check(name):
    if name not in BASE_IMAGES:
        raise ValueError('unknown ROS 2 distribution: %r (known: %s)' % (name, ', '.join(sorted(BASE_IMAGES))))
    return name


def isaac_binding(name):
    """Environment and library directory of Isaac Sim's internal ROS 2 for this distribution."""
    check(name)
    return {'env': {'ROS_DISTRO': name, 'RMW_IMPLEMENTATION': 'rmw_fastrtps_cpp'},
            'lib': '/isaac-sim/exts/isaacsim.ros2.core/%s/lib' % name}


def for_isaac_sim(version):
    for name, versions in ISAAC_SIM.items():
        if version in versions:
            return name
    raise ValueError('no ROS 2 distribution is recorded for Isaac Sim %s' % version)


def check_isaac_pair(name, version):
    expected = for_isaac_sim(version)
    if check(name) != expected:
        raise ValueError('Isaac Sim %s is run with ROS 2 %s here, not %s' % (version, expected, name))


def gate_role(name):
    return GATE_ROLES[check(name)]


def select_gate(profile, loaded, archives=()):
    """The gate role a profile runs on. Refuses a profile and a simulator of different distributions, and a profile
    whose gate image is not loaded — naming the archive to fetch when the bundle's archive table (`archives`, rows of
    target_platform.image_archives) has one for that role."""
    want = check(profile['platform']['ros'])
    if profile.get('sim'):
        check_isaac_pair(want, profile['sim']['version'])
    role = gate_role(want)
    if role not in loaded:
        name = next((row['name'] for row in archives if role in row['roles']), None)
        # 0.2.6 evaluation ARM64 N1: without an archive row (a bundle of an architecture that has no such gate) say
        # where that gate is built, so a recipient does not look for a file this bundle never had
        raise ValueError('the profile asks for ROS 2 %s; its gate image (role %s) is not loaded' % (want, role)
                         + ('; fetch %s and run load again' % name if name else
                            '; the ROS 2 %s gate image is built for %s only' % (want, ', '.join('linux/' + a for a in ARCHITECTURES[want]))))
    return role
