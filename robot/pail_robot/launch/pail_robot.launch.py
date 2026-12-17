# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
"""Start the PAIL gate and the motion bridge on a robot.

Each node is started through its package's start script, the same script the gate image and the
system services run, so the start-up check and the security enclave setup apply here too.
Every value is read from the environment (the same variables as the services); this file takes no
launch arguments. Without the settings both scripts refuse to start with exit code 78.
"""
from launch import LaunchDescription
from launch.actions import ExecuteProcess
from launch_ros.substitutions import FindPackagePrefix


def start_script(package, script):
    return ExecuteProcess(cmd=[[FindPackagePrefix(package), '/lib/' + package + '/' + script]],
                          name=package, output='screen')


def generate_launch_description():
    return LaunchDescription([
        start_script('pail_motion_bridge', 'motion_bridge_entrypoint.sh'),
        start_script('pail_pep_gate', 'pep_gate_entrypoint.sh'),
    ])
