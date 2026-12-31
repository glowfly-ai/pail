#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
"""Stand-in nodes of the dual-signature trial. There is no robot: the listener throws the gate's output away.

planner   publishes a small velocity request on /cmd_vel ten times a second and prints every change of the gate state
          (one JSON line: state, reason, chain, token), which is how run.py sees a PERMIT or a refusal.
sensor    publishes a matching evidence message and an OK safety state twenty times a second (synthetic inputs).
listener  subscribes to the gate's output /safe_cmd_vel in the place of the motion bridge and throws every command away.
          It publishes nothing. Without a listener the gate refuses every command (ERR_OUTPUT_UNHEARD).
"""
import json
import sys
import time

import rclpy
from geometry_msgs.msg import Twist
from pail_msgs.msg import Evidence, GateState, SafetyState


def planner():
    node = rclpy.create_node('oem_planner')
    publisher = node.create_publisher(Twist, '/cmd_vel', 10)
    request = Twist()
    request.linear.x = 0.02
    last = [None]

    def seen(message):
        row = (message.state, message.reason, message.active_chain_id, message.active_token_id)
        if row != last[0]:
            last[0] = row
            print(json.dumps({'t': round(time.time(), 3), 'state': row[0], 'reason': row[1], 'chain': row[2], 'token': row[3]}), flush=True)
    node.create_subscription(GateState, '/pail/gate_state', seen, 10)
    node.create_timer(0.1, lambda: publisher.publish(request))
    return node


def sensor():
    node = rclpy.create_node('safety_adapter')
    evidence = node.create_publisher(Evidence, '/pail/evidence', 10)
    safety = node.create_publisher(SafetyState, '/pail/safety_state', 10)

    def emit():
        stamp = node.get_clock().now().to_msg()
        evidence.publish(Evidence(stamp=stamp, source='BARCODE', object_id='trial-box', confidence=1.0))
        safety.publish(SafetyState(stamp=stamp, level='OK', source='synthetic'))
    node.create_timer(0.05, emit)
    return node


def listener():
    node = rclpy.create_node('motion_bridge_node')          # the name the policy of the Core lets listen to the gate
    node.create_subscription(Twist, '/safe_cmd_vel', lambda message: None, 10)
    return node


ROLES = {'planner': planner, 'sensor': sensor, 'listener': listener}


def main():
    role = sys.argv[1] if len(sys.argv) > 1 else ''
    if role not in ROLES:
        raise SystemExit('usage: robot.py ' + '|'.join(ROLES))
    rclpy.init()
    node = ROLES[role]()
    print(json.dumps({'t': round(time.time(), 3), 'ready': role}), flush=True)
    rclpy.spin(node)


if __name__ == '__main__':
    main()
