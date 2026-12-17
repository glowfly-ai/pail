# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
cmake_minimum_required(VERSION 3.8)
project(pail_robot NONE)

find_package(ament_cmake REQUIRED)

# The launch file only; the gate, the bridge and their start scripts come from their own packages.
install(DIRECTORY launch DESTINATION share/${PROJECT_NAME})

ament_package()
