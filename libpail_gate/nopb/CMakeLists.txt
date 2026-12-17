# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
#
# pail_gate_core_nopb: the decision core as the gate node compiles it when its token-service
# client is switched off (PAIL_ENABLE_GRPC=0). Without protobuf and libsodium the verification
# paths compile to their stubs, and every token is refused. The sources are the same files as
# the full core; only the definition differs. This directory exists because the parent's
# definition PAIL_ENABLE_GRPC=1 reaches every target of the parent directory.
find_package(yaml-cpp REQUIRED)

add_library(pail_gate_core_nopb STATIC
  ${PROJECT_SOURCE_DIR}/src/gate_core.cpp
  ${PROJECT_SOURCE_DIR}/src/gate_session.cpp
  ${PROJECT_SOURCE_DIR}/src/strict_verify.cpp
  ${PROJECT_SOURCE_DIR}/src/keyring_bundle.cpp
  ${PROJECT_SOURCE_DIR}/src/wall_floor.cpp
  ${PROJECT_SOURCE_DIR}/src/skills_load.cpp)
target_compile_definitions(pail_gate_core_nopb PUBLIC PAIL_ENABLE_GRPC=0)
target_include_directories(pail_gate_core_nopb
  PUBLIC $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>)
target_link_libraries(pail_gate_core_nopb INTERFACE yaml-cpp)
