# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
#
# find_package(pail_gate) gives:
#   pail_gate::pail_gate_core       static decision core (with the generated message code)
#   pail_gate::pail_gate_core_nopb  the same core without protobuf and libsodium; refuses every token
#   pail_gate::pail_gate            shared library, the C ABI
#   pail_gate::wall_floor           the wall-clock floor alone (read and judgment), no libsodium or protobuf
#   pail_gate::policy               the policy loader alone ("does the policy say observe?"), yaml-cpp only
#   pail_gate::headers              the headers alone
#   pail_gate::pail_gate_core_tsan  only from a build with -DPAIL_TSAN=ON: the core instrumented for ThreadSanitizer
#   pail_gate_PROTO_DIR             the pail.proto and token_service.proto the core was compiled from
#   pail_gate_FIXTURES_DIR          the small policy and skill files the test batteries read
include(CMakeFindDependencyMacro)
find_dependency(Protobuf)
find_dependency(yaml-cpp)
include("${CMAKE_CURRENT_LIST_DIR}/pail_gateTargets.cmake")
get_filename_component(_pail_gate_share "${CMAKE_CURRENT_LIST_DIR}" DIRECTORY)
set(pail_gate_PROTO_DIR "${_pail_gate_share}/proto")
set(pail_gate_FIXTURES_DIR "${_pail_gate_share}/test_fixtures")
unset(_pail_gate_share)
