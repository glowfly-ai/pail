# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
#
# libpail_gate — the PAIL decision library. Transport-neutral: no ROS, no gRPC. What it
# needs is protobuf (the token and ABI messages), libsodium (Ed25519 verification) and
# yaml-cpp (the sealed policy). One C ABI (include/pail_gate/pail_gate.h, protobuf-binary
# buffers of abi/pail_gate_abi.proto) and the C++ classes behind it.
#
# Standalone:
#   cmake -S libpail_gate -B build -DBUILD_TESTING=ON && cmake --build build && ctest --test-dir build
# As a package (package.xml beside this file): a workspace build tool builds and installs it
# from this directory alone, and the gate node's package finds it with find_package(pail_gate)
# and links the static decision core. The ROS 2 node is one adapter of this library; it is
# not where the library lives.
#
# What is built, from one compilation of the decision sources:
#   pail_gate            shared library, the C ABI (as before)
#   pail_gate_core       static library of the decision core, for a C++ adapter that links it in
#   pail_gate_core_nopb  the same core compiled without protobuf and libsodium, for the gate
#                        node's build without its token-service client (nopb/CMakeLists.txt)
cmake_minimum_required(VERSION 3.16)
project(pail_gate VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()
add_compile_options(-Wall -Wextra -Wpedantic)
# Before the definition below: it reaches every target of this directory and of directories
# added after it, and this one flavour is compiled without it.
add_subdirectory(nopb)
# strict_verify.cpp and keyring_bundle.cpp guard their libsodium/protobuf paths with
# `#if PAIL_ENABLE_GRPC` — the ROS package's build option, kept as the macro name so the
# sources stay byte-identical across the split (AD-5). The library always has protobuf and
# libsodium, so the guard is always on here; without it the crypto paths compile to stubs
# that answer ERR_GRPC_DISABLED (measured 2026-09-06: 5 of 11 batteries red on plain Debian).
add_compile_definitions(PAIL_ENABLE_GRPC=1)

find_package(Protobuf REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED libsodium)
set(_pail_dual_default OFF)
if("$ENV{ROS_DISTRO}" STREQUAL "lyrical")
  set(_pail_dual_default ON)
endif()
option(PAIL_GATE_DUAL "Enable local Ed25519 + ML-DSA-65 trust pins" ${_pail_dual_default})
if(PAIL_GATE_DUAL)
  # ML-DSA-65 comes from the system OpenSSL, 3.5 or later (Ubuntu 26.04). Say so instead of a bare version mismatch.
  find_package(OpenSSL 3.5 COMPONENTS Crypto)
  if(NOT OpenSSL_FOUND)
    message(FATAL_ERROR "PAIL_GATE_DUAL=ON requires OpenSSL >= 3.5 (libssl-dev of Ubuntu 26.04 or later). "
                        "Ubuntu 22.04 and 24.04 carry OpenSSL 3.0: build there with -DPAIL_GATE_DUAL=OFF.")
  endif()
  set(PAIL_DUAL_LIB OpenSSL::Crypto)
  set_property(SOURCE src/strict_verify.cpp APPEND PROPERTY COMPILE_DEFINITIONS PAIL_GATE_DUAL=1)
endif()
find_package(yaml-cpp REQUIRED)

# The token and plan messages are the issuer's contract; the ABI schema is ours. Where the
# two .proto files come from, in this order:
#   1. -DPAIL_PROTO_ROOT=<dir>      a consumer that vendors the .proto files
#   2. the package pail_proto       a package build: the files that package installed
#   3. this repository              a build of this directory alone inside a checkout
if(NOT DEFINED PAIL_PROTO_ROOT)
  find_package(pail_proto QUIET)
  if(pail_proto_FOUND)
    set(PAIL_PROTO_ROOT_DEFAULT ${pail_proto_PROTO_DIR})
  else()
    # >>> PAIL-STANDALONE-FALLBACK: the only paths that leave this directory. A checkout keeps
    # the two .proto files beside this directory, in ../proto or in ../sdk/proto.
    if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/../proto/token_service.proto)
      set(PAIL_PROTO_ROOT_DEFAULT ${CMAKE_CURRENT_SOURCE_DIR}/../proto)
    else()
      set(PAIL_PROTO_ROOT_DEFAULT ${CMAKE_CURRENT_SOURCE_DIR}/../sdk/proto)
    endif()
    # <<< PAIL-STANDALONE-FALLBACK
  endif()
  set(PAIL_PROTO_ROOT "${PAIL_PROTO_ROOT_DEFAULT}" CACHE PATH "directory holding pail.proto and token_service.proto")
endif()
set(PAIL_PROTO_FILE ${PAIL_PROTO_ROOT}/pail.proto)
set(TOKEN_PROTO_FILE ${PAIL_PROTO_ROOT}/token_service.proto)
set(ABI_PROTO_DIR ${CMAKE_CURRENT_SOURCE_DIR}/abi)
set(ABI_PROTO_FILE ${ABI_PROTO_DIR}/pail_gate_abi.proto)
if(NOT EXISTS ${TOKEN_PROTO_FILE})
  message(FATAL_ERROR "token_service.proto not found under PAIL_PROTO_ROOT=${PAIL_PROTO_ROOT}")
endif()

set(PAIL_GATE_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen)
file(MAKE_DIRECTORY ${PAIL_GATE_GEN_DIR})
add_custom_command(
  OUTPUT ${PAIL_GATE_GEN_DIR}/pail.pb.cc ${PAIL_GATE_GEN_DIR}/pail.pb.h
         ${PAIL_GATE_GEN_DIR}/token_service.pb.cc ${PAIL_GATE_GEN_DIR}/token_service.pb.h
         ${PAIL_GATE_GEN_DIR}/pail_gate_abi.pb.cc ${PAIL_GATE_GEN_DIR}/pail_gate_abi.pb.h
  COMMAND protobuf::protoc
  ARGS -I ${PAIL_PROTO_ROOT} -I ${ABI_PROTO_DIR}
       --cpp_out=${PAIL_GATE_GEN_DIR}
       ${PAIL_PROTO_FILE} ${TOKEN_PROTO_FILE} ${ABI_PROTO_FILE}
  DEPENDS ${PAIL_PROTO_FILE} ${TOKEN_PROTO_FILE} ${ABI_PROTO_FILE}
  VERBATIM)
add_custom_target(pail_gate_proto_gen DEPENDS
  ${PAIL_GATE_GEN_DIR}/pail.pb.cc ${PAIL_GATE_GEN_DIR}/token_service.pb.cc ${PAIL_GATE_GEN_DIR}/pail_gate_abi.pb.cc)

# The decision core is compiled once (position independent, because the shared library takes
# the same objects) and goes into both libraries below. An OBJECT library and not a static
# library linked whole into the shared one: CMake 3.22 has no link expression for that.
add_library(pail_gate_core_objs OBJECT
  src/gate_core.cpp
  src/strict_verify.cpp
  src/keyring_bundle.cpp
  src/wall_floor.cpp
  src/policy_load.cpp
  src/skills_load.cpp
  src/gate_session.cpp
  ${PAIL_GATE_GEN_DIR}/pail.pb.cc
  ${PAIL_GATE_GEN_DIR}/token_service.pb.cc)
add_dependencies(pail_gate_core_objs pail_gate_proto_gen)
set_target_properties(pail_gate_core_objs PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(pail_gate_core_objs PRIVATE include ${PAIL_GATE_GEN_DIR} ${SODIUM_INCLUDE_DIRS})
target_compile_options(pail_gate_core_objs PRIVATE ${SODIUM_CFLAGS_OTHER})

add_library(pail_gate SHARED
  src/pail_gate_abi.cpp
  ${PAIL_GATE_GEN_DIR}/pail_gate_abi.pb.cc
  $<TARGET_OBJECTS:pail_gate_core_objs>)
add_dependencies(pail_gate pail_gate_proto_gen)
set_target_properties(pail_gate PROPERTIES
  VERSION ${PROJECT_VERSION} SOVERSION 1
  POSITION_INDEPENDENT_CODE ON)
target_include_directories(pail_gate
  PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>
  PRIVATE ${PAIL_GATE_GEN_DIR} ${SODIUM_INCLUDE_DIRS})
target_link_directories(pail_gate PRIVATE ${SODIUM_LIBRARY_DIRS})
target_compile_options(pail_gate PRIVATE ${SODIUM_CFLAGS_OTHER})
target_link_libraries(pail_gate PRIVATE yaml-cpp ${SODIUM_LIBRARIES} protobuf::libprotobuf ${PAIL_DUAL_LIB})

# The static core: the decision classes and the two generated message files, and what a
# program that links it has to link as well. The generated headers are installed beside the
# library headers, so the consumer compiles against the message code this core was built with.
add_library(pail_gate_core STATIC $<TARGET_OBJECTS:pail_gate_core_objs>)
add_dependencies(pail_gate_core pail_gate_proto_gen)
target_compile_definitions(pail_gate_core INTERFACE PAIL_ENABLE_GRPC=1)
target_include_directories(pail_gate_core INTERFACE
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<BUILD_INTERFACE:${PAIL_GATE_GEN_DIR}>
  $<INSTALL_INTERFACE:include> $<INSTALL_INTERFACE:include/pail_gate/gen>)
target_link_directories(pail_gate_core INTERFACE ${SODIUM_LIBRARY_DIRS})
target_link_libraries(pail_gate_core INTERFACE yaml-cpp ${SODIUM_LIBRARIES} protobuf::libprotobuf ${PAIL_DUAL_LIB})

# On request (-DPAIL_TSAN=ON): the same core compiled for ThreadSanitizer, for the gate node's
# background-lookup battery. A sanitizer sees only the code that was compiled with it, so that
# battery links this core and not the one above. Not built and not installed otherwise.
option(PAIL_TSAN "Also build the decision core instrumented for ThreadSanitizer" OFF)
set(PAIL_GATE_TSAN_TARGET)
if(PAIL_TSAN)
  add_library(pail_gate_core_tsan STATIC
    src/gate_core.cpp
    src/strict_verify.cpp
    src/keyring_bundle.cpp
    src/wall_floor.cpp
    src/policy_load.cpp
    src/skills_load.cpp
    src/gate_session.cpp
    ${PAIL_GATE_GEN_DIR}/pail.pb.cc
    ${PAIL_GATE_GEN_DIR}/token_service.pb.cc)
  add_dependencies(pail_gate_core_tsan pail_gate_proto_gen)
  target_compile_options(pail_gate_core_tsan PRIVATE -fsanitize=thread -g -O1 ${SODIUM_CFLAGS_OTHER})
  target_compile_definitions(pail_gate_core_tsan INTERFACE PAIL_ENABLE_GRPC=1)
  target_include_directories(pail_gate_core_tsan
    PRIVATE include ${PAIL_GATE_GEN_DIR} ${SODIUM_INCLUDE_DIRS}
    INTERFACE $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<BUILD_INTERFACE:${PAIL_GATE_GEN_DIR}>
              $<INSTALL_INTERFACE:include> $<INSTALL_INTERFACE:include/pail_gate/gen>)
  target_link_directories(pail_gate_core_tsan INTERFACE ${SODIUM_LIBRARY_DIRS})
  target_link_libraries(pail_gate_core_tsan INTERFACE yaml-cpp ${SODIUM_LIBRARIES} protobuf::libprotobuf ${PAIL_DUAL_LIB})
  set(PAIL_GATE_TSAN_TARGET pail_gate_core_tsan)
endif()

# The wall-clock floor alone (src/wall_floor.cpp: the state file's place, its read, the
# judgment on the boot clock), for a component without a trust path of its own: the motion
# bridge refuses a rewound clock before its ROS participant exists with the same code as the
# gate. No libsodium, protobuf or yaml-cpp. Every core above compiles the same file.
add_library(pail_gate_wall_floor STATIC src/wall_floor.cpp)
set_target_properties(pail_gate_wall_floor PROPERTIES EXPORT_NAME wall_floor)
set_target_properties(pail_gate_wall_floor PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(pail_gate_wall_floor PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>)

# The policy loader alone, for a program that only asks what the policy says (the motion bridge stands down when the
# policy says observe: to-do row 130). yaml-cpp only: no libsodium, no protobuf. Every core above compiles the same file.
add_library(pail_gate_policy STATIC src/policy_load.cpp)
set_target_properties(pail_gate_policy PROPERTIES EXPORT_NAME policy)
set_target_properties(pail_gate_policy PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(pail_gate_policy PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>)
target_link_libraries(pail_gate_policy PUBLIC yaml-cpp)

# Headers only (wall_clock.hpp and the like), for a package that links none of the code.
add_library(pail_gate_headers INTERFACE)
set_target_properties(pail_gate_headers PROPERTIES EXPORT_NAME headers)
target_include_directories(pail_gate_headers INTERFACE
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>)

install(TARGETS pail_gate pail_gate_core pail_gate_core_nopb pail_gate_wall_floor pail_gate_policy pail_gate_headers ${PAIL_GATE_TSAN_TARGET} EXPORT pail_gateTargets
  LIBRARY DESTINATION lib ARCHIVE DESTINATION lib)
install(DIRECTORY include/ DESTINATION include)
install(FILES ${PAIL_GATE_GEN_DIR}/pail.pb.h ${PAIL_GATE_GEN_DIR}/token_service.pb.h DESTINATION include/pail_gate/gen)
install(FILES abi/pail_gate_abi.proto DESTINATION share/pail_gate/abi)
# The two .proto files the core was compiled from: a consumer that generates service code
# (the gate node's token-service client) generates it from these bytes.
install(FILES ${PAIL_PROTO_FILE} ${TOKEN_PROTO_FILE} DESTINATION share/pail_gate/proto)
# The small policy and skill files the batteries read. The gate node's batteries read the
# same three; installing them keeps one copy in the tree.
install(FILES test/fixtures/policy_min.yaml test/fixtures/policy_min_observe.yaml test/fixtures/skills_test.yaml
  DESTINATION share/pail_gate/test_fixtures)
install(EXPORT pail_gateTargets NAMESPACE pail_gate:: DESTINATION share/pail_gate/cmake)
install(FILES cmake/pail_gateConfig.cmake DESTINATION share/pail_gate/cmake)

# The manifest and an index marker: with these two files ROS tools see the installed package
# (`ros2 pkg prefix pail_gate`). The marker is an empty file named after the package.
install(FILES package.xml DESTINATION share/pail_gate)
file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/resource_index/pail_gate "")
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/resource_index/pail_gate DESTINATION share/ament_index/resource_index/packages)

# ---- tests ---------------------------------------------------------------------------------
# The same batteries whether built here or through the ROS workspace: ctest names are the
# ones tests/RUNBOOK.yaml calls (gate_core, gate_failclosed, contract_golden, gate_two_doors …).
option(BUILD_TESTING "Build the library's test batteries" OFF)
if(BUILD_TESTING)
  enable_testing()
  # Where contract_golden and trust_vectors find the golden vectors. A build that has only
  # this directory names the place with -DPAIL_GATE_REPO_ROOT=<dir>.
  # >>> PAIL-STANDALONE-FALLBACK: the default is the checkout this directory sits in.
  set(PAIL_GATE_REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/.." CACHE PATH "directory that holds the golden vectors (tests/golden or spec/vectors)")
  # <<< PAIL-STANDALONE-FALLBACK

  # Core-only batteries: gate_core.cpp alone, no protobuf.
  foreach(t gate_core gate_failclosed gate_defaults world_match time_strict clock_drift)
    add_executable(test_${t} test/test_${t}.cpp src/gate_core.cpp)
    target_include_directories(test_${t} PRIVATE include)
    add_test(NAME ${t} COMMAND test_${t})
  endforeach()

  # Verification batteries: strict_verify against the golden vectors and the RA rules.
  foreach(t contract_golden ra_boundary token_v5)
    add_executable(test_${t} test/test_${t}.cpp src/strict_verify.cpp ${PAIL_GATE_GEN_DIR}/pail.pb.cc)
    add_dependencies(test_${t} pail_gate_proto_gen)
    target_include_directories(test_${t} PRIVATE include ${PAIL_GATE_GEN_DIR} ${SODIUM_INCLUDE_DIRS})
    target_link_directories(test_${t} PRIVATE ${SODIUM_LIBRARY_DIRS})
    target_link_libraries(test_${t} ${SODIUM_LIBRARIES} protobuf::libprotobuf ${PAIL_DUAL_LIB})
    add_test(NAME ${t} COMMAND test_${t})
  endforeach()
  set_tests_properties(contract_golden PROPERTIES ENVIRONMENT "PAIL_REPO_ROOT=${PAIL_GATE_REPO_ROOT}")

  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(test_step_clock_injection test/test_step_clock_injection.cpp)
    add_dependencies(test_step_clock_injection pail_gate_proto_gen)
    target_include_directories(test_step_clock_injection PRIVATE ${PAIL_GATE_GEN_DIR} ${SODIUM_INCLUDE_DIRS})
    target_link_directories(test_step_clock_injection PRIVATE ${SODIUM_LIBRARY_DIRS})
    target_link_libraries(test_step_clock_injection pail_gate ${SODIUM_LIBRARIES} protobuf::libprotobuf)
    target_link_options(test_step_clock_injection PRIVATE -Wl,--export-dynamic)
    target_compile_definitions(test_step_clock_injection PRIVATE
      PAIL_CLOCK_POLICY="${CMAKE_CURRENT_SOURCE_DIR}/test/fixtures/policy_min.yaml")
    add_test(NAME step_clock_injection COMMAND test_step_clock_injection)
    # 0.2.8 list row 59: re-anchoring the wall-clock baseline after a quiet period (same clock interposition)
    add_executable(test_clock_reanchor test/test_clock_reanchor.cpp)
    add_dependencies(test_clock_reanchor pail_gate_proto_gen)
    target_include_directories(test_clock_reanchor PRIVATE ${PAIL_GATE_GEN_DIR} ${SODIUM_INCLUDE_DIRS})
    target_link_directories(test_clock_reanchor PRIVATE ${SODIUM_LIBRARY_DIRS})
    target_link_libraries(test_clock_reanchor pail_gate ${SODIUM_LIBRARIES} protobuf::libprotobuf)
    target_link_options(test_clock_reanchor PRIVATE -Wl,--export-dynamic)
    add_test(NAME clock_reanchor COMMAND test_clock_reanchor)
    # 0.2.8 review M4: the cap on a backward re-anchor (deputy decision A)
    add_executable(test_clock_reanchor_back test/test_clock_reanchor_back.cpp)
    add_dependencies(test_clock_reanchor_back pail_gate_proto_gen)
    target_include_directories(test_clock_reanchor_back PRIVATE ${PAIL_GATE_GEN_DIR} ${SODIUM_INCLUDE_DIRS})
    target_link_directories(test_clock_reanchor_back PRIVATE ${SODIUM_LIBRARY_DIRS})
    target_link_libraries(test_clock_reanchor_back pail_gate ${SODIUM_LIBRARIES} protobuf::libprotobuf)
    target_link_options(test_clock_reanchor_back PRIVATE -Wl,--export-dynamic)
    add_test(NAME clock_reanchor_back COMMAND test_clock_reanchor_back)
    # 0.2.8 batch 1 review (M3): no completion while the clock is faulted or the chain is latched fatal
    add_executable(test_complete_step_guards test/test_complete_step_guards.cpp)
    target_link_libraries(test_complete_step_guards pail_gate)
    target_compile_definitions(test_complete_step_guards PRIVATE PAIL_SKILLS_FIXTURE="${CMAKE_CURRENT_SOURCE_DIR}/test/fixtures/skills_test.yaml")
    target_link_options(test_complete_step_guards PRIVATE -Wl,--export-dynamic)
    add_test(NAME complete_step_guards COMMAND test_complete_step_guards)
  endif()

  add_executable(test_step_clock test/test_step_clock.cpp)
  target_link_libraries(test_step_clock pail_gate)
  add_test(NAME step_clock COMMAND test_step_clock)

  add_executable(test_session_snapshot test/test_session_snapshot.cpp)
  target_link_libraries(test_session_snapshot pail_gate)
  add_test(NAME session_snapshot COMMAND test_session_snapshot)

  # SK-2: the gate's read of the skill registry and S33 (yaml-cpp + libsodium sha256).
  add_executable(test_skills_load test/test_skills_load.cpp src/skills_load.cpp)
  target_include_directories(test_skills_load PRIVATE include ${SODIUM_INCLUDE_DIRS})
  target_link_directories(test_skills_load PRIVATE ${SODIUM_LIBRARY_DIRS})
  target_link_libraries(test_skills_load yaml-cpp ${SODIUM_LIBRARIES})
  add_test(NAME skills_load COMMAND test_skills_load)

  add_executable(test_key_revocation test/test_key_revocation.cpp src/strict_verify.cpp src/keyring_bundle.cpp src/wall_floor.cpp ${PAIL_GATE_GEN_DIR}/pail.pb.cc)
  add_dependencies(test_key_revocation pail_gate_proto_gen)
  target_include_directories(test_key_revocation PRIVATE include ${PAIL_GATE_GEN_DIR} ${SODIUM_INCLUDE_DIRS})
  target_link_directories(test_key_revocation PRIVATE ${SODIUM_LIBRARY_DIRS})
  target_link_libraries(test_key_revocation ${SODIUM_LIBRARIES} protobuf::libprotobuf ${PAIL_DUAL_LIB})
  add_test(NAME key_revocation COMMAND test_key_revocation)

  # The wall-clock floor as the motion bridge links it: the small target alone, no libsodium.
  # Built only (the library's test names are a fixed inventory): the link closing on
  # pail_gate_wall_floor alone is the proof. Its cases run inside keyring_bundle below.
  add_executable(test_wall_floor test/test_wall_floor.cpp)
  target_link_libraries(test_wall_floor pail_gate_wall_floor)

  add_executable(test_keyring_bundle test/test_keyring_bundle.cpp test/test_wall_floor.cpp src/keyring_bundle.cpp src/wall_floor.cpp)
  target_compile_definitions(test_keyring_bundle PRIVATE PAIL_WALL_FLOOR_CASES_ONLY)
  target_include_directories(test_keyring_bundle PRIVATE include ${SODIUM_INCLUDE_DIRS})
  target_link_directories(test_keyring_bundle PRIVATE ${SODIUM_LIBRARY_DIRS})
  target_link_libraries(test_keyring_bundle ${SODIUM_LIBRARIES})
  add_test(NAME keyring_bundle COMMAND test_keyring_bundle)

  # Two doors (AD-1): the C++ session and the C ABI side by side, through the shared library.
  add_executable(test_gate_two_doors test/test_gate_two_doors.cpp)
  add_dependencies(test_gate_two_doors pail_gate_proto_gen)
  target_include_directories(test_gate_two_doors PRIVATE include ${PAIL_GATE_GEN_DIR} ${SODIUM_INCLUDE_DIRS})
  target_link_directories(test_gate_two_doors PRIVATE ${SODIUM_LIBRARY_DIRS})
  target_compile_definitions(test_gate_two_doors PRIVATE
    PAIL_TB7_POLICY_FIXTURE="${CMAKE_CURRENT_SOURCE_DIR}/test/fixtures/policy_min.yaml"
    PAIL_TB7_POLICY_OBSERVE_FIXTURE="${CMAKE_CURRENT_SOURCE_DIR}/test/fixtures/policy_min_observe.yaml"
    PAIL_SK3_SKILLS_FIXTURE="${CMAKE_CURRENT_SOURCE_DIR}/test/fixtures/skills_test.yaml")
  target_link_libraries(test_gate_two_doors pail_gate ${SODIUM_LIBRARIES} protobuf::libprotobuf)
  add_test(NAME gate_two_doors COMMAND test_gate_two_doors)

  # P15-H1: the local fatal latch — a chain the session declared fatal stays refused
  # after safety returns to OK even when the issuer still serves its token. Both doors.
  add_executable(test_fatal_latch test/test_fatal_latch.cpp)
  add_dependencies(test_fatal_latch pail_gate_proto_gen)
  target_include_directories(test_fatal_latch PRIVATE include ${PAIL_GATE_GEN_DIR} ${SODIUM_INCLUDE_DIRS})
  target_link_directories(test_fatal_latch PRIVATE ${SODIUM_LIBRARY_DIRS})
  target_compile_definitions(test_fatal_latch PRIVATE
    PAIL_TB7_POLICY_FIXTURE="${CMAKE_CURRENT_SOURCE_DIR}/test/fixtures/policy_min.yaml")
  target_link_libraries(test_fatal_latch pail_gate ${SODIUM_LIBRARIES} protobuf::libprotobuf)
  add_test(NAME fatal_latch COMMAND test_fatal_latch)

  # SEC-H02: a running gate honours the expiry of its bundle, takes up a newer bundle
  # without a restart, and refuses a key the applied bundle revokes. Both doors; the one
  # seam to the product is test/h02_door.hpp.
  add_executable(test_trust_live test/test_trust_live.cpp)
  add_dependencies(test_trust_live pail_gate_proto_gen)
  target_include_directories(test_trust_live PRIVATE include ${PAIL_GATE_GEN_DIR} ${SODIUM_INCLUDE_DIRS})
  target_link_directories(test_trust_live PRIVATE ${SODIUM_LIBRARY_DIRS})
  # The dual-signature pin rows (tDual) run here, not under a test name of their own;
  # OFF builds check the ERR_DUAL_UNAVAILABLE refusal.
  target_compile_definitions(test_trust_live PRIVATE
    PAIL_H02_POLICY_FIXTURE="${CMAKE_CURRENT_SOURCE_DIR}/test/fixtures/policy_min.yaml"
    PAIL_DUAL_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/test/fixtures/dual"
    DUAL_ENABLED=$<BOOL:${PAIL_GATE_DUAL}>)
  target_link_libraries(test_trust_live pail_gate ${SODIUM_LIBRARIES} protobuf::libprotobuf)
  add_test(NAME trust_live COMMAND test_trust_live)

  # G61 (0.2.8): reuse of the signature check on the command path. Seam: test/g61_door.hpp.
  add_executable(test_g61_verify_cache test/test_g61_verify_cache.cpp)
  add_dependencies(test_g61_verify_cache pail_gate_proto_gen)
  target_include_directories(test_g61_verify_cache PRIVATE include ${PAIL_GATE_GEN_DIR} ${SODIUM_INCLUDE_DIRS})
  target_link_directories(test_g61_verify_cache PRIVATE ${SODIUM_LIBRARY_DIRS})
  target_compile_definitions(test_g61_verify_cache PRIVATE
    PAIL_G61_POLICY_FIXTURE="${CMAKE_CURRENT_SOURCE_DIR}/test/fixtures/policy_min.yaml")
  target_link_libraries(test_g61_verify_cache pail_gate ${SODIUM_LIBRARIES} protobuf::libprotobuf)
  add_test(NAME g61_verify_cache COMMAND test_g61_verify_cache)

  # SEC-H02: the parity vectors, gate loader side. The Go loader reads the same file.
  add_executable(test_trust_vectors test/test_trust_vectors.cpp src/keyring_bundle.cpp src/wall_floor.cpp)
  target_include_directories(test_trust_vectors PRIVATE include ${SODIUM_INCLUDE_DIRS})
  target_link_directories(test_trust_vectors PRIVATE ${SODIUM_LIBRARY_DIRS})
  target_link_libraries(test_trust_vectors yaml-cpp ${SODIUM_LIBRARIES})
  add_test(NAME trust_vectors COMMAND test_trust_vectors)
  set_tests_properties(trust_vectors PROPERTIES ENVIRONMENT "PAIL_REPO_ROOT=${PAIL_GATE_REPO_ROOT}")
endif()

# The post-quantum batteries, on request: their names are not part of the inventory above.
option(PAIL_GATE_PQC_TESTS "Also build the post-quantum batteries of test/pqc" OFF)
if(PAIL_GATE_PQC_TESTS)
  if(NOT BUILD_TESTING OR NOT PAIL_GATE_DUAL)
    message(FATAL_ERROR "PAIL_GATE_PQC_TESTS=ON requires BUILD_TESTING=ON and PAIL_GATE_DUAL=ON (OpenSSL >= 3.5).")
  endif()
  add_subdirectory(test/pqc)
endif()

if(PAIL_GATE_DUAL)
  target_link_libraries(pail_gate_core_objs PRIVATE OpenSSL::Crypto)
  if(TARGET pail_gate_core_tsan)
    target_link_libraries(pail_gate_core_tsan PRIVATE OpenSSL::Crypto)
  endif()
endif()
