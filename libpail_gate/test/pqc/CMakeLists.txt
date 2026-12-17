# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
#
# The post-quantum batteries of the decision library. Built on request only:
#   cmake -S libpail_gate -B build -DBUILD_TESTING=ON -DPAIL_GATE_DUAL=ON -DPAIL_GATE_PQC_TESTS=ON
# They need OpenSSL 3.5 or later (ML-DSA), so they are not part of the fixed inventory of test
# names that every build of the library runs; a build without the option runs that inventory
# and nothing else. ctest names carry the prefix pqc_.

# The batteries leave their scratch directories here, not in the directory of the programs.
set(PAIL_PQC_RUN_DIR ${CMAKE_CURRENT_BINARY_DIR}/run)
file(MAKE_DIRECTORY ${PAIL_PQC_RUN_DIR})

# One program of this directory. The batteries state their verdict with assert(), and the
# library's default build type defines NDEBUG, which would compile every check away: each
# program removes that definition, and assertions_on.cpp, compiled into each of them, stops
# the build if the definition comes back from anywhere. pqc_assert_alive below shows on a
# running program that a failed assertion is a failed test.
function(pail_pqc_program name)
  add_executable(test_${name} ${ARGN} ${CMAKE_CURRENT_SOURCE_DIR}/assertions_on.cpp)
  target_compile_options(test_${name} PRIVATE -UNDEBUG)
  target_link_libraries(test_${name} OpenSSL::Crypto)
endfunction()

# A battery on the decision core. It takes the objects of the core, not the static library:
# the loader accepts a schema 2 bundle only after the verifier's object has registered its
# ML-DSA check, and a static link leaves that object out of a program that never calls the
# verifier.
function(pail_pqc_battery name)
  pail_pqc_program(${name} ${CMAKE_CURRENT_SOURCE_DIR}/../test_${name}.cpp $<TARGET_OBJECTS:pail_gate_core_objs>)
  add_dependencies(test_${name} pail_gate_proto_gen)
  target_compile_definitions(test_${name} PRIVATE PAIL_GATE_DUAL=1)
  target_include_directories(test_${name} PRIVATE ${SODIUM_INCLUDE_DIRS})
  target_compile_options(test_${name} PRIVATE ${SODIUM_CFLAGS_OTHER})
  target_link_libraries(test_${name} pail_gate_core)
  add_test(NAME pqc_${name} COMMAND test_${name} ${ARGN} WORKING_DIRECTORY ${PAIL_PQC_RUN_DIR})
endfunction()

# A program whose only statement is assert(false). It must fail: if it passes, assertions are
# compiled away and no battery of this directory judges anything.
pail_pqc_program(assert_alive ${CMAKE_CURRENT_SOURCE_DIR}/assert_alive.cpp)
add_test(NAME pqc_assert_alive COMMAND test_assert_alive)
set_tests_properties(pqc_assert_alive PROPERTIES WILL_FAIL TRUE)

# The AG1 envelope reader alone: src/ag1.hpp is header-only, so this program is built from
# its one source and holds one definition of the reader. The trial definition opens the two
# suites a standard build refuses, so all three are exercised here.
pail_pqc_program(ag1 ${CMAKE_CURRENT_SOURCE_DIR}/../test_ag1.cpp)
target_compile_definitions(test_ag1 PRIVATE PAIL_TEST_AG1)
add_test(NAME pqc_ag1 COMMAND test_ag1)

# Key bundle schema 2 and the dual token, loader and verifier together. The battery replaces
# fsync to show that a state file that cannot be made durable refuses the bundle.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  pail_pqc_battery(schema2)
  target_link_options(test_schema2 PRIVATE -Wl,--wrap=fsync)
endif()

# A running session across a change of the signature suite: what a standard build refuses.
pail_pqc_battery(transition1853)
pail_pqc_battery(cutover1944)

# A gate whose trust could not be loaded refuses every command, and takes up a valid bundle
# later without a restart.
pail_pqc_battery(q9 ${CMAKE_CURRENT_SOURCE_DIR}/../fixtures/dual)

# The verifier alone on one recorded dual-signed token and its altered copies
# (test/fixtures/dual_strict): which alteration is refused, and with which reason.
pail_pqc_battery(dual_strict)
target_compile_definitions(test_dual_strict PRIVATE
  PAIL_DUAL_STRICT_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../fixtures/dual_strict")
