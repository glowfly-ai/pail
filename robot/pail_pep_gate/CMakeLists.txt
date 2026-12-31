cmake_minimum_required(VERSION 3.8)
project(pail_pep_gate)

add_compile_options(-Wall -Wextra -Wpedantic)

# Read-only local status uses libsodium SHA-256/randomness, never signing keys.
find_package(PkgConfig REQUIRED)
pkg_check_modules(ROBOTOPS_SODIUM REQUIRED libsodium)
include_directories(${ROBOTOPS_SODIUM_INCLUDE_DIRS})
link_libraries(${ROBOTOPS_SODIUM_LIBRARIES})


find_package(ament_cmake REQUIRED)
find_package(rclcpp REQUIRED)
find_package(geometry_msgs REQUIRED)
find_package(pail_msgs REQUIRED)
find_package(pail_deploy_guard REQUIRED)
find_package(yaml-cpp REQUIRED)  # M8: policy.yaml human_safety wiring
# The decision library is its own package (pail_gate: transport-neutral, no ROS; the Microduck
# adapter links the same library without ROS). The node links the static decision core that
# package installs, so one compilation of the decision sources serves the library and the node.
find_package(pail_gate REQUIRED)
# The installed dual core exports OpenSSL::Crypto in its link interface.
get_target_property(_pail_links pail_gate::pail_gate_core INTERFACE_LINK_LIBRARIES)
if(_pail_links MATCHES "OpenSSL::Crypto" AND NOT TARGET OpenSSL::Crypto)
  find_package(OpenSSL 3.5 REQUIRED COMPONENTS Crypto)
endif()

option(PAIL_ENABLE_GRPC "Enable grpc++ TokenService client" ON)
# 0.2.8 (G61): measurement builds only — per-command latency trace (include/pail_pep_gate/latency_trace.hpp).
option(PAIL_LATENCY_TRACE "Record the per-command latency trace (measurement builds only)" OFF)
if(PAIL_LATENCY_TRACE)
  add_compile_definitions(PAIL_LATENCY_TRACE=1)
endif()

# The node's own sources. The decision code (gate core, session, verifier, bundle loader,
# skill registry) is not compiled here: it is linked from the package pail_gate, whose own
# batteries run in that package.
set(PEP_SOURCES
  src/pep_gate_node.cpp
  src/token_provider_notoken.cpp
  src/token_provider_static.cpp
)

if(PAIL_ENABLE_GRPC)
  message(STATUS "PAIL_ENABLE_GRPC=ON: building grpc++ TokenService client")
  # SD4: the seal client is listed here, not under the provider, because it is
  # sent in every provider mode — including the ones whose provider never dials.
  list(APPEND PEP_SOURCES
    src/grpc/grpc_channel.cpp
    src/grpc/token_provider_grpc.cpp
    src/grpc/config_seal_client.cpp)
  add_compile_definitions(PAIL_ENABLE_GRPC=1)
  set(PAIL_GATE_CORE pail_gate::pail_gate_core)
else()
  list(APPEND PEP_SOURCES
    src/token_provider_grpc_stub.cpp
    src/config_seal_client_stub.cpp)
  add_compile_definitions(PAIL_ENABLE_GRPC=0)
  # the same decision sources compiled without protobuf and libsodium: every token is refused
  set(PAIL_GATE_CORE pail_gate::pail_gate_core_nopb)
endif()

add_executable(pep_gate_node ${PEP_SOURCES})

# BEFORE: --merge-install also installs a copy of this package's exported header into
# install/include, and the dependencies put that directory on the include path. A stale
# installed header must not shadow the source header the build is compiling against
# (AD-4 first build, 2026-09-08). The library headers come from the package pail_gate.
target_include_directories(pep_gate_node BEFORE PRIVATE include)

# Lyrical removed ament_target_dependencies. Keep the legacy path when available.
function(pail_link_ros target)
  if(COMMAND ament_target_dependencies)
    ament_target_dependencies(${target} rclcpp geometry_msgs pail_msgs pail_deploy_guard)
  else()
    target_include_directories(${target} PRIVATE ${pail_deploy_guard_INCLUDE_DIRS})
    target_link_libraries(${target} rclcpp::rclcpp ${geometry_msgs_TARGETS} ${pail_msgs_TARGETS})
  endif()
endfunction()

pail_link_ros(pep_gate_node)
target_link_libraries(pep_gate_node ${PAIL_GATE_CORE} yaml-cpp)

# Optional grpc++ client + stub generation (only when enabled)
if(PAIL_ENABLE_GRPC)
  find_package(Protobuf REQUIRED)
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(GRPCPP REQUIRED grpc++)
  pkg_check_modules(GRPC REQUIRED grpc)
  pkg_check_modules(SODIUM REQUIRED libsodium)
  find_program(GRPC_CPP_PLUGIN grpc_cpp_plugin REQUIRED)

  set(GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen)
  file(MAKE_DIRECTORY ${GEN_DIR})

  # The message code (pail.pb, token_service.pb) is the one pail_gate compiled into its core;
  # its headers are on the include path of pail_gate::pail_gate_core. Only the service code is
  # generated here, from the .proto files that core was compiled from.
  set(TOKEN_PROTO_FILE ${pail_gate_PROTO_DIR}/token_service.proto)
  if(NOT EXISTS ${TOKEN_PROTO_FILE})
    message(FATAL_ERROR "token_service.proto not found under pail_gate_PROTO_DIR=${pail_gate_PROTO_DIR}")
  endif()

  add_custom_command(
    OUTPUT ${GEN_DIR}/token_service.grpc.pb.cc ${GEN_DIR}/token_service.grpc.pb.h
    COMMAND protobuf::protoc
    ARGS -I ${pail_gate_PROTO_DIR}
         --grpc_out=${GEN_DIR}
         --plugin=protoc-gen-grpc=${GRPC_CPP_PLUGIN}
         ${TOKEN_PROTO_FILE}
    DEPENDS ${TOKEN_PROTO_FILE}
    VERBATIM
  )

  add_custom_target(pail_proto_gen DEPENDS
    ${GEN_DIR}/token_service.grpc.pb.cc
  )

  target_sources(pep_gate_node PRIVATE
    ${GEN_DIR}/token_service.grpc.pb.cc
  )
  add_dependencies(pep_gate_node pail_proto_gen)

  target_include_directories(pep_gate_node PRIVATE ${GEN_DIR} ${GRPCPP_INCLUDE_DIRS} ${GRPC_INCLUDE_DIRS} ${SODIUM_INCLUDE_DIRS})
  target_link_directories(pep_gate_node PRIVATE ${GRPCPP_LIBRARY_DIRS} ${GRPC_LIBRARY_DIRS} ${SODIUM_LIBRARY_DIRS})
  target_compile_options(pep_gate_node PRIVATE ${GRPCPP_CFLAGS_OTHER} ${GRPC_CFLAGS_OTHER} ${SODIUM_CFLAGS_OTHER})
  target_link_libraries(pep_gate_node ${GRPCPP_LIBRARIES} ${GRPC_LIBRARIES} ${SODIUM_LIBRARIES} protobuf::libprotobuf)
endif()

# KM2-1 (§6.5): signed keyring bundle loader battery. Sodium-only — no
# rclcpp/protobuf — so it only needs the GRPC-mode sodium discovery above.

# TB-2 : token golden-vector reader. The verifier (sodium + pail.pb)
# only exists in the GRPC-ON flavor; the OFF stub returns false without a
# reason (design observation D-F5) and is not the subject here.

# E-W5 : `R-A` 게이트 경계. 동결 벡터(TB-2)에는 `:` 를 품은
# 유효 서명본이 없으므로 이 배터리는 자기 키로 자기 픽스처를 만든다 —
# 동결본은 건드리지 않는다. 벡터 파일을 읽지 않으므로 PAIL_REPO_ROOT 도 없다.

# `C-B16` : 폐기된 key_id 가 값으로 도달한다. 검증기와 적재기를
# 한 배터리에 묶는다 — 나누면 "게이트는 3값인데 적재기가 폐기를 안 읽는다"가
# 두 초록 사이의 틈으로 살 수 있다. 그 틈이 정확히 FAIL-first 에서 관측한 형태다.

# E-W2 : token_id 는 서명이 덮은 바이트에서 온다 — 의미 축.
# TB-7 과 달리 노드 TU 를 끌어오지 않는다: 시험 대상은 provider 하나이고,
# rclcpp/DDS 를 끌어오면 이 배터리의 실패가 게이트 배선 실패와 같은 줄이 된다.
if(PAIL_ENABLE_GRPC AND BUILD_TESTING)
  add_executable(test_token_id_binding
    test/test_token_id_binding.cpp
    src/grpc/token_provider_grpc.cpp
    src/grpc/grpc_channel.cpp
    ${GEN_DIR}/token_service.grpc.pb.cc)
  add_dependencies(test_token_id_binding pail_proto_gen)
  target_include_directories(test_token_id_binding BEFORE PRIVATE include ${GEN_DIR}
    ${GRPCPP_INCLUDE_DIRS} ${GRPC_INCLUDE_DIRS})
  target_link_directories(test_token_id_binding PRIVATE
    ${GRPCPP_LIBRARY_DIRS} ${GRPC_LIBRARY_DIRS})
  target_compile_options(test_token_id_binding PRIVATE
    ${GRPCPP_CFLAGS_OTHER} ${GRPC_CFLAGS_OTHER})
  target_link_libraries(test_token_id_binding ${PAIL_GATE_CORE}
    ${GRPCPP_LIBRARIES} ${GRPC_LIBRARIES} protobuf::libprotobuf)
  add_test(NAME token_id_binding COMMAND test_token_id_binding)
endif()

if(BUILD_TESTING)
  add_executable(test_clock_warning_summary test/test_clock_warning_summary.cpp)
  target_include_directories(test_clock_warning_summary PRIVATE include)
  target_compile_options(test_clock_warning_summary PRIVATE -UNDEBUG)
  add_test(NAME clock_warning_summary COMMAND test_clock_warning_summary)
endif()

# The start-up check reads the two freshness values of the policy file with this tool (no Python, no PyYAML).
add_executable(policy_freshness src/tools/policy_freshness.cpp)
target_link_libraries(policy_freshness yaml-cpp)

# The tool and the node's own reader must give the same result for every vector. The node's reading code is cut
# out of the node source at build time (test/node_policy_reader.cmake) so the test compiles it as it stands.
if(BUILD_TESTING)
  set(POLICY_READER_DIR ${CMAKE_CURRENT_BINARY_DIR}/node_policy_reader)
  add_custom_command(
    OUTPUT ${POLICY_READER_DIR}/node_policy_key.inc ${POLICY_READER_DIR}/node_policy_loop.inc
    COMMAND ${CMAKE_COMMAND} -E make_directory ${POLICY_READER_DIR}
    COMMAND ${CMAKE_COMMAND} -DNODE=${CMAKE_CURRENT_SOURCE_DIR}/src/pep_gate_node.cpp
      -DOUT_DIR=${POLICY_READER_DIR} -P ${CMAKE_CURRENT_SOURCE_DIR}/test/node_policy_reader.cmake
    DEPENDS src/pep_gate_node.cpp test/node_policy_reader.cmake
    VERBATIM)
  add_executable(test_policy_freshness test/test_policy_freshness.cpp
    ${POLICY_READER_DIR}/node_policy_key.inc ${POLICY_READER_DIR}/node_policy_loop.inc)
  target_include_directories(test_policy_freshness PRIVATE ${POLICY_READER_DIR})
  target_link_libraries(test_policy_freshness yaml-cpp)
  add_dependencies(test_policy_freshness policy_freshness)
  add_test(NAME policy_freshness COMMAND test_policy_freshness
    ${CMAKE_CURRENT_SOURCE_DIR}/test/fixtures/policy_freshness_vectors.txt $<TARGET_FILE:policy_freshness>)
endif()

# TB-7 : node-wiring batteries. Each test TU #includes
# pep_gate_node.cpp with main() compiled out (PAIL_PEP_GATE_UNDER_TEST), so the
# node source is excluded from the source list. grpc-ON only: the node TU pulls
# sodium/proto headers, and the OFF flavor has no digest to test (G-DEP-04).
if(PAIL_ENABLE_GRPC AND BUILD_TESTING)
  set(TB7_SOURCES ${PEP_SOURCES})
  list(REMOVE_ITEM TB7_SOURCES src/pep_gate_node.cpp)
  # gate_passthrough 는 TB-17(implementation contract IC-1)이지 TB-7 이 아니다. 여기에 얹는
  # 것은 소속이 아니라 배선이 같기 때문 — 노드 TU 를 #include 하고 실 DDS 로
  # 도는 배터리는 전부 같은 소스 집합·같은 정책 픽스처를 필요로 한다. 목록을
  # 갈라 두 벌로 만들면 한쪽이 낡는 자리가 하나 더 생긴다.
  # 0.2.8: one of these batteries at a time. Each compiles the whole node source, which needs more than 1 GiB;
  # two of them side by side went past the 3 GiB of the image builder (cc1plus killed, 0.2.7 and 0.2.8 rounds).
  # Each battery depends on the one before it, the first on the node executable (the same unit), so make gives
  # its second job to lighter units.
  set(TB7_PREVIOUS pep_gate_node)
  foreach(tb7 gate_evidence gate_profile gate_deadman_seal gate_polclass gate_passthrough
              gate_step_consume gate_lookup_consume recheck_boundary stop_report_wiring
              command_step_boundary clock_notice_wiring step_complete_input
              step_complete_guards g61_background_fetch gate_links self_measure_node)
    add_executable(test_${tb7}
      test/test_${tb7}.cpp
      ${TB7_SOURCES}
      ${GEN_DIR}/token_service.grpc.pb.cc)
    add_dependencies(test_${tb7} pail_proto_gen)
    pail_link_ros(test_${tb7})
    target_include_directories(test_${tb7} BEFORE PRIVATE include ${GEN_DIR}
      ${GRPCPP_INCLUDE_DIRS} ${GRPC_INCLUDE_DIRS} ${SODIUM_INCLUDE_DIRS})
    target_link_directories(test_${tb7} PRIVATE
      ${GRPCPP_LIBRARY_DIRS} ${GRPC_LIBRARY_DIRS} ${SODIUM_LIBRARY_DIRS})
    target_compile_options(test_${tb7} PRIVATE
      ${GRPCPP_CFLAGS_OTHER} ${GRPC_CFLAGS_OTHER} ${SODIUM_CFLAGS_OTHER})
    # implementation contract D-L2: 정책 파일의 부재가 기동 거부가 되면서 배선 배터리도
    # 실재하는 최소 정책이 필요해졌다. 경로는 pail_gate 설치 자리에서 굳힌다 — 테스트가
    # 실행되는 cwd 는 빌드 배치마다 다르고, 상대 경로의 "없다"는 "확인했고
    # 정상"과 바이트가 같다 (H-B2).
    # L-9 S7: observe 판은 gate_mode 한 줄만 다른 사본이다. 같은 자리에서 함께
    # 굳힌다 — 한쪽만 CMake 가 알고 다른 쪽을 테스트가 상대경로로 찾으면 그
    # "없다"가 다시 "확인했고 정상"이 된다.
    target_compile_definitions(test_${tb7} PRIVATE
      PAIL_TB7_POLICY_FIXTURE="${pail_gate_FIXTURES_DIR}/policy_min.yaml"
      PAIL_TB7_POLICY_OBSERVE_FIXTURE="${pail_gate_FIXTURES_DIR}/policy_min_observe.yaml")
    target_link_libraries(test_${tb7} ${PAIL_GATE_CORE} yaml-cpp
      ${GRPCPP_LIBRARIES} ${GRPC_LIBRARIES} ${SODIUM_LIBRARIES} protobuf::libprotobuf)
    add_test(NAME ${tb7} COMMAND test_${tb7})
    add_dependencies(test_${tb7} ${TB7_PREVIOUS})
    set(TB7_PREVIOUS test_${tb7})
  endforeach()
  # In-process DDS still crosses process boundaries within a domain; pin each
  # battery to its own domain so parallel ctest/colcon runs cannot cross-talk
  # (the gate publishes /pail/permit, which the deadman battery subscribes to).
  set_tests_properties(gate_evidence PROPERTIES ENVIRONMENT "ROS_DOMAIN_ID=42")
  set_tests_properties(gate_profile PROPERTIES ENVIRONMENT "ROS_DOMAIN_ID=43")
  set_tests_properties(gate_deadman_seal PROPERTIES ENVIRONMENT "ROS_DOMAIN_ID=44")
  set_tests_properties(gate_polclass PROPERTIES ENVIRONMENT "ROS_DOMAIN_ID=45")
  set_tests_properties(gate_passthrough PROPERTIES ENVIRONMENT "ROS_DOMAIN_ID=46")
  set_tests_properties(gate_step_consume PROPERTIES ENVIRONMENT "ROS_DOMAIN_ID=47")
  set_tests_properties(gate_lookup_consume PROPERTIES ENVIRONMENT "ROS_DOMAIN_ID=48")
  set_tests_properties(recheck_boundary PROPERTIES ENVIRONMENT "ROS_DOMAIN_ID=49")
  set_tests_properties(stop_report_wiring PROPERTIES ENVIRONMENT "ROS_DOMAIN_ID=50")
  set_tests_properties(command_step_boundary PROPERTIES ENVIRONMENT "ROS_DOMAIN_ID=51")
  set_tests_properties(clock_notice_wiring PROPERTIES ENVIRONMENT "ROS_DOMAIN_ID=52")
  set_tests_properties(step_complete_input PROPERTIES ENVIRONMENT "ROS_DOMAIN_ID=53")
  set_tests_properties(step_complete_guards PROPERTIES ENVIRONMENT "ROS_DOMAIN_ID=54")
  set_tests_properties(g61_background_fetch PROPERTIES ENVIRONMENT "ROS_DOMAIN_ID=55" TIMEOUT 300)
  # 0.2.11: link guard and unheard output (test/test_gate_links.cpp); 14 node starts and one 3 s log-rate row.
  set_tests_properties(gate_links PROPERTIES ENVIRONMENT "ROS_DOMAIN_ID=56" TIMEOUT 180)
  # 0.2.11: what the node attests and what attesting costs in memory (test/test_self_measure_node.cpp): one node
  # start against a token service inside the test, three periodic attestations 2 s apart.
  set_tests_properties(self_measure_node PROPERTIES ENVIRONMENT "ROS_DOMAIN_ID=59" TIMEOUT 120)
  # GDA (0.2.8 row 63): the lookup battery also under the stated 0.2.7 mode (the default is now `background`
  # when a token service is configured).
  add_test(NAME gate_lookup_consume_per_command COMMAND test_gate_lookup_consume per_command)
  set_tests_properties(gate_lookup_consume_per_command PROPERTIES ENVIRONMENT "ROS_DOMAIN_ID=58")
endif()

# G61 (0.2.8), TA-15: the background lookup under ThreadSanitizer. Built only on request
# (-DPAIL_TSAN=ON) — the instrumented node is slow and needs the gate image's libraries.
option(PAIL_TSAN "Build the G61 ThreadSanitizer battery" OFF)
if(PAIL_TSAN AND PAIL_ENABLE_GRPC AND BUILD_TESTING)
  # The decision code has to be instrumented as well: pail_gate builds a core for that when it
  # is configured with the same option (one -DPAIL_TSAN=ON for the whole workspace).
  if(NOT TARGET pail_gate::pail_gate_core_tsan)
    message(FATAL_ERROR "PAIL_TSAN=ON needs the package pail_gate built with -DPAIL_TSAN=ON (its instrumented decision core)")
  endif()
  add_executable(test_g61_background_tsan
    test/test_g61_background_tsan.cpp
    ${TB7_SOURCES}
    ${GEN_DIR}/token_service.grpc.pb.cc)
  add_dependencies(test_g61_background_tsan pail_proto_gen)
  add_dependencies(test_g61_background_tsan ${TB7_PREVIOUS})
  pail_link_ros(test_g61_background_tsan)
  target_include_directories(test_g61_background_tsan BEFORE PRIVATE include ${GEN_DIR}
    ${GRPCPP_INCLUDE_DIRS} ${GRPC_INCLUDE_DIRS} ${SODIUM_INCLUDE_DIRS})
  target_link_directories(test_g61_background_tsan PRIVATE
    ${GRPCPP_LIBRARY_DIRS} ${GRPC_LIBRARY_DIRS} ${SODIUM_LIBRARY_DIRS})
  target_compile_options(test_g61_background_tsan PRIVATE -fsanitize=thread -g -O1
    ${GRPCPP_CFLAGS_OTHER} ${GRPC_CFLAGS_OTHER} ${SODIUM_CFLAGS_OTHER})
  target_link_options(test_g61_background_tsan PRIVATE -fsanitize=thread)
  target_compile_definitions(test_g61_background_tsan PRIVATE
    PAIL_TB7_POLICY_FIXTURE="${pail_gate_FIXTURES_DIR}/policy_min.yaml"
    PAIL_TB7_POLICY_OBSERVE_FIXTURE="${pail_gate_FIXTURES_DIR}/policy_min_observe.yaml")
  target_link_libraries(test_g61_background_tsan pail_gate::pail_gate_core_tsan yaml-cpp
    ${GRPCPP_LIBRARIES} ${GRPC_LIBRARIES} ${SODIUM_LIBRARIES} protobuf::libprotobuf)
  add_test(NAME g61_background_tsan COMMAND test_g61_background_tsan)
  set_tests_properties(g61_background_tsan PROPERTIES TIMEOUT 600 ENVIRONMENT
    "ROS_DOMAIN_ID=56;TSAN_OPTIONS=halt_on_error=1 report_signal_unsafe=0 second_deadlock_stack=1 suppressions=${CMAKE_CURRENT_SOURCE_DIR}/test/g61_tsan.supp")
endif()

# SD1-1 (§4): deploy profile truth table. Header-only subject — no sodium,
# no grpc, no rclcpp — so it runs in every build configuration.
if(BUILD_TESTING)
  add_executable(test_deploy_profile test/test_deploy_profile.cpp)
  target_include_directories(test_deploy_profile BEFORE PRIVATE include)
  target_link_libraries(test_deploy_profile pail_gate::headers)
  add_test(NAME deploy_profile COMMAND test_deploy_profile)
endif()

# TB-1/TB-6/TB-11 : decision-core batteries. Deliberately under
# BUILD_TESTING alone — the core depends only on std headers, and running on a
# PAIL_ENABLE_GRPC=0 build is the premise of G-ENF-10. Guarding these with the
# grpc flag would silently skip them (§9.3's failure mode).
if(BUILD_TESTING)


  # implementation contract (X26): unsafe defaults. Same tier as the truth table —
  # the subject is decide() alone.

  add_executable(test_profile_monotonic test/test_profile_monotonic.cpp)
  target_include_directories(test_profile_monotonic BEFORE PRIVATE include)
  target_link_libraries(test_profile_monotonic pail_gate::headers)
  add_test(NAME profile_monotonic COMMAND test_profile_monotonic)

  # implementation contract C3-C8/C3-C9: std-only on purpose — env parsing and the
  # expiry predicate must stay measurable on a PAIL_ENABLE_GRPC=0 build.
  add_executable(test_env_strict test/test_env_strict.cpp)
  target_include_directories(test_env_strict BEFORE PRIVATE include)
  target_link_libraries(test_env_strict pail_gate::headers)
  add_test(NAME env_strict COMMAND test_env_strict)

  # C1 contract decision matrix (preview.38 RV11): std-only — contract x provider path x build must stay
  # measurable on a PAIL_ENABLE_GRPC=0 build, where v1 is exactly the value that must be refused.
  add_executable(test_core_contract_matrix test/test_core_contract_matrix.cpp)
  target_include_directories(test_core_contract_matrix BEFORE PRIVATE include)
  target_link_libraries(test_core_contract_matrix pail_gate::headers)
  add_test(NAME core_contract_matrix COMMAND test_core_contract_matrix)

  # implementation contract D4-C2/C3/C4/C7: transport decision, std-only on purpose —
  # the choice among uds/mtls/plaintext must stay measurable (and refusable)
  # on a PAIL_ENABLE_GRPC=0 build, or tolerance hides behind grpc linkage.
  add_executable(test_control_transport test/test_control_transport.cpp)
  target_include_directories(test_control_transport BEFORE PRIVATE include)
  target_link_libraries(test_control_transport pail_gate::headers)
  add_test(NAME control_transport COMMAND test_control_transport)

  # implementation contract (C-B5): `0 = 무제한` removal — issuance-value truth table
  # (strict_verify.hpp inline) + step-overrun enforcement on the command path
  # (gate_core). std-only: the refusal must not hide behind grpc linkage.
  add_executable(test_constraint_zero
    test/test_constraint_zero.cpp)
  target_include_directories(test_constraint_zero BEFORE PRIVATE include)
  target_link_libraries(test_constraint_zero ${PAIL_GATE_CORE})
  add_test(NAME constraint_zero COMMAND test_constraint_zero)

  # implementation contract (C-B7): safety-level domain — 4값 파싱 · E-STOP kOk-only
  # 해제 · NaN 4지점. std-only: the refusal must not hide behind rclcpp/grpc.
  add_executable(test_safety_level
    test/test_safety_level.cpp)
  target_include_directories(test_safety_level BEFORE PRIVATE include)
  target_link_libraries(test_safety_level ${PAIL_GATE_CORE})
  add_test(NAME safety_level COMMAND test_safety_level)

  # P15-H1: fatal reports are retried off the callback thread until the issuer
  # confirms them (fatal_report_worker.hpp). std-only: no rclcpp, no grpc.
  find_package(Threads REQUIRED)
  add_executable(test_attestation_worker test/test_attestation_worker.cpp)
  target_include_directories(test_attestation_worker PRIVATE include)
  target_link_libraries(test_attestation_worker Threads::Threads)
  add_test(NAME attestation_worker COMMAND test_attestation_worker)
  # 0.2.11: the gate hashes its own program file in pieces for attestation (self_measure.hpp); the battery also
  # bounds the memory that takes. libsodium and the standard library only: no rclcpp, no grpc.
  add_executable(test_self_measure test/test_self_measure.cpp)
  target_include_directories(test_self_measure BEFORE PRIVATE include)
  add_test(NAME self_measure COMMAND test_self_measure)
  add_executable(test_fatal_report_worker test/test_fatal_report_worker.cpp)
  target_include_directories(test_fatal_report_worker BEFORE PRIVATE include)
  target_link_libraries(test_fatal_report_worker pail_gate::headers Threads::Threads)
  add_test(NAME fatal_report_worker COMMAND test_fatal_report_worker)
  # Stop record: the report of a stop is resent until confirmed, off the executor thread, from a
  # bounded queue (stop_report_worker.hpp). std-only: no rclcpp, no grpc.
  add_executable(test_stop_report_worker test/test_stop_report_worker.cpp)
  target_include_directories(test_stop_report_worker BEFORE PRIVATE include)
  target_link_libraries(test_stop_report_worker pail_gate::headers Threads::Threads)
  add_test(NAME stop_report_worker COMMAND test_stop_report_worker)
  # 0.2.7 (list row 40): the report that a step completed is resent until confirmed, off the executor thread, from
  # a bounded queue (step_report_worker.hpp). std-only: no rclcpp, no grpc.
  add_executable(test_step_report_worker test/test_step_report_worker.cpp)
  target_include_directories(test_step_report_worker BEFORE PRIVATE include)
  target_link_libraries(test_step_report_worker pail_gate::headers Threads::Threads)
  add_test(NAME step_report_worker COMMAND test_step_report_worker)

  # implementation contract (C-B8): world_match 3-valued predicate + indeterminate
  # verdicts on both gate paths. std-only: the refusal must not hide behind
  # rclcpp/grpc.


  # implementation contract DC-10: drift judgment (core) + baseline helpers
  # (wall_clock.hpp is header-only). Same std-only premise as the tiers above.
endif()

install(TARGETS pep_gate_node policy_freshness
  DESTINATION lib/${PROJECT_NAME})
# The start script: checks the configuration, then starts the node beside it.
install(PROGRAMS scripts/pep_gate_entrypoint.sh DESTINATION lib/${PROJECT_NAME})

# DC-8 : the judgment clock is a cross-package contract —
# the bridge's silence watchdog must read the same clock as the gate.
# wall_clock.hpp lives in the package pail_gate, which installs it; the bridge takes it from
# there (`#include "pail_gate/wall_clock.hpp"`, target pail_gate::headers).
# G61: the bridge records its part of the latency trace with the same header (empty unless PAIL_LATENCY_TRACE).
install(FILES include/pail_pep_gate/latency_trace.hpp DESTINATION include/pail_pep_gate)
ament_export_include_directories(include)

# AD-1/AD-5: the C ABI header, the shared library and the ABI .proto install from the
# package pail_gate.

ament_package()

# core-comm-v1: pin the immutable event digest against independent language vectors.
if(BUILD_TESTING AND PAIL_ENABLE_GRPC)
  add_executable(test_core_report_wire test/test_core_report_wire.cpp)
  target_link_libraries(test_core_report_wire ${PAIL_GATE_CORE} protobuf::libprotobuf sodium)
  add_test(NAME core_report_wire COMMAND test_core_report_wire)
endif()
