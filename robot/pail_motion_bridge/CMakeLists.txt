cmake_minimum_required(VERSION 3.8)
project(pail_motion_bridge)

add_compile_options(-Wall -Wextra -Wpedantic)
# 0.2.8 (G61): measurement builds only — the bridge's part of the latency trace.
option(PAIL_LATENCY_TRACE "Record the per-message latency trace (measurement builds only)" OFF)
if(PAIL_LATENCY_TRACE)
  add_compile_definitions(PAIL_LATENCY_TRACE=1)
endif()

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
find_package(pail_gate REQUIRED)      # DC-8: wall_clock.hpp (shared judgment clock), target pail_gate::headers
find_package(pail_pep_gate REQUIRED)  # G61: latency_trace.hpp
find_package(yaml-cpp REQUIRED)       # to-do row 130: the policy loader (pail_gate::policy) reads policy.yaml

add_executable(motion_bridge_node src/motion_bridge_node.cpp)
# Lyrical removed ament_target_dependencies. Keep the legacy path when available.
function(pail_link_ros target)
  if(COMMAND ament_target_dependencies)
    ament_target_dependencies(${target} rclcpp geometry_msgs pail_msgs pail_deploy_guard pail_pep_gate)
  else()
    target_include_directories(${target} PRIVATE ${pail_deploy_guard_INCLUDE_DIRS} ${pail_pep_gate_INCLUDE_DIRS})
    target_link_libraries(${target} rclcpp::rclcpp ${geometry_msgs_TARGETS} ${pail_msgs_TARGETS})
  endif()
endfunction()

pail_link_ros(motion_bridge_node)
# The wall-clock floor (the same code the gate judges with): main() refuses a rewound clock
# before the participant exists. No libsodium or protobuf comes with it.
# to-do row 130: the policy loader alone (yaml-cpp only), so main() can stand down when the policy says observe.
target_link_libraries(motion_bridge_node pail_gate::headers pail_gate::wall_floor pail_gate::policy)

# TB-7 : deadman wiring battery. The test TU #includes
# motion_bridge_node.cpp with main() compiled out (PAIL_MOTION_BRIDGE_UNDER_TEST).
if(BUILD_TESTING)
  add_executable(test_elapsed_deadman test/test_elapsed_deadman.cpp)
  target_compile_features(test_elapsed_deadman PRIVATE cxx_std_17)
  pail_link_ros(test_elapsed_deadman)
  target_link_libraries(test_elapsed_deadman pail_gate::headers)
  add_test(NAME elapsed_deadman COMMAND test_elapsed_deadman)
  set_tests_properties(elapsed_deadman PROPERTIES ENVIRONMENT "ROS_DOMAIN_ID=45")
  # P37-L2 (preview.38): HOLD/RESUME diagnostics — gap, sequence-gap kinds, nonzero publish counter, rate cap.
  add_executable(test_hold_resume_diagnostics test/test_hold_resume_diagnostics.cpp)
  target_compile_features(test_hold_resume_diagnostics PRIVATE cxx_std_17)
  pail_link_ros(test_hold_resume_diagnostics)
  target_link_libraries(test_hold_resume_diagnostics pail_gate::headers)
  add_test(NAME hold_resume_diagnostics COMMAND test_hold_resume_diagnostics)
  set_tests_properties(hold_resume_diagnostics PROPERTIES ENVIRONMENT "ROS_DOMAIN_ID=46")
  add_executable(test_deadman test/test_deadman.cpp)
  pail_link_ros(test_deadman)
  target_link_libraries(test_deadman pail_gate::headers)
  add_test(NAME deadman COMMAND test_deadman)
  # Own DDS domain: the pep_gate batteries publish /pail/permit, which this
  # battery's bridge subscribes to — parallel runs must not cross-talk.
  set_tests_properties(deadman PROPERTIES ENVIRONMENT "ROS_DOMAIN_ID=44")
  # 0.2.11: the bridge leaves to be started again when the driver's link stays missing (T-LG-B).
  add_executable(test_link_guard_bridge test/test_link_guard_bridge.cpp)
  target_compile_features(test_link_guard_bridge PRIVATE cxx_std_17)
  pail_link_ros(test_link_guard_bridge)
  target_link_libraries(test_link_guard_bridge pail_gate::headers)
  # to-do row 130 (T-MS-B): the battery also starts the built bridge program with a policy file
  add_dependencies(test_link_guard_bridge motion_bridge_node)
  target_compile_definitions(test_link_guard_bridge PRIVATE
    PAIL_BRIDGE_NODE_BINARY="$<TARGET_FILE:motion_bridge_node>"
    PAIL_MS_POLICY_ENFORCE="${pail_gate_FIXTURES_DIR}/policy_min.yaml"
    PAIL_MS_POLICY_OBSERVE="${pail_gate_FIXTURES_DIR}/policy_min_observe.yaml")
  add_test(NAME link_guard_bridge COMMAND test_link_guard_bridge)
  set_tests_properties(link_guard_bridge PROPERTIES ENVIRONMENT "ROS_DOMAIN_ID=58")
endif()

install(TARGETS motion_bridge_node DESTINATION lib/${PROJECT_NAME})
# The start script: checks the configuration, then starts the node beside it.
install(PROGRAMS scripts/motion_bridge_entrypoint.sh DESTINATION lib/${PROJECT_NAME})

ament_package()
