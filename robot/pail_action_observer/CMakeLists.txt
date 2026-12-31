cmake_minimum_required(VERSION 3.8)
project(pail_action_observer)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
add_compile_options(-Wall -Wextra -Wpedantic)

find_package(ament_cmake REQUIRED)
find_package(rclcpp REQUIRED)
find_package(geometry_msgs REQUIRED)
find_package(nav_msgs REQUIRED)
find_package(sensor_msgs REQUIRED)
find_package(pail_msgs REQUIRED)
find_package(Threads REQUIRED)
ament_package_xml()

add_executable(action_observer_node src/action_observer_node.cpp)
target_include_directories(action_observer_node PRIVATE include)
target_compile_definitions(action_observer_node PRIVATE PAIL_ACTION_VERSION="${pail_action_observer_VERSION}")
# Lyrical removed ament_target_dependencies. Keep the legacy path when available.
if(COMMAND ament_target_dependencies)
  ament_target_dependencies(action_observer_node rclcpp geometry_msgs nav_msgs sensor_msgs pail_msgs)
  target_link_libraries(action_observer_node Threads::Threads)
else()
  target_link_libraries(action_observer_node rclcpp::rclcpp ${geometry_msgs_TARGETS} ${nav_msgs_TARGETS} ${sensor_msgs_TARGETS} ${pail_msgs_TARGETS} Threads::Threads)
endif()

if(BUILD_TESTING)
  # the calculation, with the gate messages and the wheels of a TurtleBot3 run; no ROS
  add_executable(test_recorder test/test_recorder.cpp)
  target_include_directories(test_recorder PRIVATE include)
  add_test(NAME recorder COMMAND test_recorder ${CMAKE_CURRENT_SOURCE_DIR}/test/data)
  # the socket to the agent, against an agent played by the test
  add_executable(test_link test/test_link.cpp)
  target_include_directories(test_link PRIVATE include)
  target_link_libraries(test_link Threads::Threads)
  add_test(NAME link COMMAND test_link)
  # when the observer joins the ROS 2 network again (no ROS in the test)
  add_executable(test_link_watch test/test_link_watch.cpp)
  target_include_directories(test_link_watch PRIVATE include)
  add_test(NAME link_watch COMMAND test_link_watch)
endif()

install(TARGETS action_observer_node DESTINATION lib/${PROJECT_NAME})
install(PROGRAMS scripts/action_observer_entrypoint.sh DESTINATION lib/${PROJECT_NAME})

ament_package()
