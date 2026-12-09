cmake_minimum_required(VERSION 3.8)
project(pail_msgs)

find_package(ament_cmake REQUIRED)
find_package(rosidl_default_generators REQUIRED)
find_package(builtin_interfaces REQUIRED)
find_package(geometry_msgs REQUIRED)

rosidl_generate_interfaces(${PROJECT_NAME}
  "msg/Evidence.msg"
  "msg/GateState.msg"
  "msg/Permit.msg"
  "msg/BridgeState.msg"
  "msg/SafetyState.msg"
  "msg/StopRequest.msg"
  "msg/StepComplete.msg"
  DEPENDENCIES builtin_interfaces geometry_msgs
)

ament_export_dependencies(rosidl_default_runtime)
ament_package()
