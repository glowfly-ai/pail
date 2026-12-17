# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
#
# pail_proto: the wire contract as a package. It compiles nothing. It installs the two .proto
# files the robot-side C++ packages compile, so that a package built from its own directory
# finds them through find_package(pail_proto) and not through a path into this repository.
# The other .proto files of this directory belong to server-side services and stay where
# they are.
cmake_minimum_required(VERSION 3.8)
project(pail_proto NONE)

install(FILES pail.proto token_service.proto DESTINATION share/pail_proto/proto)

# A workspace build passes BUILD_TESTING to every package. There is nothing to test here;
# reading the variable keeps CMake from reporting it as unused.
if(BUILD_TESTING)
endif()

# find_package(pail_proto) sets pail_proto_PROTO_DIR to the installed directory of the files.
# The file is installed at <prefix>/share/pail_proto/cmake, one level below what it names.
file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/pail_protoConfig.cmake [=[
get_filename_component(_pail_proto_share "${CMAKE_CURRENT_LIST_DIR}" DIRECTORY)
set(pail_proto_PROTO_DIR "${_pail_proto_share}/proto")
unset(_pail_proto_share)
foreach(_pail_proto_file pail.proto token_service.proto)
  if(NOT EXISTS "${pail_proto_PROTO_DIR}/${_pail_proto_file}")
    set(pail_proto_FOUND FALSE)
    set(pail_proto_NOT_FOUND_MESSAGE "pail_proto: ${_pail_proto_file} is not installed in ${pail_proto_PROTO_DIR}")
  endif()
endforeach()
unset(_pail_proto_file)
]=])
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/pail_protoConfig.cmake DESTINATION share/pail_proto/cmake)

# The manifest and an index marker: with these two files ROS tools see the installed package
# (`ros2 pkg prefix pail_proto`). The marker is an empty file named after the package.
install(FILES package.xml DESTINATION share/pail_proto)
file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/resource_index/pail_proto "")
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/resource_index/pail_proto DESTINATION share/ament_index/resource_index/packages)
