# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
#
# Cuts the code with which the gate node reads the two freshness values of the policy file out of
# the node source, so that test_policy_freshness.cpp compiles the node's reader as it stands:
#   node_policy_key.inc   the two key lookup functions (PolicyKeyWalk, PolicyKey)
#   node_policy_loop.inc  the loop over preconditions[] (from the lookup of the section to the
#                         refusal for a missing evidence_claim entry)
# Each piece is found by its first and last line. A piece that is not found exactly once stops the
# build: the test must not run on code that is no longer the node's.
#
# usage: cmake -DNODE=<pep_gate_node.cpp> -DOUT_DIR=<directory> -P node_policy_reader.cmake

if(NOT DEFINED NODE OR NOT DEFINED OUT_DIR)
  message(FATAL_ERROR "node_policy_reader: NODE and OUT_DIR are required")
endif()
file(READ "${NODE}" NODE_TEXT)

# cut(<output file> <first line> <last line>)
function(cut output first last)
  string(FIND "${NODE_TEXT}" "${first}" begin)
  string(FIND "${NODE_TEXT}" "${first}" begin_again REVERSE)
  if(begin EQUAL -1 OR NOT begin EQUAL begin_again)
    message(FATAL_ERROR "node_policy_reader: not found exactly once in ${NODE}: ${first}")
  endif()
  string(FIND "${NODE_TEXT}" "${last}" end)
  string(FIND "${NODE_TEXT}" "${last}" end_again REVERSE)
  if(end EQUAL -1 OR NOT end EQUAL end_again OR end LESS begin)
    message(FATAL_ERROR "node_policy_reader: not found exactly once after its first line in ${NODE}: ${last}")
  endif()
  string(LENGTH "${last}" last_length)
  math(EXPR length "${end} + ${last_length} - ${begin}")
  string(SUBSTRING "${NODE_TEXT}" ${begin} ${length} piece)
  file(WRITE "${OUT_DIR}/${output}" "${piece}\n")
endfunction()

cut(node_policy_key.inc
  "YAML::Node PolicyKeyWalk(const YAML::Node &cur, const std::string &path, std::size_t pos) {"
  "  return PolicyKeyWalk(node, path, 0);\n}")
cut(node_policy_loop.inc
  "const YAML::Node preconditions = PolicyKey(root, \"preconditions\");"
  "if (!evidence_seen) refuse(\"preconditions has no entry with id: evidence_claim\");")
