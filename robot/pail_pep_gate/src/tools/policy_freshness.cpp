// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
//
// policy_freshness <policy file>
//
// Prints the two freshness values a gate start reads from the policy file, on one line:
//   <preconditions[id=safety_feed].freshness_ms> <preconditions[id=evidence_claim].freshness_ms>
// and ends with 0. When the values cannot be read it prints nothing on stdout, says why on
// stderr and ends with 1.
//
// The start-up check of the gate runs this before the node, to hold the two values to their
// limits. The rule is the one of the node's own policy reader (src/pep_gate_node.cpp), so that a
// policy this tool accepts is never one the node reads differently; test/test_policy_freshness.cpp
// runs both on the same vectors. This tool reads the section, the entries, their ids and
// freshness_ms only: the other fields of an entry are the node's to judge.

#include <cstdio>
#include <exception>
#include <stdexcept>
#include <string>

#include "yaml-cpp/yaml.h"

namespace {

struct Refused : std::runtime_error {
  using std::runtime_error::runtime_error;
};

// One key of a map, without creating it: the non-const operator[] of yaml-cpp adds a missing key
// to the tree, and a node that is not a map throws when asked for a key.
YAML::Node Key(const YAML::Node &map, const char *name) {
  if (!map.IsDefined() || !map.IsMap()) return YAML::Node(YAML::NodeType::Undefined);
  return static_cast<const YAML::Node &>(map)[name];
}

int Freshness(const YAML::Node &entry, const char *what) {
  const YAML::Node value = Key(entry, "freshness_ms");
  if (!value) throw Refused(what);
  try {
    return value.as<int>();
  } catch (const std::exception &) {
    throw Refused(what);
  }
}

void Read(const YAML::Node &root, int *safety_feed, int *evidence_claim) {
  const YAML::Node preconditions = Key(root, "preconditions");
  if (!preconditions || !preconditions.IsSequence()) throw Refused("preconditions missing");
  bool safety_seen = false;
  bool evidence_seen = false;
  for (const YAML::Node &entry : preconditions) {
    if (!entry.IsMap()) throw Refused("preconditions[] element is not a map");
    const YAML::Node id = Key(entry, "id");
    if (!id) throw Refused("preconditions[].id missing");
    std::string id_value;
    try {
      id_value = id.as<std::string>();
    } catch (const std::exception &) {
      throw Refused("preconditions[].id is not a string");
    }
    // a later entry with the same id replaces the value, an unreadable one refuses wherever it stands
    if (id_value == "safety_feed") {
      *safety_feed = Freshness(entry, "preconditions[safety_feed].freshness_ms missing or not a number");
      safety_seen = true;
    } else if (id_value == "evidence_claim") {
      *evidence_claim = Freshness(entry, "preconditions[evidence_claim].freshness_ms missing or not a number");
      evidence_seen = true;
    }
  }
  if (!safety_seen) throw Refused("preconditions has no entry with id: safety_feed");
  if (!evidence_seen) throw Refused("preconditions has no entry with id: evidence_claim");
}

}  // namespace

int main(int argc, char **argv) {
  if (argc != 2) {
    std::fprintf(stderr, "usage: policy_freshness <policy file>\n");
    return 1;
  }
  int safety_feed = 0;
  int evidence_claim = 0;
  try {
    Read(YAML::LoadFile(argv[1]), &safety_feed, &evidence_claim);
  } catch (const std::exception &e) {
    std::fprintf(stderr, "policy_freshness: %s: %s\n", argv[1], e.what());
    return 1;
  }
  std::printf("%d %d\n", safety_feed, evidence_claim);
  return 0;
}
