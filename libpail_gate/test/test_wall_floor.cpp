// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// The wall-clock floor as the small target pail_gate_wall_floor builds it: the read
// of the floor from the keyring state file and the judgment on it, without
// libsodium, protobuf or yaml-cpp. The motion bridge links this target and nothing
// else of the library, so this battery is linked against it alone: a stub or a
// missing definition fails here, at link time or in a case below.

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>

#include <unistd.h>

#include "pail_gate/wall_floor.hpp"

using pail_pep_gate::CheckWallFloor;
using pail_pep_gate::KeyringStatePathFromEnv;
using pail_pep_gate::WallFloor;
using pail_pep_gate::WallFloorRewoundAtStart;

static int g_failures = 0;

#define CHECK(cond, msg)                                                  \
  do {                                                                    \
    if (!(cond)) {                                                        \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, msg);  \
      ++g_failures;                                                       \
    }                                                                     \
  } while (0)

namespace {

std::string tempDir() {
  char tmpl[] = "/tmp/pail_wall_floor_XXXXXX";
  const char *d = mkdtemp(tmpl);
  if (d == nullptr) {
    std::perror("mkdtemp");
    std::exit(2);
  }
  return d;
}

void writeFile(const std::string &path, const std::string &content) {
  std::ofstream f(path, std::ios::trunc);
  f << content;
}

void clearEnv() {
  unsetenv("PAIL_KEYRING_STATE");
  unsetenv("PAIL_KEYRING_BUNDLE");
  unsetenv("PAIL_KEYRING_MODE");
}

void testCheck() {
  const std::string dir = tempDir();
  const std::string state = dir + "/state.json";
  CHECK(CheckWallFloor(state, 12345) == WallFloor::NoFloor, "missing state file is NoFloor");
  writeFile(state, "{\n  \"last_version\": 7\n}\n");
  CHECK(CheckWallFloor(state, 12345) == WallFloor::NoFloor, "version-only state file is NoFloor");
  writeFile(state, "{\n  \"last_version\": 7,\n  \"wall_ms0\": 100000\n}\n");
  CHECK(CheckWallFloor(state, 100000) == WallFloor::Ok, "boot == floor is Ok");
  CHECK(CheckWallFloor(state, 100001) == WallFloor::Ok, "boot after floor is Ok");
  CHECK(CheckWallFloor(state, 99999) == WallFloor::Rewind, "boot behind floor is Rewind");
  writeFile(state, "junk with a \"wall_ms0\" and no value");
  CHECK(CheckWallFloor(state, 12345) == WallFloor::StateError, "garbled floor is StateError");
  writeFile(state, "{\n  \"wall_ms0\": -5\n}\n");
  CHECK(CheckWallFloor(state, 12345) == WallFloor::StateError, "negative floor is StateError");
}

void testPath() {
  clearEnv();
  CHECK(KeyringStatePathFromEnv("/etc/pail/keys/keyring.json") == "/etc/pail/keys/keyring_bundle.state.json",
        "default: beside the default bundle, beside the legacy keyring");
  setenv("PAIL_KEYRING_BUNDLE", "/var/lib/pail/keyring/keyring_bundle.json", 1);
  CHECK(KeyringStatePathFromEnv("/etc/pail/keys/keyring.json") == "/var/lib/pail/keyring/keyring_bundle.state.json",
        "beside PAIL_KEYRING_BUNDLE");
  setenv("PAIL_KEYRING_STATE", "/var/lib/pail/keyring/keyring_state.json", 1);
  CHECK(KeyringStatePathFromEnv("/etc/pail/keys/keyring.json") == "/var/lib/pail/keyring/keyring_state.json",
        "PAIL_KEYRING_STATE wins");
  setenv("PAIL_KEYRING_STATE", "", 1);
  CHECK(KeyringStatePathFromEnv("/etc/pail/keys/keyring.json") == "/var/lib/pail/keyring/keyring_bundle.state.json",
        "an empty PAIL_KEYRING_STATE is unset");
  clearEnv();
}

// The bridge's case: the floor is in the future of the boot clock -> a rewind.
void testAtStart() {
  clearEnv();
  const std::string dir = tempDir();
  const std::string state = dir + "/keyring_state.json";
  const std::string legacy = dir + "/keyring.json";
  setenv("PAIL_KEYRING_STATE", state.c_str(), 1);
  CHECK(!WallFloorRewoundAtStart(legacy, 12345), "no state file: not a rewind");
  writeFile(state, "{\n  \"last_version\": 3\n}\n");
  CHECK(!WallFloorRewoundAtStart(legacy, 12345), "version-only state file: not a rewind");
  writeFile(state, "{\n  \"last_version\": 3,\n  \"wall_ms0\": 100000\n}\n");
  CHECK(!WallFloorRewoundAtStart(legacy, 100000), "boot == floor: not a rewind");
  CHECK(!WallFloorRewoundAtStart(legacy, 100001), "boot after floor: not a rewind");
  CHECK(WallFloorRewoundAtStart(legacy, 99999), "default mode, floor in the future: rewind");
  setenv("PAIL_KEYRING_MODE", "bundle", 1);
  CHECK(WallFloorRewoundAtStart(legacy, 99999), "bundle mode, floor in the future: rewind");
  setenv("PAIL_KEYRING_MODE", "unsigned-dev", 1);
  CHECK(!WallFloorRewoundAtStart(legacy, 99999), "unsigned-dev has no floor");
  setenv("PAIL_KEYRING_MODE", "no-such-mode", 1);
  CHECK(!WallFloorRewoundAtStart(legacy, 99999), "an unknown mode is left to the node");
  unsetenv("PAIL_KEYRING_MODE");
  writeFile(state, "junk with a \"wall_ms0\" and no value");
  CHECK(!WallFloorRewoundAtStart(legacy, 99999), "an unreadable floor is left to the node");
  // the path follows PAIL_KEYRING_STATE and nothing else when it is set
  const std::string other = dir + "/other_state.json";
  writeFile(other, "{\n  \"wall_ms0\": 100000\n}\n");
  setenv("PAIL_KEYRING_STATE", other.c_str(), 1);
  CHECK(WallFloorRewoundAtStart(legacy, 99999), "the floor is read from PAIL_KEYRING_STATE");
  // without PAIL_KEYRING_STATE the default place is read (beside the legacy keyring)
  unsetenv("PAIL_KEYRING_STATE");
  writeFile(dir + "/keyring_bundle.state.json", "{\n  \"wall_ms0\": 100000\n}\n");
  CHECK(WallFloorRewoundAtStart(legacy, 99999), "the default state path is read");
  clearEnv();
}

}  // namespace

// The cases, callable from another test program (keyring_bundle runs them; the
// library's test names are a fixed inventory). Returns the number of failures.
int pail_wall_floor_cases() {
  testCheck();
  testPath();
  testAtStart();
  std::printf("wall_floor cases: 3 run, %d failure(s)\n", g_failures);
  return g_failures;
}

#ifndef PAIL_WALL_FLOOR_CASES_ONLY
int main() {
  if (pail_wall_floor_cases() != 0) {
    std::fprintf(stderr, "%d failure(s)\n", g_failures);
    return 1;
  }
  std::printf("wall_floor: ALL PASSED\n");
  return 0;
}
#endif
