// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// The wall-clock floor: where the state file is, how its keys are read, and the
// judgment on the boot clock. One source file for every flavour of the decision
// core and for the small target pail_gate_wall_floor (the motion bridge), so the
// gate and the bridge make the same judgment from the same code. No libsodium, no
// protobuf: the same definitions whatever PAIL_ENABLE_GRPC is.

#include "pail_gate/wall_floor.hpp"

#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace pail_pep_gate {

namespace wall_floor_detail {

namespace {

// Minimal integer field extraction: the state file is written by this library
// only (a fixed format), so this is a deliberate no-dependency reader.
bool extractInt(const std::string &s, const std::string &field, long long *out) {
  const size_t end = s.size();
  const std::string needle = "\"" + field + "\"";
  size_t p = s.find(needle);
  if (p == std::string::npos) return false;
  p = s.find(':', p + needle.size());
  if (p == std::string::npos) return false;
  ++p;
  while (p < end && (s[p] == ' ' || s[p] == '\t' || s[p] == '\n' || s[p] == '\r')) ++p;
  size_t q = p;
  if (q < end && s[q] == '-') ++q;
  const size_t digits_start = q;
  while (q < end && s[q] >= '0' && s[q] <= '9') ++q;
  if (q == digits_start) return false;
  errno = 0;
  const long long v = std::strtoll(s.substr(p, q - p).c_str(), nullptr, 10);
  if (errno != 0) return false;
  *out = v;
  return true;
}

}  // namespace

bool ReadFile(const std::string &path, std::string *out) {
  std::ifstream f(path);
  if (!f.good()) return false;
  std::stringstream ss;
  ss << f.rdbuf();
  *out = ss.str();
  return true;
}

KeyRead ReadStateKey(const std::string &s, const char *key, long long *out) {
  if (s.find(std::string("\"") + key + "\"") == std::string::npos) return KeyRead::Absent;
  if (!extractInt(s, key, out) || *out < 0) return KeyRead::Error;
  return KeyRead::Ok;
}

const char *EnvOr(const char *name, const char *fallback) {
  const char *v = std::getenv(name);
  return (v != nullptr && v[0] != '\0') ? v : fallback;
}

}  // namespace wall_floor_detail

using wall_floor_detail::EnvOr;
using wall_floor_detail::KeyRead;

std::string KeyringStatePathFromEnv(const std::string &legacy_path) {
  const std::filesystem::path legacy(legacy_path);
  const std::string bundle_path =
      EnvOr("PAIL_KEYRING_BUNDLE", (legacy.parent_path() / "keyring_bundle.json").c_str());
  return EnvOr(
      "PAIL_KEYRING_STATE",
      (std::filesystem::path(bundle_path).parent_path() / "keyring_bundle.state.json").c_str());
}

WallFloor CheckWallFloor(const std::string &state_path, int64_t boot_wall_ms) {
  std::error_code ec;
  if (!std::filesystem::exists(state_path, ec)) return WallFloor::NoFloor;
  std::string s;
  if (!wall_floor_detail::ReadFile(state_path, &s)) return WallFloor::StateError;
  long long stored = 0;
  switch (wall_floor_detail::ReadStateKey(s, "wall_ms0", &stored)) {
    case KeyRead::Absent: return WallFloor::NoFloor;  // pre-DC10 state file
    case KeyRead::Error: return WallFloor::StateError;
    case KeyRead::Ok: break;
  }
  // Strict: any boot wall behind the last persisted wall is a rewind. A
  // legitimate restart only ever moves forward of the previous boot's stamp.
  return boot_wall_ms < stored ? WallFloor::Rewind : WallFloor::Ok;
}

bool WallFloorRewoundAtStart(const std::string &legacy_path, int64_t boot_wall_ms) {
  const std::string m = EnvOr("PAIL_KEYRING_MODE", "");
  if (!m.empty() && m != "bundle") return false;
  return CheckWallFloor(KeyringStatePathFromEnv(legacy_path), boot_wall_ms) == WallFloor::Rewind;
}

}  // namespace pail_pep_gate
