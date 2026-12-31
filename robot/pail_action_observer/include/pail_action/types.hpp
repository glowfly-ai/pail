// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
//
// What the action observer is told (configuration, gate messages). No ROS here.
#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace pail_action {

constexpr int64_t kMs = 1000000;       // all times inside the library are monotonic nanoseconds
constexpr int64_t kSec = 1000 * kMs;

struct Speed { double linear_mps = 0, angular_rps = 0; };

struct Channel {
  std::string id, kind, reader, topic, type, source, basis;
  std::string left_joint, right_joint;
  double wheel_radius_m = 0, wheel_separation_m = 0;
  bool stop = false;
  Speed still;                       // at or below both: not moving
  double band_m = 0, band_rad = 0;   // dead band of the travelled distance
  std::optional<Speed> uncertainty;
  int64_t max_gap = 500 * kMs;
};

struct Delivered {
  std::string id, topic, type;
  std::vector<std::string> channels;
};

struct Config {
  std::string robot_id, robot_class, sha256;
  double settle_s = 5;
  std::vector<Channel> channels;
  std::vector<Delivered> delivered;
};

// One /pail/gate_state message.
struct Gate {
  std::string state, reason, detail, chain_id, token_id, completed_token_id, mode, config_digest;
};

}  // namespace pail_action
