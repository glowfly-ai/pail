// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
//
// When the action observer leaves the robot's ROS 2 network and joins it again. A source (the gate, a command topic, a
// channel topic) can stay unconnected after a start; a new participant gets a new chance. Joining costs the other
// programs a moment of work, so it never happens while a permit is live or while the robot is measured to move.
#pragma once
#include <cstdint>

#include "pail_action/types.hpp"

namespace pail_action {

class LinkWatch {
 public:
  // Called regularly. all: every source is connected; live: a permit is open; moving: a stop channel measures motion.
  // true: join again now.
  bool update(int64_t now, bool all, bool live, bool moving) {
    if (all) { attempt_ = 0; off_ = false; return false; }
    if (!off_) { off_ = true; first_ = base_ = now; }
    if (now - base_ < wait() || live || moving) { return false; }
    ++attempt_; base_ = now;
    return true;
  }
  int64_t since() const { return first_; }  // when it was first seen that not everything is connected
  int attempt() const { return attempt_; }  // how often it has joined again since everything was last connected

 private:
  int64_t wait() const {
    // 60 s first: a robot that is starting, or one program of it that is coming back, takes up to 88 s and 34 s to have
    // its links (TurtleBot3, 2026-12-23); with 20 s the observer joined again in 6 to 8 of 10 starts of a whole robot.
    static const int64_t s[] = {60, 60, 120, 240};
    return (attempt_ < 4 ? s[attempt_] : 300) * kSec;
  }
  bool off_ = false;
  int attempt_ = 0;
  int64_t first_ = 0, base_ = 0;
};

}  // namespace pail_action
