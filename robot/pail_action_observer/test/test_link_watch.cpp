// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
//
// Tests T-AL-W: when the action observer leaves the robot's ROS 2 network and joins again because a source stayed
// unconnected. No ROS and no real time. Expected times come from the rule in the design (wait 60, 60, 120, 240,
// 300, 300 ... s; never during a permit or while the robot moves). The waits were 20, 20, 20, 40, 80, 160 until
// 2026-12-23 (OB-R1: a robot that is starting needs more than 20 s; T-OB-1..3 of the start-up and link robustness test LLD v1).
#include <cstdio>
#include <functional>
#include <string>
#include <vector>

#include "pail_action/link_watch.hpp"

using pail_action::LinkWatch;

static int failures = 0, checks = 0;
static std::string current;
#define CHECK(c) do { ++checks; if (!(c)) { ++failures; printf("FAIL %s line %d: %s\n", current.c_str(), __LINE__, #c); } } while (0)

static int64_t ns(double t) { return int64_t(t * 1e9 + (t < 0 ? -0.5 : 0.5)); }

// calls update every 0.1 s from 0 to `end`; returns the times (in tenths of a second) at which it said "join again"
static std::vector<int> run(LinkWatch & w, double end, const std::function<bool(double)> & all, const std::function<bool(double)> & live = nullptr,
                            const std::function<bool(double)> & moving = nullptr) {
  std::vector<int> at;
  for (int i = 0; i <= int(end * 10 + 0.5); ++i) {
    const double t = i / 10.0;
    if (w.update(ns(t), all(t), live && live(t), moving && moving(t))) { at.push_back(i); }
  }
  return at;
}

int main() {
  setvbuf(stdout, nullptr, _IONBF, 0);
  auto test = [&](const char * name, const std::function<void()> & f) { current = name; f(); };
  const auto never = [](double) { return false; };
  using V = std::vector<int>;

  test("T-AL-W1", [&] { LinkWatch w; CHECK(run(w, 100, [](double) { return true; }).empty()); });
  // T-OB-1: the first time exactly at 60 s (nothing before), then 120, 240, 480, 780, 1080 s
  test("T-AL-W2", [&] { LinkWatch w; auto at = run(w, 60, never); CHECK(at == V{600}); CHECK(w.since() == 0); CHECK(w.attempt() == 1); });
  test("T-AL-W3", [&] { LinkWatch w; CHECK(run(w, 1100, never) == (V{600, 1200, 2400, 4800, 7800, 10800})); CHECK(w.since() == 0); });
  // T-OB-2: never during a permit or while the robot moves; at the first call after it
  test("T-AL-W4", [&] { LinkWatch w; auto at = run(w, 70, never, [](double t) { return t <= 65; }); CHECK(at == V{651}); });
  test("T-AL-W5", [&] { LinkWatch w; auto at = run(w, 75, never, nullptr, [](double t) { return t <= 70; }); CHECK(at == V{701}); });
  // T-OB-3: twice, then connected, then lost again: 60 s after the new loss, not 120
  test("T-AL-W6", [&] {
    LinkWatch w; auto at = run(w, 470, [](double t) { return t > 180.5 && t < 400; });
    CHECK(at == (V{600, 1200, 4600})); CHECK(w.since() == ns(400));
  });
  test("T-AL-W7", [&] { LinkWatch w; CHECK(run(w, 65, [](double t) { return t >= 30 && t < 30.1; }).empty()); });
  test("T-AL-W8", [&] {  // after joining again the first time of the trouble is kept until everything is connected
    LinkWatch w; run(w, 125, never); CHECK(w.since() == 0); CHECK(w.attempt() == 2);
    run(w, 126, [](double) { return true; }); CHECK(w.attempt() == 0);
  });

  printf("%s: %d checks, %d failures\n", failures ? "FAIL" : "PASS", checks, failures);
  return failures ? 1 : 0;
}
