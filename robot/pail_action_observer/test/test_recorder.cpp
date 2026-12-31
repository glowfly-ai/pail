// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
//
// Tests T-CAL* and T-SEG* (stage 1) of the action observer's calculation. No ROS, no robot, no real time: the test
// gives every time. Expected values are worked out by hand or come from the TurtleBot3 record of 2026-12-21.
#include <cmath>
#include <cstdio>
#include <fstream>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "pail_action/recorder.hpp"

using namespace pail_action;

static int failures = 0, checks = 0;
static std::string current;
#define CHECK(c) do { ++checks; if (!(c)) { ++failures; printf("FAIL %s line %d: %s\n", current.c_str(), __LINE__, #c); } } while (0)
#define NEAR(a, b, tol) do { ++checks; double _a = (a), _b = (b); if (!(std::fabs(_a - _b) <= (tol))) { ++failures; \
  printf("FAIL %s line %d: %s = %.9g, want %.9g +- %g\n", current.c_str(), __LINE__, #a, _a, _b, double(tol)); } } while (0)

// ---- reading what the recorder wrote (a reader of its own, so the writer is not checked against itself) ----
struct J {
  std::string s;
  // value at a path such as "channels.0.values.distance_m"; "" when absent
  std::string at(const std::string & path) const {
    std::string cur = s; std::stringstream ss(path); std::string k;
    while (std::getline(ss, k, '.')) {
      if (cur.empty()) return "";
      size_t i = 1; int n = 0; bool found = false;
      const bool arr = cur[0] == '[';
      if (cur[0] != '{' && !arr) return "";
      while (i < cur.size() - 1) {
        std::string key;
        if (!arr) { size_t e = cur.find('"', i + 1); key = cur.substr(i + 1, e - i - 1); i = e + 2; } else { key = std::to_string(n); }
        size_t b = i; int depth = 0; bool str = false;
        for (; i < cur.size(); ++i) {
          char c = cur[i];
          if (str) { if (c == '\\') ++i; else if (c == '"') str = false; continue; }
          if (c == '"') str = true;
          else if (c == '{' || c == '[') ++depth;
          else if (c == '}' || c == ']') { if (depth == 0) break; --depth; }
          else if (c == ',' && depth == 0) break;
        }
        if (key == k) { cur = cur.substr(b, i - b); found = true; break; }
        ++i; ++n;
      }
      if (!found) return "";
    }
    if (cur.size() >= 2 && cur[0] == '"') cur = cur.substr(1, cur.size() - 2);
    return cur;
  }
  bool has(const std::string & p) const { return !at(p).empty(); }
  double num(const std::string & p) const { auto v = at(p); return v.empty() ? std::nan("") : std::stod(v); }
};

static Channel wheels() {
  Channel c; c.id = "base"; c.kind = "base_motion"; c.reader = "wheel_joints"; c.source = "wheel_encoder"; c.basis = "measured";
  c.wheel_radius_m = 0.033; c.wheel_separation_m = 0.287; c.stop = true; c.still = {0.005, 0.02}; c.band_m = 0.002; c.band_rad = 0.01;
  c.uncertainty = Speed{0.005, 0.02}; return c;
}

struct Rig {
  std::vector<J> out;
  Config cfg;
  std::unique_ptr<Recorder> r;
  int64_t wall0 = 1797853900000, wall_shift_ms = 0;
  double x = 0, y = 0, yaw = 0;
  ~Rig() { if (samples) { for (auto & j : out) { fprintf(samples, "%s\n", j.s.c_str()); } } }
  static FILE * samples;  // every record of every test, for the reader in Go (internal/actionrecord/testdata/observer_output.jsonl)
  explicit Rig(double watch_before = 10) {
    cfg.robot_id = "robot-01"; cfg.robot_class = "diff_drive_amr"; cfg.sha256 = std::string(64, 'a');
    cfg.channels = {wheels()}; cfg.delivered = {{"drive", "/drive_cmd_vel", "geometry_msgs/msg/Twist", {"base"}}};
    r = std::make_unique<Recorder>(cfg, "run1", "pail-build:v1:action_observer:-:-:-:-", "sros2", [this](const std::string & s) { out.push_back({s}); });
    r->watching(int64_t(-watch_before * 1e9));
  }
  static int64_t ns(double t) { return int64_t(std::llround(t * 1e9)); }
  int64_t wall(double t) const { return wall0 + wall_shift_ms + int64_t(std::llround(t * 1000)); }
  void pose(double t, double px) { pose3(t, px, 0, 0); }
  void pose3(double t, double px, double py, double pyaw) { r->pose(ns(t), wall(t), 0, wall(t) * kMs, px, py, pyaw); }
  void permit(double t, const std::string & tok) { r->permit(ns(t), wall(t), tok); }
  void gate(double t, const std::string & state, const std::string & tok, const std::string & done = "", const std::string & reason = "OK",
            const std::string & detail = "", const std::string & mode = "enforce") {
    r->gate(ns(t), wall(t), Gate{state, reason, detail, "chain-1", tok, done, mode, "digest"});
  }
  void complete(double t, const std::string & tok, const std::string & how = "complete:timeout") { gate(t, "BLOCK", "", tok, "ERR_TOKEN_CONSUMED", how); }
  void cmd(double t, double v, double w = 0) { r->command(ns(t), wall(t), 0, v, w); }
  void run(double t) { r->advance(ns(t) + 200 * kMs); }
  std::vector<J> of(const std::string & entry) const { std::vector<J> v; for (auto & j : out) if (j.at("entry") == entry) v.push_back(j); return v; }
};

FILE * Rig::samples = nullptr;

static double clampf(double v, double lo, double hi) { return v < lo ? lo : v > hi ? hi : v; }

int main(int argc, char ** argv) {
  setvbuf(stdout, nullptr, _IONBF, 0);
  const std::string data = argc > 1 ? argv[1] : "test/data";
  if (argc > 2) { Rig::samples = fopen(argv[2], "w"); if (!Rig::samples) { return 2; } }
  const std::string v = "channels.0.values.";
  auto test = [&](const char * name, const std::function<void()> & f) { current = name; f(); };

  auto one = [&](Rig & g, double hz, double end, const std::function<double(double)> & pos, const std::function<double(double)> & cmd = nullptr, double tail = 7,
                 const std::function<bool(double)> & keep = nullptr) {
    // a permit "A" from 0 to `end`, completed by time; samples from -1 to end + tail
    const int n = int(std::llround((end + tail + 1) * hz)); int p = 0, c = 0; bool done = false;
    for (int i = 0; i <= n; ++i) {
      const double t = -1 + i / hz;
      while (p * 0.05 < std::min(t + 1e-9, end - 1e-9)) { g.permit(p * 0.05, "A"); if (p == 0) g.gate(0, "PERMIT", "A"); ++p; }
      if (cmd) while (c * 0.1 <= t + 1e-9) { g.cmd(c * 0.1, cmd(c * 0.1)); ++c; }
      if (!done && t > end + 1e-9) { g.complete(end, "A"); done = true; }
      if (!keep || keep(t)) g.pose(t, pos(t));
      g.run(t);
    }
    g.run(end + tail + 1);
  };

  test("T-CAL1", [&] {
    Rig g; one(g, 20, 10, [](double t) { return 0.05 * clampf(t, 0, 10); });
    auto a = g.of("action"); CHECK(a.size() == 1); if (a.empty()) return;
    NEAR(a[0].num(v + "distance_m"), 0.5, 0.002); NEAR(a[0].num(v + "net_m"), 0.5, 0.002); NEAR(a[0].num(v + "max_linear_mps"), 0.05, 1e-4);
    NEAR(a[0].num("duration_ms"), 10000, 0); CHECK(a[0].at("channels.0.state") == "ok"); CHECK(a[0].at("permit.token_id") == "A");
    CHECK(a[0].at("permit.chain_id") == "chain-1"); CHECK(a[0].at("permit.mode") == "enforce"); CHECK(a[0].at("final") == "true");
    CHECK(a[0].at("start_seen") == "true"); NEAR(a[0].num("start_ms"), 1797853900000, 0); NEAR(a[0].num("end_ms"), 1797853910000, 0);
    CHECK(a[0].at("channels.0.source_auth") == "sros2"); NEAR(a[0].num("channels.0.uncertainty.linear_mps"), 0.005, 0);
    NEAR(a[0].num(v + "moving_ms"), 10000, 60);
  });

  test("T-CAL2", [&] {
    Rig g; int p = 0;
    for (int i = -20; i <= 1200; ++i) {
      const double t = i * 0.05;
      while (p * 0.05 <= t + 1e-9 && p * 0.05 < 50) { g.permit(p * 0.05, "A"); if (!p) g.gate(0, "PERMIT", "A"); ++p; }
      if (i == 1001) g.complete(50, "A");
      const double x = t < 20 ? 0.05 * clampf(t, 0, 20) : 1 - 0.05 * clampf(t - 20, 0, 20);
      double yaw = 2 * M_PI * clampf((t - 40) / 9, 0, 1); yaw = std::remainder(yaw, 2 * M_PI);  // as odometry gives it
      g.pose3(t, x, 0, yaw); g.run(t);
    }
    g.run(70); auto a = g.of("action"); CHECK(a.size() == 1); if (a.empty()) return;
    NEAR(a[0].num(v + "distance_m"), 2.0, 0.004); NEAR(a[0].num(v + "net_m"), 0, 0.004); NEAR(a[0].num(v + "yaw_rad"), 6.283185, 0.01);
    NEAR(a[0].num(v + "max_angular_rps"), 2 * M_PI / 9, 0.01);
  });

  test("T-CAL3", [&] {
    Rig g; one(g, 20, 5, [](double t) { return 0.05 * clampf(t, 0, 5.4); });
    auto a = g.of("action"); CHECK(a.size() == 1); if (a.empty()) return;
    CHECK(a[0].at("stop.state") == "stopped"); NEAR(a[0].num("stop.first_still_after_ms"), 400, 50); NEAR(a[0].num("stop.confirmed_after_ms"), 700, 50);
    NEAR(a[0].num("channels.0.after_end.distance_m"), 0.02, 0.0025);
  });

  test("T-CAL4", [&] {
    auto pos = [](double t) { return 0.05 * clampf(t, 0, 10); };
    struct Case { const char * name; std::function<bool(double)> keep; const char * state; const char * reason; double gap; };
    for (auto & c : std::vector<Case>{
           {"none", [](double) { return false; }, "absent", "", -1},
           {"start", [](double t) { return t > 2; }, "partial", "gap_start", -1},
           {"middle", [](double t) { return !(t > 4.01 && t < 4.79); }, "partial", "gap_middle", 800},
           {"end", [](double t) { return t < 8 || t > 10.01; }, "partial", "gap_end", -1}}) {
      Rig g; one(g, 20, 10, pos, nullptr, 7, c.keep); auto a = g.of("action"); CHECK(a.size() == 1); if (a.empty()) continue;
      CHECK(a[0].at("channels.0.state") == c.state);
      if (*c.reason) CHECK(a[0].at("channels.0.reasons") == std::string("[\"") + c.reason + "\"]"); else CHECK(!a[0].has("channels.0.values"));
      if (c.gap > 0) NEAR(a[0].num("channels.0.max_gap_ms"), c.gap, 1);
    }
    Rig g; one(g, 20, 10, pos, nullptr, 7, [](double t) { return std::fabs(t - 5) < 0.001; }); auto a = g.of("action"); CHECK(a.size() == 1);
    if (!a.empty()) { CHECK(a[0].at("channels.0.state") == "partial"); CHECK(!a[0].has(v + "max_linear_mps")); }
    Rig h; one(h, 20, 10, [](double) { return std::nan(""); }); a = h.of("action"); CHECK(a.size() == 1);
    if (!a.empty()) { CHECK(a[0].at("channels.0.state") == "absent"); CHECK(a[0].at("channels.0.reasons") == "[\"invalid\"]"); CHECK(!a[0].has("channels.0.values")); }
  });

  test("T-CAL5", [&] {
    auto cmd = [](double t) { return t < 10 ? 0.05 : 0.0; };
    { Rig g; one(g, 20, 10, [](double) { return 0.3; }, cmd); auto a = g.of("action"); CHECK(a.size() == 1); if (!a.empty()) CHECK(a[0].at("channels.0.reasons") == "[\"frozen_position\"]"); }
    { Rig g; one(g, 20, 10, [](double) { return 0.3; }, [](double) { return 0.0; }); auto a = g.of("action"); CHECK(a.size() == 1); if (!a.empty()) { CHECK(a[0].at("channels.0.reasons") == "[]"); NEAR(a[0].num(v + "distance_m"), 0, 0); } }
    { Rig g; one(g, 20, 10, [](double t) { return 0.05 * clampf(t, 0, 10); }, cmd); auto a = g.of("action"); CHECK(a.size() == 1); if (!a.empty()) CHECK(a[0].at("channels.0.reasons") == "[]"); }
    Rig g; int p = 0;  // the messages come, their time does not advance after 3 s
    for (int i = -20; i <= 300; ++i) {
      const double t = i * 0.05; while (p * 0.05 <= t + 1e-9 && p * 0.05 < 10) { g.permit(p * 0.05, "A"); if (!p) g.gate(0, "PERMIT", "A"); ++p; }
      if (i == 201) g.complete(10, "A");
      g.r->pose(Rig::ns(t), g.wall(t), 0, g.wall(std::min(t, 3.0)) * kMs, 0.05 * clampf(t, 0, 3), 0, 0); g.run(t);
    }
    g.run(20); auto a = g.of("action"); CHECK(a.size() == 1);
    if (!a.empty()) { CHECK(a[0].at("channels.0.reasons").find("frozen_time") != std::string::npos); CHECK(a[0].at("channels.0.state") == "partial"); CHECK(a[0].num("channels.0.dropped.same_time") > 100); }
  });

  test("T-CAL8", [&] {
    for (int k = 0; k < 2; ++k) {
      Rig g; auto feed = [&](double t, double l, double r) { g.r->wheels(Rig::ns(t), g.wall(t), 0, g.wall(t) * kMs, l, r); };
      for (int i = 0; i < 5; ++i) feed(-0.5 + i * 0.1, 0, 0);
      g.permit(0, "A"); g.gate(0, "PERMIT", "A");
      for (int i = 1; i < 20; ++i) g.permit(i * 0.05, "A");
      for (int i = 1; i <= 10; ++i) { const double f = i / 10.0; if (k == 0) feed(i * 0.09, 10 * f, 10 * f); else feed(i * 0.09, -1 * f, 1 * f); }
      g.complete(1, "A"); for (int i = 0; i < 10; ++i) feed(1.05 + i * 0.1, k ? -1 : 10, k ? 1 : 10);
      g.run(10); auto a = g.of("action"); CHECK(a.size() == 1); if (a.empty()) return;
      if (k == 0) { NEAR(a[0].num(v + "distance_m"), 0.330, 1e-6); } else { NEAR(a[0].num(v + "yaw_rad"), 0.229965, 1.1e-6); NEAR(a[0].num(v + "net_m"), 0, 1e-6); }
    }
  });

  test("T-CAL9", [&] {
    auto stop = [&](Rig & g) { auto a = g.of("action"); CHECK(!a.empty()); return a.empty() ? J{"{}"} : a[0]; };
    { Rig g; one(g, 20, 5, [](double t) { return 0.05 * (clampf(t, 0, 5.4) + (t > 5.6 ? clampf(t - 5.6, 0, 1) : 0)); }); auto j = stop(g); CHECK(j.at("stop.state") == "stopped"); NEAR(j.num("stop.first_still_after_ms"), 1600, 50); }
    { Rig g; one(g, 20, 5, [](double t) { return 0.05 * clampf(t, 0, 5.4); }, nullptr, 7, [](double t) { return t < 5.41; }); CHECK(stop(g).at("stop.state") == "not_measured"); }
    { Rig g; one(g, 20, 5, [](double t) { return 0.05 * clampf(t, 0, 5.4); }, nullptr, 7, [](double t) { return t < 5.46; }); auto j = stop(g); CHECK(j.at("stop.state") == "not_measured"); CHECK(!j.has("stop.first_still_after_ms")); }
    { Rig g; int p = 0;  // the same sensor time again and again after the end
      for (int i = -20; i <= 250; ++i) { const double t = i * 0.05; while (p * 0.05 <= t + 1e-9 && p * 0.05 < 5) { g.permit(p * 0.05, "A"); ++p; } if (i == 101) g.complete(5, "A");
        g.r->pose(Rig::ns(t), g.wall(t), 0, g.wall(std::min(t, 5.0)) * kMs, 0.05 * clampf(t, 0, 5), 0, 0); g.run(t); }
      g.run(15); CHECK(stop(g).at("stop.state") == "not_measured"); }
    { Rig g; int p = 0;  // a new permit just before the confirmation
      for (int i = -20; i <= 200; ++i) { const double t = i * 0.05; while (p * 0.05 <= t + 1e-9 && p * 0.05 < 5) { g.permit(p * 0.05, "A"); ++p; } if (i == 101) g.complete(5, "A");
        if (t > 5.62) { g.permit(t, "B"); }
        g.pose(t, 0.05 * clampf(t, 0, 5.4)); g.run(t); }
      CHECK(stop(g).at("stop.state") == "overlapped"); }
    { Rig g; one(g, 20, 5, [](double t) { return 0.05 * clampf(t, 0, 11); }, nullptr, 9); CHECK(stop(g).at("stop.state") == "not_seen"); }
  });

  test("T-CAL10", [&] {
    int i = 0; Rig g; one(g, 20, 60, [&](double) { return 0.0005 * (++i % 2 ? 1 : -1); }); auto a = g.of("action"); CHECK(a.size() == 1); if (!a.empty()) NEAR(a[0].num(v + "distance_m"), 0, 0);
    Rig h; one(h, 20, 60, [](double t) { return 0.005 * clampf(t, 0, 60); }); a = h.of("action"); CHECK(a.size() == 1); if (!a.empty()) NEAR(a[0].num(v + "distance_m"), 0.3, 0.002);
    i = 0; Rig k; one(k, 20, 60, [&](double t) { return t < 0 || t > 60 ? 0.0015 : 0.0015 * (++i % 2 ? 1 : -1); }); a = k.of("action"); CHECK(a.size() == 1); if (!a.empty()) NEAR(a[0].num(v + "distance_m"), 3.6, 0.01);
  });

  test("T-CAL11", [&] {
    Rig g; one(g, 20, 10, [](double t) { return 0.05 * clampf(t, 0, 10) + (t > 5.01 ? 0.2475 : 0); });  // one interval of 0.25 m in 50 ms
    auto a = g.of("action"); CHECK(a.size() == 1); if (a.empty()) return;
    NEAR(a[0].num(v + "max_linear_mps"), 0.05, 1e-4); NEAR(a[0].num(v + "max_raw_linear_mps"), 5, 1e-3);
  });

  test("T-CAL12", [&] {
    Rig g; one(g, 20, 5, [](double t) { return 0.05 * clampf(t, 0, 4.8); }, [](double t) { return t < 4.65 ? 0.05 : 0.0; });
    auto a = g.of("action"); CHECK(a.size() == 1); if (a.empty()) return;
    CHECK(a[0].at("stop.state") == "already_still"); CHECK(!a[0].has("stop.first_still_after_ms")); NEAR(a[0].num("stop.last_motion_command_ms"), -400, 1);
    NEAR(a[0].num("delivered.0.max_linear_mps"), 0.05, 0); CHECK(a[0].num("delivered.0.count") == 51);  // 0.0, 0.1, ... 5.0: the moment of the end belongs to the permit
  });

  test("T-SEG1", [&] {  // the gate messages of the TurtleBot3 on 2026-12-21; wheels from the same run (T-RC1)
    std::ifstream f(data + "/tb3_20261221.tsv"); CHECK(bool(f)); std::string line; Rig g; std::map<std::string, std::string> why; double last = 0;
    std::string live; double next = 0;
    while (std::getline(f, line)) {
      std::vector<std::string> c; std::stringstream ss(line); std::string x; while (std::getline(ss, x, '\t')) c.push_back(x);
      c.resize(8); const double t = std::stod(c[0]); last = t;
      while (!live.empty() && next < t) { g.permit(next, live); next += 0.05; }
      if (c[1] == "gate") { g.gate(t, c[2], c[4], c[5], c[3], c[6]); if (c[2] == "PERMIT") { if (live != c[4]) next = t + 0.05; live = c[4]; } else { live.clear(); } }
      else { g.r->wheels(Rig::ns(t), g.wall(t), 0, g.wall(t) * kMs, std::stod(c[2]), std::stod(c[3])); }
      g.run(t);
    }
    g.run(last + 20); auto a = g.of("action"); CHECK(a.size() == 6); int done = 0, blocked = 0;
    for (auto & j : a) { if (j.at("end.reason") == "completed" && j.at("end.detail") == "complete:timeout" && j.at("end.match") == "token") ++done;
      if (j.at("end.reason") == "blocked" && j.at("end.code") == "ERR_NO_TOKEN" && j.at("end.match") == "state_only") { ++blocked; }
      printf("  T-SEG1 %s %.6f %s\n", j.at("permit.token_id").substr(0, 6).c_str(), j.num(v + "distance_m"), j.at("stop.state").c_str()); }
    CHECK(done == 5); CHECK(blocked == 1);
    std::ifstream e(data + "/tb3_20261221_expected.tsv"); CHECK(bool(e)); size_t k = 0;  // worked out by another program (T-RC1)
    while (std::getline(e, line) && k < a.size()) { std::stringstream ss(line); std::string tok; double d; ss >> tok >> d; CHECK(a[k].at("permit.token_id") == tok); NEAR(a[k].num(v + "distance_m"), d, std::max(0.002, d * 0.01)); ++k; }
    CHECK(k == 6);
  });

  test("T-SEG2", [&] {
    for (auto & c : std::vector<std::pair<double, size_t>>{{59.95, 1}, {60, 1}, {60.05, 2}, {120, 2}, {150, 3}}) {
      const double len = c.first; const size_t parts = c.second;
      Rig g; one(g, 20, len, [&](double t) { return 0.05 * clampf(t, 0, len); }); auto a = g.of("action"); CHECK(a.size() == parts); double sum = 0;
      for (size_t i = 0; i < a.size(); ++i) { sum += a[i].num(v + "distance_m"); CHECK(a[i].num("part") == double(i + 1)); CHECK((a[i].at("final") == "true") == (i + 1 == a.size())); CHECK(a[i].has("end.reason") == (i + 1 == a.size())); }
      NEAR(sum, 0.05 * len, 0.0021);
    }
  });

  test("T-SEG3", [&] {
    Rig g; int p = 0;
    for (int i = -20; i <= 400; ++i) {
      const double t = i * 0.05;
      while (p * 0.05 <= t + 1e-9) { const double u = p * 0.05; if (u < 5) g.permit(u, "A"); else if (u >= 5.1 - 1e-9 && u < 10) g.permit(u, "B"); ++p; }
      if (i == 101) { g.complete(5, "A"); }
      if (i == 201) { g.complete(10, "B"); }
      g.pose(t, t < 5.1 ? 0.05 * clampf(t, 0, 5.1) : 0.255 + 0.1 * clampf(t - 5.1, 0, 4.9)); g.run(t);
    }
    g.run(40); auto a = g.of("action"); CHECK(a.size() == 2); if (a.size() != 2) return;
    CHECK(a[0].at("stop.state") == "overlapped"); NEAR(a[0].num(v + "distance_m"), 0.25, 0.0025); NEAR(a[0].num("channels.0.after_end.distance_m"), 0.005, 0.0026); NEAR(a[1].num(v + "distance_m"), 0.49, 0.0051);
    CHECK(g.of("unlinked_motion").empty());
  });

  test("T-SEG4", [&] {
    for (auto & c : std::vector<std::pair<int, size_t>>{{2000, 1}, {499, 0}, {500, 1}, {501, 1}}) {
      const int ms = c.first; const size_t want = c.second;
      Rig g; for (int i = 0; i <= 9000; ++i) { const double t = i / 1000.0; g.pose(t, 0.1 * clampf(t - 1, 0, ms / 1000.0)); g.run(t); }
      g.run(30); auto u = g.of("unlinked_motion"); std::set<std::string> ids; double d = 0;
      for (auto & j : u) { ids.insert(j.at("unlinked.id")); d += j.num(v + "distance_m"); CHECK(!j.has("permit")); }
      CHECK(ids.size() == want); if (want && !u.empty()) { NEAR(d, 0.1 * ms / 1000, 0.0021); CHECK(u.back().at("final") == "true"); CHECK(u.back().at("end.reason") == "stopped"); CHECK(u[0].at("final") == "false"); }
      CHECK(g.of("action").empty());
    }
  });

  test("T-SEG5", [&] {
    for (auto code : {"ERR_TOKEN_EXPIRED", "ERR_REVOKED_CHAIN", "ERR_TOKEN_MISMATCH", "ERR_SPEED_LIMIT"}) {
      Rig g; for (int i = 0; i < 100; ++i) g.permit(i * 0.05, "A"); g.gate(0.001, "PERMIT", "A"); g.gate(5, "BLOCK", "", "", code, "text"); g.run(20);
      auto a = g.of("action"); CHECK(a.size() == 1); if (a.empty()) continue;
      CHECK(a[0].at("end.reason") == "blocked"); CHECK(a[0].at("end.code") == code); CHECK(a[0].at("end.match") == "state_only");
    }
  });

  test("T-SEG6", [&] {
    { Rig g; for (int i = -20; i <= 300; ++i) { const double t = i * 0.05; if (t >= 0 && t <= 3) g.permit(t, "A"); g.pose(t, 0.05 * clampf(t, 0, 6)); g.run(t); } g.run(20);
      auto a = g.of("action"); CHECK(a.size() == 1); if (!a.empty()) { CHECK(a[0].at("end.reason") == "permit_lost"); NEAR(a[0].num("duration_ms"), 3000, 1); NEAR(a[0].num(v + "distance_m"), 0.15, 0.0025); NEAR(a[0].num("channels.0.after_end.distance_m"), 0.15, 0.0026); } }
    { Rig g; for (int i = 0; i <= 200; ++i) { g.permit(i * 0.05, "A"); g.run(i * 0.05); } CHECK(g.of("action").empty()); g.gate(10.02, "BLOCK", "", "A", "ERR_TOKEN_CONSUMED", "complete:timeout"); g.run(20);
      auto a = g.of("action"); CHECK(a.size() == 1); if (!a.empty()) { CHECK(a[0].at("end.reason") == "completed"); NEAR(a[0].num("duration_ms"), 10020, 1); } }
  });

  test("T-SEG7", [&] {
    Rig g; int p = 0;
    for (int i = -20; i <= 300; ++i) { const double t = i * 0.05; if (i == 101) g.wall_shift_ms = -3600000; while (p * 0.05 <= t + 1e-9 && p * 0.05 < 10) { g.permit(p * 0.05, "A"); ++p; } if (i == 201) g.complete(10, "A"); g.pose(t, 0.05 * clampf(t, 0, 10)); g.run(t); }
    g.run(30); auto a = g.of("action"); CHECK(a.size() == 1); if (a.empty()) return;
    NEAR(a[0].num("duration_ms"), 10000, 0); NEAR(a[0].num(v + "distance_m"), 0.5, 0.0025); NEAR(a[0].num(v + "max_raw_linear_mps"), 0.05, 0.0011); CHECK(a[0].num("channels.0.dropped.reversed") == 1);
  });

  test("T-SEG8", [&] {
    for (auto how : {"complete:timeout", "complete:robot_report"}) {
      Rig g; for (int i = 0; i < 100; ++i) g.permit(i * 0.05, "A"); g.complete(5, "A", how); g.run(20); auto a = g.of("action"); CHECK(a.size() == 1); if (a.empty()) continue;
      CHECK(a[0].at("end.reason") == "completed"); CHECK(a[0].at("end.detail") == how); CHECK(a[0].at("end.state") == "BLOCK"); CHECK(a[0].at("end.code") == "ERR_TOKEN_CONSUMED"); CHECK(a[0].s.find("success") == std::string::npos);
    }
  });

  test("T-SEG9", [&] {
    { Rig g; for (int i = 0; i < 100; ++i) g.permit(i * 0.05, "A"); for (int i = 100; i < 200; ++i) g.permit(i * 0.05, "B"); g.complete(6, "A"); g.complete(10, "B"); g.complete(10.1, "B"); g.run(30);
      auto a = g.of("action"); CHECK(a.size() == 2); if (a.size() == 2) { CHECK(a[0].at("end.reason") == "replaced"); CHECK(a[1].at("end.reason") == "completed"); NEAR(a[1].num("duration_ms"), 5000, 1); } CHECK(g.r->late_end() == 2); }
    { Rig g; for (int i = 0; i < 100; ++i) g.permit(i * 0.05, "A"); g.gate(5, "ESTOP", "", "", "ERR_ESTOP"); g.run(20); auto a = g.of("action"); CHECK(a.size() == 1); if (!a.empty()) { CHECK(a[0].at("end.reason") == "estop"); CHECK(a[0].at("end.match") == "state_only"); } }
    { Rig g; g.gate(5, "ESTOP", "", "", "ERR_ESTOP"); g.run(20); CHECK(g.out.empty()); }
  });

  test("T-SEG10", [&] {
    { Rig g; for (int i = 0; i < 200; ++i) { g.pose(i * 0.05, 0); g.run(i * 0.05); } CHECK(g.out.empty()); }
    { Rig g; for (int i = 0; i < 100; ++i) { g.permit(i * 0.05, "A"); g.gate(i * 0.05, "PERMIT", "A"); } g.gate(5, "BLOCK", "", "", "ERR_RATE"); for (int i = 120; i < 160; ++i) g.permit(i * 0.05, "A"); g.complete(8, "A"); g.run(30);
      auto a = g.of("action"); CHECK(a.size() == 2); if (a.size() == 2) { CHECK(a[0].at("permit.segment") == "1"); CHECK(a[1].at("permit.segment") == "2"); } }
    { Rig g(0); for (int i = 1; i < 100; ++i) g.permit(i * 0.05, "A"); g.complete(5, "A"); g.run(20); auto a = g.of("action"); CHECK(a.size() == 1); if (!a.empty()) CHECK(a[0].at("start_seen") == "false"); }
  });

  test("T-SEG11", [&] {  // messages that arrive out of order: 150 ms is put right, 250 ms is counted
    Rig g; int p = 0;
    for (int i = -20; i <= 250; ++i) {
      const double t = i * 0.05; while (p * 0.05 <= t + 1e-9 && p * 0.05 < 10) { g.permit(p * 0.05, "A"); ++p; } if (i == 201) g.complete(10, "A");
      if (i != 60 && i != 100) g.pose(t, 0.05 * clampf(t, 0, 10));
      g.r->advance(Rig::ns(t));  // real time: the window is open
      if (i == 63) { g.pose(3.0, 0.15); }
      if (i == 105) { g.pose(5.0, 0.25); }
    }
    g.run(30); auto a = g.of("action"); CHECK(a.size() == 1); if (a.empty()) return;
    CHECK(a[0].num("channels.0.dropped.late") == 1); CHECK(a[0].num("channels.0.dropped.reversed") == 0); NEAR(a[0].num(v + "distance_m"), 0.5, 0.0025);
  });

  test("T-SEG12", [&] {
    { Rig g; one(g, 20, 5, [](double t) { const double u = clampf(t - 5, 0, 0.8); return 0.05 * clampf(t, 0, 5) + 0.05 * (u - u * u / 1.6); }); auto a = g.of("action"); CHECK(a.size() == 1); CHECK(g.of("unlinked_motion").empty()); if (!a.empty()) { NEAR(a[0].num("channels.0.after_end.distance_m"), 0.02, 0.0025); CHECK(a[0].at("stop.state") == "stopped"); } }
    Rig g; one(g, 20, 5, [](double t) { return 0.05 * clampf(t, 0, 11); }, nullptr, 10); auto a = g.of("action"); auto u = g.of("unlinked_motion"); CHECK(a.size() == 1); CHECK(!u.empty()); if (a.empty() || u.empty()) return;
    double ud = 0; for (auto & j : u) ud += j.num(v + "distance_m");
    NEAR(a[0].num("channels.0.after_end.distance_m"), 0.25, 0.0026); NEAR(ud, 0.05, 0.0026); NEAR(a[0].num(v + "distance_m") + a[0].num("channels.0.after_end.distance_m") + ud, 0.55, 0.0021);
  });

  test("T-SEG10-stall", [&] {  // the observer itself stood still for 5 s (found in the container run): what began meanwhile has a start nobody saw
    Rig g; auto live = [&](double a, double b, const char * tok) { for (int i = int(std::lround(a * 20)); i < int(std::lround(b * 20)); ++i) { g.permit(i * 0.05, tok); g.r->advance(Rig::ns(i * 0.05)); } };
    live(0, 3, "A"); g.r->advance(Rig::ns(8)); live(8, 9, "B"); live(9, 10, "C"); g.complete(10, "C"); g.run(20);
    auto a = g.of("action"); CHECK(a.size() == 3); if (a.size() != 3) return;
    CHECK(a[0].at("end.reason") == "permit_lost"); CHECK(a[0].at("start_seen") == "true"); CHECK(a[1].at("start_seen") == "false"); CHECK(a[2].at("start_seen") == "true");
  });

  test("T-E2E3", [&] {
    for (auto mode : {"enforce", "observe"}) { Rig g; for (int i = 0; i < 100; ++i) g.permit(i * 0.05, "A"); g.gate(0.01, "PERMIT", "A", "", "OK", "", mode); g.gate(5, "BLOCK", "", "A", "ERR_TOKEN_CONSUMED", "complete:timeout", mode); g.run(20); auto a = g.of("action"); CHECK(a.size() == 1); if (!a.empty()) CHECK(a[0].at("permit.mode") == mode); }
  });

  test("T-FMT-text", [&] {  // text of the gate stays one JSON line and keeps its bytes through a JSON encoder that escapes < > &
    Rig g; for (int i = 0; i < 100; ++i) g.permit(i * 0.05, "A"); g.gate(5, "BLOCK", "", "", "ERR_X", std::string("a\"b\\c\n<&>") + std::string(100, 'x')); g.run(20); auto a = g.of("action"); CHECK(a.size() == 1); if (a.empty()) return;
    CHECK(a[0].s.find('\n') == std::string::npos); CHECK(a[0].s.find('<') == std::string::npos); CHECK(a[0].s.find("a\\\"b\\\\c") != std::string::npos); CHECK(a[0].s.find(std::string(65, 'x')) == std::string::npos);
  });

  // ---- T-AL-R: which sources the observer was connected to (the link check design of 2026-12-22, section 4.1) ----
  // poses at 20 Hz from t0 to t1; the robot is at pos(t)
  auto watch = [&](Rig & g, double t0, double t1, const std::function<double(double)> & pos) {
    for (int i = int(std::lround(t0 * 20)); i <= int(std::lround(t1 * 20)); ++i) { g.pose(i * 0.05, pos(i * 0.05)); g.run(i * 0.05); }
  };
  auto link = [&](Rig & g, double t, Source s, bool on) { g.r->link(Rig::ns(t), g.wall(t), s, 0, on); };
  auto no_link = [](const J & j) { return j.s.find("\"gate_link\"") == std::string::npos && j.s.find("\"link\"") == std::string::npos; };

  test("T-AL-R1", [&] {  // nobody reports links: the record has no such field
    Rig g; one(g, 20, 10, [](double t) { return 0.05 * clampf(t, 0, 10); }, [](double) { return 0.05; });
    auto a = g.of("action"); CHECK(a.size() == 1); for (auto & j : g.out) CHECK(no_link(j));
  });
  test("T-AL-R2", [&] {  // the gate is not connected and the wheels turn: every part says so
    Rig g; link(g, -1, Source::kGate, false); watch(g, -1, 10, [](double t) { return 0.05 * clampf(t, 0, 2); }); g.run(20);
    auto u = g.of("unlinked_motion"); CHECK(u.size() >= 2); CHECK(g.of("action").empty());
    for (auto & j : u) { CHECK(j.at("gate_link") == "not_connected"); CHECK(j.s.find("\"link\"") == std::string::npos); }
    if (!u.empty()) CHECK(u.back().at("final") == "true");
  });
  test("T-AL-R3", [&] {  // the gate has been connected for longer than settle_s and the wheels turn without a permit: as before
    Rig g; link(g, -20, Source::kGate, false); link(g, -10, Source::kGate, true); watch(g, -1, 10, [](double t) { return 0.05 * clampf(t, 0, 2); }); g.run(20);
    auto u = g.of("unlinked_motion"); CHECK(u.size() >= 2); for (auto & j : u) CHECK(no_link(j));
  });
  test("T-AL-R12", [&] {  // motion that begins within settle_s after the gate was first heard: a permit may have ended just before (TB3, 2026-12-22)
    Rig g; link(g, -3, Source::kGate, false); link(g, -0.5, Source::kGate, true); watch(g, -1, 10, [](double t) { return 0.05 * clampf(t, 0, 2); }); g.run(20);
    auto u = g.of("unlinked_motion"); CHECK(u.size() >= 2); if (u.empty()) return;
    CHECK(u[0].at("gate_link") == "partly"); for (auto & j : u) CHECK(j.at("gate_link") != "not_connected");
    Rig h; link(h, -20, Source::kGate, false); link(h, -4.9, Source::kGate, true); watch(h, -1, 10, [](double t) { return 0.05 * clampf(t, 0, 2); }); h.run(20);
    u = h.of("unlinked_motion"); CHECK(!u.empty()); if (!u.empty()) CHECK(u[0].at("gate_link") == "partly");  // 4.9 s before: still inside settle_s (5 s)
    Rig k; link(k, -3, Source::kGate, false); link(k, -0.5, Source::kGate, true); one(k, 20, 4, [](double t) { return 0.05 * clampf(t, 0, 4); });
    auto a = k.of("action"); CHECK(a.size() == 1); if (!a.empty()) CHECK(no_link(a[0]));  // a permit that was heard is not doubted for it
  });
  test("T-AL-R4", [&] {  // the gate's link is gone for half a second of a permit (the permit signal is fed on by the test)
    Rig g; link(g, 2.0, Source::kGate, false); link(g, 2.5, Source::kGate, true); one(g, 20, 4, [](double t) { return 0.05 * clampf(t, 0, 4); });
    auto a = g.of("action"); CHECK(a.size() == 1); if (a.empty()) return;
    CHECK(a[0].at("gate_link") == "partly"); CHECK(!a[0].has("delivered.0.link")); CHECK(!a[0].has("channels.0.link"));
  });
  test("T-AL-R5", [&] {  // the commands' sender was never connected: 0 commands is not "no command"
    Rig g; link(g, -1, Source::kDelivered, false); one(g, 20, 4, [](double t) { return 0.05 * clampf(t, 0, 4); });
    auto a = g.of("action"); CHECK(a.size() == 1); if (a.empty()) return;
    CHECK(a[0].at("delivered.0.link") == "not_connected"); CHECK(a[0].num("delivered.0.count") == 0); CHECK(!a[0].has("gate_link")); CHECK(!a[0].has("channels.0.link"));
  });
  test("T-AL-R6", [&] {  // the channel's sender is lost one second into the permit
    Rig g; link(g, 1.0, Source::kChannel, false); one(g, 20, 4, [](double t) { return 0.05 * clampf(t, 0, 4); }, nullptr, 7, [](double t) { return t < 1.0; });
    auto a = g.of("action"); CHECK(a.size() == 1); if (a.empty()) return;
    CHECK(a[0].at("channels.0.link") == "partly"); CHECK(!a[0].has("gate_link")); CHECK(!a[0].has("delivered.0.link"));
  });
  test("T-AL-R7", [&] {  // a long motion told in parts; the gate's link comes back at 70 s
    Rig g; link(g, -1, Source::kGate, false); link(g, 70, Source::kGate, true); watch(g, -1, 140, [](double t) { return 0.05 * clampf(t, 0, 130); }); g.run(150);
    auto u = g.of("unlinked_motion"); CHECK(u.size() >= 4); int whole = 0, part = 0, none = 0; const double at = double(g.wall(70));
    for (auto & j : u) {
      if (j.num("end_ms") <= at) { CHECK(j.at("gate_link") == "not_connected"); ++whole; }
      else if (j.num("start_ms") < at) { CHECK(j.at("gate_link") == "partly"); ++part; }
      else { CHECK(!j.has("gate_link")); ++none; }
    }
    CHECK(whole >= 2); CHECK(part == 1); CHECK(none >= 1);
  });
  test("T-AL-R8", [&] {  // what was counted for the motion before does not travel into the permit after it
    Rig g; link(g, -1, Source::kGate, false); watch(g, -1, 5, [](double t) { return 0.05 * clampf(t, 0, 2); }); link(g, 5, Source::kGate, true);
    for (int i = 0; i < 80; ++i) { g.permit(6 + i * 0.05, "A"); if (i == 0) g.gate(6, "PERMIT", "A"); g.pose(6 + i * 0.05, 0.1 + 0.05 * i * 0.05); g.run(6 + i * 0.05); }
    g.complete(10, "A"); watch(g, 10.05, 18, [](double) { return 0.1 + 0.05 * 79 * 0.05; }); g.run(30);
    auto a = g.of("action"); CHECK(a.size() == 1); if (!a.empty()) CHECK(no_link(a[0]));
    auto u = g.of("unlinked_motion"); CHECK(!u.empty()); for (auto & j : u) CHECK(j.at("gate_link") == "not_connected");
  });
  test("T-AL-R9", [&] {  // only the two words of the vocabulary are ever written
    Rig g; link(g, -1, Source::kGate, false); link(g, -1, Source::kDelivered, false); link(g, 3, Source::kChannel, false); link(g, 3.5, Source::kChannel, true); link(g, 4, Source::kGate, true);
    watch(g, -1, 12, [](double t) { return 0.05 * clampf(t, 0, 8); }); g.run(30); int n = 0;
    for (auto & j : g.out) for (auto k : {"gate_link", "delivered.0.link", "channels.0.link"}) { auto w = j.at(k); if (!w.empty()) { ++n; CHECK(w == "not_connected" || w == "partly"); } }
    CHECK(n >= 3);
  });
  test("T-AL-R11", [&] {  // the time after the end, while the stop is looked for, belongs to the last part: a link lost there is told
    Rig g; link(g, 4.5, Source::kChannel, false); one(g, 20, 4, [](double t) { return 0.05 * clampf(t, 0, 4.2); }, nullptr, 7, [](double t) { return t < 4.5; });
    auto a = g.of("action"); CHECK(a.size() == 1); if (a.empty()) return;
    CHECK(a[0].at("channels.0.link") == "partly"); CHECK(!a[0].has("gate_link"));
  });
  test("T-AL-R10", [&] {  // moving(): a stop channel measures motion right now
    Rig g; watch(g, -1, 1, [](double t) { return 0.05 * clampf(t, 0, 2); }); CHECK(g.r->moving(Rig::ns(1.0)));
    watch(g, 1.05, 4, [](double t) { return 0.05 * clampf(t, 0, 2); }); CHECK(!g.r->moving(Rig::ns(4.0)));
    Rig h; watch(h, -1, 1, [](double t) { return 0.05 * clampf(t, 0, 2); }); CHECK(h.r->moving(Rig::ns(1.0)));
    h.run(3); CHECK(!h.r->moving(Rig::ns(3.0)));  // the samples stopped while it moved: nobody knows, so it does not hold a rejoin back for ever
  });

  if (Rig::samples) { fclose(Rig::samples); }
  printf("%s: %d checks, %d failures\n", failures ? "FAIL" : "PASS", checks, failures);
  return failures ? 1 : 0;
}
