// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
// 0.2.8 list row 59 (CK8): the gate node reports a re-anchored wall-clock baseline.
//
// The session (libpail_gate) re-anchors its baseline after a quiet period and hands one outcome a
// clock_notice (test_clock_reanchor covers when). This battery holds the node to its side: the three
// ROS parameters reach the session, an outcome that carries a notice is published once on
// /pail/gate_state (BLOCK ERR_CLOCK_DRIFT, the notice as detail: the robot still needs a new token),
// and an outcome without one publishes nothing.
#define PAIL_PEP_GATE_UNDER_TEST 1
#include "../src/pep_gate_node.cpp"

#include "tb7_policy_fixture.hpp"
#include <thread>

struct Preview12Probe {
  static bool run(PepGateNode &node, rclcpp::executors::SingleThreadedExecutor &ex,
                  std::vector<pail_msgs::msg::GateState> &states) {
    auto drain = [&](int ms) {
      const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
      while (std::chrono::steady_clock::now() < until) { ex.spin_some(); std::this_thread::sleep_for(std::chrono::milliseconds(2)); }
    };
    bool all = true;
    const auto &c = node.session_->config();
    const bool params = c.clock_reanchor_quiet_ms == 30000 && c.clock_reanchor_band_ms == 50 && c.clock_reanchor_max_per_hour == 3;
    std::printf("%s CK8a parameters reach the session: quiet=%lld band=%lld max=%d\n", params ? "PASS" : "FAIL",
                static_cast<long long>(c.clock_reanchor_quiet_ms), static_cast<long long>(c.clock_reanchor_band_ms), c.clock_reanchor_max_per_hour);
    all = params && all;
    drain(100); states.clear();
    pail_pep_gate::SessionOutcome quiet;
    node.publish_clock_notice(quiet);
    drain(200);
    const bool none = states.empty();
    std::printf("%s CK8b an outcome without a notice publishes nothing; states=%zu\n", none ? "PASS" : "FAIL", states.size());
    all = none && all;
    pail_pep_gate::SessionOutcome noted;
    noted.clock_notice = "clock=reanchored drift_ms=2000 count=1/3 quiet_ms=30000; the token held before the clock moved is not permitted again";
    node.publish_clock_notice(noted);
    drain(300);
    int hits = 0;
    for (const auto &s : states)
      hits += (s.state == "BLOCK" && s.reason == "ERR_CLOCK_DRIFT" && s.detail.rfind("clock=reanchored", 0) == 0);
    const bool once = hits == 1 && states.size() == 1;
    std::printf("%s CK8c a notice is published once as BLOCK ERR_CLOCK_DRIFT with the notice as detail; hits=%d states=%zu\n",
                once ? "PASS" : "FAIL", hits, states.size());
    return once && all;
  }
};

int main() {
  unsetenv("PAIL_CORE_COMM_CONTRACT");
  setenv("PAIL_PROFILE", "dev", 1);
  setenv("PAIL_SEAL_DEADLINE_MS", "50", 1);
  setenv("PAIL_GRPC_TLS", "off", 1);
  setenv("PAIL_GRPC_INSECURE_ACK", "i-accept-plaintext", 1);
  const char *args[] = {"test_clock_notice_wiring", "--ros-args", "-p", "token_provider_mode:=notoken", "-p", kTb7PolicyFileArg};
  rclcpp::init(sizeof(args) / sizeof(args[0]), args);
  bool ok = false;
  {
    PepGateNode node;
    auto probe = std::make_shared<rclcpp::Node>("clock_notice_probe");
    std::vector<pail_msgs::msg::GateState> states;
    auto sub = probe->create_subscription<pail_msgs::msg::GateState>(
        "/pail/gate_state", 50, [&](const pail_msgs::msg::GateState::SharedPtr m) { states.push_back(*m); });
    rclcpp::executors::SingleThreadedExecutor ex;
    ex.add_node(probe);
    bool matched = false;
    for (int i = 0; i < 2500 && !matched; ++i) {
      ex.spin_some();
      matched = sub->get_publisher_count() >= 1;
      if (!matched) std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    std::printf("%s discovery: the probe matched the gate's state publisher\n", matched ? "PASS" : "FAIL");
    ok = matched && Preview12Probe::run(node, ex, states);
    ex.remove_node(probe);
  }
  rclcpp::shutdown();
  std::printf("%s\n", ok ? "ALL PASS" : "SOME FAILED");
  return ok ? 0 : 1;
}
