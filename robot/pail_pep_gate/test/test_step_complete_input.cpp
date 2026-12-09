// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
// 0.2.8 list row 58 (SC1..SC4): the ROS 2 gate's input for the robot's own "done".
//
// The skill registry's complete.signal says what ends a step (duration / robot_report /
// robot_report+evidence; GateSession::CompleteStep). Until 0.2.8 only the C ABI could deliver the robot's
// report; the ROS 2 gate completed steps by duration only. The gate now takes pail_msgs/StepComplete on
// /pail/step_complete. The message must name the token of the active step (a late "done" of an earlier step
// of the same skill must not end the next one) and the skill of that step's token.
//
// The callback is called directly (the node is not spun); the step is entered through the existing
// decision seam with the test registry (libpail_gate/test/fixtures/skills_test.yaml).
#define PAIL_PEP_GATE_UNDER_TEST 1
#include "../src/pep_gate_node.cpp"

#include "tb7_policy_fixture.hpp"
#include <mutex>
#include <thread>

struct Recorder : pail_pep_gate::ITokenProvider {
  struct Report { std::string decision, reason, detail; bool done; };
  std::mutex mu;
  std::vector<Report> reports;
  pail_pep_gate::ActiveTokenView GetActiveToken(const std::string &) override { return {}; }
  bool ReportDecision(const std::string &, const std::string &, const std::string &, const std::string &decision,
                      const std::string &reason, bool done, bool, const std::string &detail) override {
    std::lock_guard<std::mutex> l(mu); reports.push_back({decision, reason, detail, done}); return true;
  }
  pail_pep_gate::ReportOutcome ReportStepCompleteOutcome(const std::string &r, const std::string &c, const std::string &t,
                                                         const std::string &detail, const std::string &) override {
    ReportDecision(r, c, t, "PERMIT", "OK", true, false, detail);
    return pail_pep_gate::ReportOutcome::Confirmed;
  }
  std::string Attest(const std::string &, const std::string &, const std::string &, const std::string &) override { return "OK"; }
  int done(const std::string &detail) { std::lock_guard<std::mutex> l(mu); int n = 0; for (auto &r : reports) n += r.done && r.detail == detail; return n; }
  int all_done() { std::lock_guard<std::mutex> l(mu); int n = 0; for (auto &r : reports) n += r.done; return n; }
  int refused(const std::string &reason) { std::lock_guard<std::mutex> l(mu); int n = 0; for (auto &r : reports) n += !r.done && r.reason == reason; return n; }
};

struct Preview12Probe {
  static std::string skills_fixture() {
    std::string p = PAIL_TB7_POLICY_FIXTURE;
    return p.substr(0, p.rfind('/') + 1) + "skills_test.yaml";
  }
  static Recorder *fresh(PepGateNode &node, const std::string &skill, int64_t ttl_ms = 60000, const std::string &target = "") {
    using namespace pail_pep_gate;
    SessionConfig c; c.skills_file = skills_fixture(); c.robot_class = "test_class";
    SessionPolicy p; p.human_safety_enabled = false;
    node.stop_worker_.reset(); node.fatal_worker_.reset(); node.step_worker_.reset();
    node.session_ = std::make_unique<GateSession>(c, p, Keyring{});
    auto provider = std::make_unique<Recorder>(); auto *rec = provider.get();
    node.token_provider_ = std::move(provider);
    node.stop_worker_ = std::make_unique<StopReportWorker>(*node.token_provider_, StopReportWorker::Hooks{});
    node.fatal_worker_ = std::make_unique<FatalReportWorker>(*node.token_provider_, FatalReportWorker::Hooks{});
    node.step_worker_ = std::make_unique<StepReportWorker>(*node.token_provider_, StepReportWorker::Hooks{});
    auto in = node.session_->PrepareInputs(GatePath::Command, nullptr, WallNowMs());
    in.verify_ok = true; in.token_info.chain_id = "sc-chain"; in.token_info.token_id = "tok-A";
    in.token_info.consumption_key = "key-A"; in.token_info.max_duration_sec = 10.0; in.token_info.skill = skill;
    in.token_info.target_object_id = target;
    in.token_info.not_after_unix_ms = WallNowMs() + ttl_ms; in.token_info.subgraph_snapshot_hash = std::string(32, 'a');
    GateDecision d; d.state = "PERMIT"; d.reason = "OK"; d.enter_permit = true; d.begin_step = true;
    node.session_->ApplyDecision(d, in);
    return rec;
  }
  static pail_msgs::msg::StepComplete::SharedPtr msg(const std::string &skill, const std::string &token) {
    auto m = std::make_shared<pail_msgs::msg::StepComplete>(); m->skill = skill; m->token_id = token; return m;
  }
  static void settle() { std::this_thread::sleep_for(std::chrono::milliseconds(150)); }
  static bool row(const char *name, bool ok, const std::string &note) {
    std::printf("%s %s; %s\n", ok ? "PASS" : "FAIL", name, note.c_str()); return ok;
  }
  static bool run(PepGateNode &node, rclcpp::executors::SingleThreadedExecutor &ex, std::vector<pail_msgs::msg::GateState> &states) {
    auto drain = [&](int ms) {
      const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
      while (std::chrono::steady_clock::now() < until) { ex.spin_some(); std::this_thread::sleep_for(std::chrono::milliseconds(2)); }
    };
    bool all = true;
    drain(100);
    {  // SC1: the robot's report ends a robot_report step once
      states.clear();
      auto *r = fresh(node, "pick");
      node.on_step_complete(msg("pick", "tok-A"));
      settle(); drain(200);
      int published = 0;
      for (auto &s : states) published += s.state == "BLOCK" && s.reason == "ERR_TOKEN_CONSUMED" && s.detail == "complete:robot_report";
      all = row("SC1 robot_report step ended by the report", !node.session_->step_active() && node.session_->consumed_contains("key-A") &&
                r->done("complete:robot_report") == 1 && published == 1,
                "done=" + std::to_string(r->all_done()) + " published=" + std::to_string(published)) && all;
      node.on_step_complete(msg("pick", "tok-A"));
      settle();
      all = row("SC1 a second report of the same step does nothing", r->all_done() == 1, "done=" + std::to_string(r->all_done())) && all;
    }
    {  // SC2: no token, another token, or another skill than the step's token: ignored
      auto *r = fresh(node, "pick");
      node.on_step_complete(msg("pick", ""));
      node.on_step_complete(msg("pick", "tok-B"));
      node.on_step_complete(msg("place", "tok-A"));
      settle();
      all = row("SC2 missing or foreign token, or another skill, is ignored", node.session_->step_active() && r->all_done() == 0,
                "done=" + std::to_string(r->all_done())) && all;
    }
    {  // SC3: a duration skill and an expired token are not ended by a report
      auto *r = fresh(node, "twist");
      node.on_step_complete(msg("twist", "tok-A"));
      settle();
      const int done1 = r->all_done();  // r is freed by the next fresh()
      bool ok = node.session_->step_active() && done1 == 0;
      auto *r2 = fresh(node, "pick", 50);
      std::this_thread::sleep_for(std::chrono::milliseconds(700));  // past the token and its clock allowance
      node.on_step_complete(msg("pick", "tok-A"));
      settle();
      ok = ok && r2->all_done() == 0;
      all = row("SC3 duration skill and expired token are not ended by a report", ok, "done=" + std::to_string(done1 + r2->all_done())) && all;
    }
    {  // SC4: robot_report+evidence: refused without evidence (reported, step kept), ended with the right evidence
      auto *r = fresh(node, "place", 60000, "box-1");
      node.on_step_complete(msg("place", "tok-A"));
      settle();
      const bool refused = node.session_->step_active() && r->refused("ERR_NO_EVIDENCE") == 1 && r->all_done() == 0;
      auto e = std::make_shared<pail_msgs::msg::Evidence>(); e->object_id = "box-1"; e->confidence = 0.99f; e->source = "VISION";
      node.on_evidence(e);
      node.on_step_complete(msg("place", "tok-A"));
      settle();
      const bool ended = !node.session_->step_active() && r->done("complete:robot_report+evidence") == 1;
      all = row("SC4 evidence step refused without evidence, ended with it", refused && ended,
                "refused=" + std::to_string(r->refused("ERR_NO_EVIDENCE")) + " done=" + std::to_string(r->all_done())) && all;
    }
    return all;
  }
};

int main() {
  unsetenv("PAIL_CORE_COMM_CONTRACT");
  setenv("PAIL_PROFILE", "dev", 1);
  setenv("PAIL_SEAL_DEADLINE_MS", "50", 1);
  setenv("PAIL_GRPC_TLS", "off", 1);
  setenv("PAIL_GRPC_INSECURE_ACK", "i-accept-plaintext", 1);
  const char *args[] = {"test_step_complete_input", "--ros-args", "-p", "token_provider_mode:=notoken", "-p", kTb7PolicyFileArg};
  rclcpp::init(sizeof(args) / sizeof(args[0]), args);
  bool ok = false;
  {
    PepGateNode node;
    auto probe = std::make_shared<rclcpp::Node>("step_complete_probe");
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
    std::printf("%s discovery\n", matched ? "PASS" : "FAIL");
    ok = matched && Preview12Probe::run(node, ex, states);
    ex.remove_node(probe);
  }
  rclcpp::shutdown();
  std::printf("%s\n", ok ? "ALL PASS" : "SOME FAILED");
  return ok ? 0 : 1;
}
