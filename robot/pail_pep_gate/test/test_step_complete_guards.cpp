// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
// 0.2.8 batch 1 review (M2, LM3): guards on the ROS 2 gate's completion input.
// SG1: a step held by a token that names no skill (v4) is not ended by a report: the report would choose the skill.
// SG2: a completion refused for missing evidence stops the held permit; its report is a stop record (stop worker).
// Below: the same harness as test_step_complete_input.cpp.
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
  int stops = 0;
  pail_pep_gate::ReportOutcome ReportStopOutcome(const std::string &, const std::string &, const std::string &, const std::string &reason,
                                                 const std::string &detail, const std::string &, int64_t) override {
    std::lock_guard<std::mutex> l(mu); reports.push_back({"BLOCK", reason, detail, false}); ++stops; return pail_pep_gate::ReportOutcome::Confirmed;
  }
  int stop_count() { std::lock_guard<std::mutex> l(mu); return stops; }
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
  static bool run(PepGateNode &node, rclcpp::executors::SingleThreadedExecutor &, std::vector<pail_msgs::msg::GateState> &) {
    bool all = true;
    {  // SG1: v4 token (no skill): a report naming a robot_report skill does not end the step
      auto *r = fresh(node, "");
      node.on_step_complete(msg("pick", "tok-A"));
      settle();
      all = row("SG1 a step whose token names no skill is not ended by a report", node.session_->step_active() && r->all_done() == 0,
                "active=" + std::to_string(node.session_->step_active()) + " done=" + std::to_string(r->all_done())) && all;
    }
    {  // SG2: refused for missing evidence -> the stop goes to the stop worker
      auto *r = fresh(node, "place", 60000, "box-1");
      node.on_step_complete(msg("place", "tok-A"));
      settle();
      all = row("SG2 the refusal that stops the permit is sent as a stop record", r->stop_count() == 1 && r->refused("ERR_NO_EVIDENCE") == 1,
                "stops=" + std::to_string(r->stop_count()) + " refused=" + std::to_string(r->refused("ERR_NO_EVIDENCE"))) && all;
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
  const char *args[] = {"test_step_complete_guards", "--ros-args", "-p", "token_provider_mode:=notoken", "-p", kTb7PolicyFileArg};
  rclcpp::init(sizeof(args) / sizeof(args[0]), args);
  bool ok = false;
  {
    PepGateNode node;
    auto probe = std::make_shared<rclcpp::Node>("step_complete_guards_probe");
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
