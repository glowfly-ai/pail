// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
// The real command callback of the gate node at a step deadline.
//
// A step with a duration ends when the duration has elapsed: one completion report (detail
// "complete:timeout"), the token consumed. The node's 50 ms step timer does that. A command that
// arrives after the deadline and before the timer's next turn must find the step ended in that
// ordinary way. It must not be judged as a step-duration violation (ERR_CONSTRAINT with detail
// "step.max_duration_s: ...") and must not be reported to the issuer as one. The recheck callback
// and the C ABI tick service the completion before they judge (GC-TIME-1); these cases hold the
// command callback to the same order.
//
// The gate node is never spun here, so its own timers do not run: every transition in a case is
// made by the callback under test. Grant injection is the existing decision/state seam, not a
// signature test.
#define PAIL_PEP_GATE_UNDER_TEST 1
#include "../src/pep_gate_node.cpp"
#include "tb7_policy_fixture.hpp"
#include <atomic>
#include <mutex>
#include <thread>

namespace {
const char kDurationDetail[] = "step.max_duration_s";  // strict_verify.hpp kGuardrailDuration
bool names_duration(const std::string &detail) { return detail.rfind(kDurationDetail, 0) == 0; }
}  // namespace

struct RecordingProvider : pail_pep_gate::ITokenProvider {
  bool serve_token = true;   // true: the issuer still serves the step's token; false: NO_TOKEN
  int lookup_delay_ms = 0;
  struct Report { std::string decision, reason, detail; bool done; bool stop = false; };
  std::mutex mu;
  std::vector<Report> reports;   // synchronous reports and stop reports, in arrival order
  pail_pep_gate::ActiveTokenView GetActiveToken(const std::string &) override {
    if (lookup_delay_ms > 0) std::this_thread::sleep_for(std::chrono::milliseconds(lookup_delay_ms));
    pail_pep_gate::ActiveTokenView v;
    if (!serve_token) { v.ok = false; v.status = "NO_TOKEN"; return v; }
    v.ok = true; v.status = "OK"; v.token_id = "boundary-token"; v.chain_id = "boundary-chain";
    v.current_subgraph_hash = std::string(32, 'a');
    return v;
  }
  bool ReportDecision(const std::string &, const std::string &, const std::string &, const std::string &decision,
                      const std::string &reason, bool done, bool, const std::string &detail) override {
    std::lock_guard<std::mutex> lock(mu); reports.push_back({decision, reason, detail, done}); return true;
  }
  bool ReportStop(const std::string &, const std::string &, const std::string &, const std::string &reason,
                  const std::string &detail, const std::string &, int64_t) override {
    std::lock_guard<std::mutex> lock(mu); reports.push_back({"BLOCK", reason, detail, false, true}); return true;
  }
  std::string Attest(const std::string &, const std::string &, const std::string &, const std::string &) override { return "OK"; }
  int completions() {
    std::lock_guard<std::mutex> lock(mu); int n = 0;
    for (const auto &r : reports) n += (r.done && r.decision == "PERMIT" && r.reason == "OK" && r.detail == "complete:timeout");
    return n;
  }
  int done_reports() { std::lock_guard<std::mutex> lock(mu); int n = 0; for (const auto &r : reports) n += r.done; return n; }
  int duration_violations() {
    std::lock_guard<std::mutex> lock(mu); int n = 0;
    for (const auto &r : reports) n += names_duration(r.detail);
    return n;
  }
  // reports that name a reason: stop reports (through the stop worker) and synchronous ones, counted apart
  int stops_of(const std::string &reason) {
    std::lock_guard<std::mutex> lock(mu); int n = 0;
    for (const auto &r : reports) n += (r.stop && r.reason == reason);
    return n;
  }
  int sync_of(const std::string &reason) {
    std::lock_guard<std::mutex> lock(mu); int n = 0;
    for (const auto &r : reports) n += (!r.stop && !r.done && r.reason == reason);
    return n;
  }
  std::string dump() {
    std::lock_guard<std::mutex> lock(mu); std::string s;
    for (const auto &r : reports) s += "[" + r.decision + "/" + r.reason + "/" + r.detail + (r.done ? "/done" : "") + (r.stop ? "/stop" : "") + "]";
    return s;
  }
};

// The node's test seam is the friend declaration it already has.
struct Preview12Probe {
  static RecordingProvider *fresh(PepGateNode &node, double duration, bool serve_token, int lookup_delay_ms, int64_t clock_skew_ms = 500) {
    using namespace pail_pep_gate;
    SessionConfig c; SessionPolicy p; p.human_safety_enabled = false;
    c.clock_skew_ms = clock_skew_ms;   // a negative tolerance is a clock fault for the step timer and for decide() alike
    node.stop_worker_.reset();   // both workers are bound to the provider they were built with
    node.fatal_worker_.reset();
    node.step_worker_.reset();   // 0.2.7: the step report worker too
    node.session_ = std::make_unique<GateSession>(c, p, Keyring{});
    auto provider = std::make_unique<RecordingProvider>(); auto *observed = provider.get();
    observed->serve_token = serve_token; observed->lookup_delay_ms = lookup_delay_ms;
    node.token_provider_ = std::move(provider);
    node.stop_worker_ = std::make_unique<StopReportWorker>(*node.token_provider_, StopReportWorker::Hooks{});
    node.fatal_worker_ = std::make_unique<FatalReportWorker>(*node.token_provider_, FatalReportWorker::Hooks{});
    node.step_worker_ = std::make_unique<StepReportWorker>(*node.token_provider_, StepReportWorker::Hooks{});
    auto in = node.session_->PrepareInputs(GatePath::Command, nullptr, WallNowMs());
    in.verify_ok = true; in.token_info.chain_id = "boundary-chain"; in.token_info.token_id = "boundary-token";
    in.token_info.consumption_key = "boundary-key"; in.token_info.max_duration_sec = duration;
    in.token_info.not_after_unix_ms = WallNowMs() + 60000; in.token_info.subgraph_snapshot_hash = std::string(32, 'a');
    GateDecision d; d.state = "PERMIT"; d.reason = "OK"; d.enter_permit = true; d.begin_step = true;
    node.session_->ApplyDecision(d, in);
    return observed;
  }
  static void settle() { std::this_thread::sleep_for(std::chrono::milliseconds(150)); }  // a stop or step report leaves through its worker
  static bool ended_once(PepGateNode &node, RecordingProvider *p, const char *name) {
    const bool ok = p->completions() == 1 && p->done_reports() == 1 && p->duration_violations() == 0 &&
                    !node.session_->step_active() && node.session_->consumed_contains("boundary-key");
    std::printf("%s %s; completions=%d duration_violations=%d step_active=%d reports=%s\n", ok ? "PASS" : "FAIL", name,
                p->completions(), p->duration_violations(), node.session_->step_active(), p->dump().c_str());
    return ok;
  }
  static bool run(PepGateNode &node, rclcpp::executors::SingleThreadedExecutor &probe_ex,
                  std::vector<pail_msgs::msg::GateState> &states, std::atomic<int> &forwarded) {
    auto drain = [&](int ms) {
      const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
      while (std::chrono::steady_clock::now() < until) { probe_ex.spin_some(); std::this_thread::sleep_for(std::chrono::milliseconds(2)); }
    };
    auto msg = std::make_shared<geometry_msgs::msg::Twist>(); msg->linear.x = 0.05;
    bool all = true;
    drain(100); states.clear(); forwarded = 0;   // what the node published while it started is not the subject
    {
      // T1: the issuer still serves the step's token; the command comes 90 ms after a 60 ms step began.
      auto *p = fresh(node, 0.06, true, 0);
      std::this_thread::sleep_for(std::chrono::milliseconds(90));
      node.on_cmd_vel(msg);
      settle();
      all = ended_once(node, p, "T1 command after the deadline, issuer serves the token: the step ends once, no duration violation") && all;
    }
    {
      // T2: the same with a NO_TOKEN answer (a refusal of the held permit would leave as a stop record).
      auto *p = fresh(node, 0.06, false, 0);
      std::this_thread::sleep_for(std::chrono::milliseconds(90));
      node.on_cmd_vel(msg);
      settle();
      all = ended_once(node, p, "T2 command after the deadline, issuer answers NO_TOKEN: the step ends once, no duration violation") && all;
    }
    {
      // T3: the deadline passes during the command's own token lookup (80 ms) of a 60 ms step.
      auto *p = fresh(node, 0.06, true, 80);
      node.on_cmd_vel(msg);
      settle();
      all = ended_once(node, p, "T3 lookup crossing the deadline: the step ends once, no duration violation") && all;
    }
    drain(300);
    {
      // T5: what T1-T3 published on /pail/gate_state.
      int violations = 0, completed = 0;
      for (const auto &s : states) {
        violations += names_duration(s.detail);
        completed += (s.state == "BLOCK" && s.reason == "ERR_TOKEN_CONSUMED" && s.detail == "complete:timeout" &&
                      s.completed_token_id == "boundary-token");
      }
      const bool ok = violations == 0 && completed == 3;
      std::printf("%s T5 gate state topic: no duration violation, three completions; states=%zu violations=%d completed=%d\n",
                  ok ? "PASS" : "FAIL", states.size(), violations, completed);
      all = ok && all;
    }
    {
      // T6: nothing was forwarded under the ended step.
      const bool ok = forwarded.load() == 0;
      std::printf("%s T6 nothing forwarded to /safe_cmd_vel in T1-T3; forwarded=%d\n", ok ? "PASS" : "FAIL", forwarded.load());
      all = ok && all;
    }
    {
      // T4 (control): before the deadline a command does not end the step.
      auto *p = fresh(node, 10.0, true, 0);
      node.on_cmd_vel(msg);
      node.on_cmd_vel(msg);
      settle();
      const bool ok = p->done_reports() == 0 && p->duration_violations() == 0 && node.session_->step_active() &&
                      !node.session_->consumed_contains("boundary-key");
      std::printf("%s T4 command before the deadline: no completion, step still active; done=%d step_active=%d reports=%s\n",
                  ok ? "PASS" : "FAIL", p->done_reports(), node.session_->step_active(), p->dump().c_str());
      all = ok && all;
    }
    {
      // T7 (review finding 1): a clock fault while a permit is held and a step is active. The stop of the held permit
      // is reported once (ADAPTER_CONTRACT: the stop record is produced once; gate_core.cpp decide(): "the decision
      // that stops a held permit for this reason says so once ... With no permit held the same refusal repeats on
      // every call and is not reported"). Commands arrive at their own rate with the step timer and the recheck in
      // between, as on a running gate: whichever sees the fault first reports it, nobody reports it again.
      auto *p = fresh(node, 10.0, true, 0, -1);
      for (int i = 0; i < 10; ++i) {
        node.on_cmd_vel(msg);
        node.on_step_timer();
        node.on_permit_recheck();
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
      }
      settle();
      const int stops = p->stops_of("ERR_CLOCK_DRIFT"), sync = p->sync_of("ERR_CLOCK_DRIFT");
      const bool ok = stops == 1 && sync == 0 && p->done_reports() == 0 && !node.session_->permit_active();
      std::printf("%s T7 clock fault with a held permit, commands with timer and recheck in between: one stop report, no other; stops=%d sync=%d done=%d permit_active=%d reports=%s\n",
                  ok ? "PASS" : "FAIL", stops, sync, p->done_reports(), node.session_->permit_active(), p->dump().c_str());
      all = ok && all;
    }
    {
      // T8 (review finding 1, the single call): the first command alone sees the fault. One report, not two.
      auto *p = fresh(node, 10.0, true, 0, -1);
      node.on_cmd_vel(msg);
      settle();
      const int stops = p->stops_of("ERR_CLOCK_DRIFT"), sync = p->sync_of("ERR_CLOCK_DRIFT");
      const bool ok = stops + sync == 1 && !node.session_->permit_active();
      std::printf("%s T8 clock fault, one command: exactly one report of the stop; stops=%d sync=%d reports=%s\n",
                  ok ? "PASS" : "FAIL", stops, sync, p->dump().c_str());
      all = ok && all;
    }
    return all;
  }
};

int main() {
  // One communication contract (0.2.0-preview.40): no selecting setting; this fixture injects a recording provider.
  unsetenv("PAIL_CORE_COMM_CONTRACT");
  setenv("PAIL_PROFILE", "dev", 1);
  setenv("PAIL_SEAL_DEADLINE_MS", "50", 1);
  setenv("PAIL_GRPC_TLS", "off", 1);
  setenv("PAIL_GRPC_INSECURE_ACK", "i-accept-plaintext", 1);
  const char *args[] = {"test_command_step_boundary", "--ros-args", "-p", "token_provider_mode:=notoken", "-p", kTb7PolicyFileArg};
  rclcpp::init(sizeof(args) / sizeof(args[0]), args);
  bool ok = false;
  {
    PepGateNode node;
    auto probe = std::make_shared<rclcpp::Node>("command_step_boundary_probe");
    std::vector<pail_msgs::msg::GateState> states;
    std::atomic<int> forwarded{0};
    auto state_sub = probe->create_subscription<pail_msgs::msg::GateState>(
        "/pail/gate_state", 50, [&](const pail_msgs::msg::GateState::SharedPtr m) { states.push_back(*m); });
    auto safe_sub = probe->create_subscription<geometry_msgs::msg::Twist>(
        "/safe_cmd_vel", rclcpp::QoS(10), [&](const geometry_msgs::msg::Twist::SharedPtr) { forwarded.fetch_add(1); });
    rclcpp::executors::SingleThreadedExecutor probe_ex;
    probe_ex.add_node(probe);
    bool matched = false;
    for (int i = 0; i < 2500 && !matched; ++i) {
      probe_ex.spin_some();
      matched = state_sub->get_publisher_count() >= 1 && safe_sub->get_publisher_count() >= 1;
      if (!matched) std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    std::printf("%s discovery: the probe matched the gate's publishers\n", matched ? "PASS" : "FAIL");
    ok = matched && Preview12Probe::run(node, probe_ex, states, forwarded);
    probe_ex.remove_node(probe);
  }
  rclcpp::shutdown();
  return ok ? 0 : 1;
}
