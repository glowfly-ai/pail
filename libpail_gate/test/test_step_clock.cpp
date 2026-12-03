// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
// Session lifecycle regression: wall injection uses the existing C++ input seam;
// elapsed time is real. No host clock changes and no test-only production clock.
#include "pail_gate/gate_session.hpp"
#include <chrono>
#include <cstdio>
#include <thread>
using namespace pail_pep_gate;
namespace {
int failures = 0;
void check(const char *name, bool ok) {
  std::printf("%s %s\n", ok ? "PASS" : "FAIL", name);
  if (!ok) ++failures;
}
struct Rig {
  GateSession s{SessionConfig{}, SessionPolicy{}, Keyring{}};
  int64_t wall = WallNowMs();
  void begin(double duration = .15, int64_t at = 0) {
    auto in = s.PrepareInputs(GatePath::Command, nullptr, at ? at : wall);
    // This battery starts at the verified decision→state seam. Signature/wire
    // acceptance is exercised independently by gate_two_doors (real Ed25519).
    in.verify_ok = true;
    in.token_info.chain_id = "clock-chain";
    in.token_info.token_id = "clock-token";
    in.token_info.consumption_key = "clock-key";
    in.token_info.max_duration_sec = duration;
    in.token_info.not_after_unix_ms = wall + 10000;
    GateDecision d;
    d.state = "PERMIT"; d.reason = "OK";
    d.enter_permit = true; d.begin_step = true;
    s.ApplyDecision(d, in);
  }
};
void wait_ms(int ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }

// A step whose token has its own expiry, apart from the step's duration. The expiry is
// judged on the wall clock handed in; the duration runs on the real elapsed clock, as in Rig.
constexpr int64_t kSkewMs = 500;
struct ExpiryRig {
  GateSession s;
  int64_t wall = WallNowMs();
  int64_t not_after = 0;
  static SessionConfig Config() { SessionConfig c; c.clock_skew_ms = kSkewMs; return c; }
  explicit ExpiryRig(SkillRegistryView skills = SkillRegistryView{})
      : s(Config(), SessionPolicy{}, Keyring{}, std::move(skills)) {}
  void begin(double duration, int64_t ttl_ms) {
    not_after = wall + ttl_ms;
    auto in = s.PrepareInputs(GatePath::Command, nullptr, wall);
    in.verify_ok = true;
    in.token_info.chain_id = "ttl-chain";
    in.token_info.token_id = "ttl-token";
    in.token_info.consumption_key = "ttl-key";
    in.token_info.max_duration_sec = duration;
    in.token_info.not_after_unix_ms = not_after;
    GateDecision d;
    d.state = "PERMIT"; d.reason = "OK";
    d.enter_permit = true; d.begin_step = true;
    s.ApplyDecision(d, in);
  }
  int64_t last_alive() const { return not_after + kSkewMs; }   // strict >: still valid here
  int64_t dead() const { return not_after + kSkewMs + 1; }
};
bool completed(const SessionOutcome &o, const char *detail) {
  return o.fired && o.decision.state == "PERMIT" && o.decision.reason == "OK" &&
         o.decision.report && o.decision.step_complete && o.decision.detail == detail;
}
bool silent(const SessionOutcome &o) {
  return !o.fired && !o.decision.report && !o.decision.step_complete && o.decision.state.empty();
}
SkillRegistryView ReportSkill() {
  SkillRegistryView v;
  v.robot_class = "test_class";
  v.rows = 1;
  v.complete_by_skill["pick"] = "robot_report";
  return v;
}
}
int main() {
  {
    Rig r; r.begin();
    check("forward_wall_does_not_complete_early", !r.s.OnStepTimer(r.wall + 400).fired);
  }
  {
    Rig r; r.begin(); wait_ms(220);
    const auto o = r.s.OnStepTimer(r.wall - 180);
    check("backward_wall_does_not_extend_step", o.fired && !o.permit_active && !o.step_active);
    check("timer_consumes_once", r.s.consumed_contains("clock-key") && !r.s.OnStepTimer(r.wall + 10000).fired);
  }
  {
    Rig r; r.begin(); wait_ms(90); r.begin(.15, r.wall + 90); wait_ms(130);
    check("same_key_does_not_reset_elapsed_deadline", r.s.OnStepTimer(r.wall).fired);
  }
  {
    GateInputs in; in.clock_drift_known=true; in.clock_drift_ms=-625;
    in.limits.clock_skew_ms=500;
    auto d=decide(in);
    check("drift_diagnostic", d.reason=="ERR_CLOCK_DRIFT" &&
          d.detail.find("drift_ms=-625")!=std::string::npos &&
          d.detail.find("limit_ms=500")!=std::string::npos);
  }
  // ---- a step and the expiry of its token ----
  {
    // The duration ends after the token has expired: the elapsed window is not a completion.
    ExpiryRig r; r.begin(.15, 100); wait_ms(220);
    const auto o = r.s.OnStepTimer(r.dead());
    // No completion is reported; the key of the ended step is marked consumed in this session,
    // so the step cannot be permitted again.
    check("expired_token_duration_step_not_completed", silent(o) && r.s.consumed_contains("ttl-key"));
    check("expired_step_ends_without_completion", !o.step_active && silent(r.s.OnStepTimer(r.dead() + 1000)) &&
          r.s.consumed_contains("ttl-key"));
  }
  {
    // The token expires first, the duration ends later: still no completion.
    ExpiryRig r; r.begin(.30, 100);
    const bool early = silent(r.s.OnStepTimer(r.dead()));
    wait_ms(360);
    check("expired_before_deadline_never_completes_later", early && silent(r.s.OnStepTimer(r.dead() + 360)) &&
          r.s.consumed_contains("ttl-key"));
  }
  {
    // Controls: a token that is still valid when the duration ends completes as before.
    ExpiryRig r; r.begin(.15, 100); wait_ms(220);
    check("token_alive_at_skew_boundary_completes", completed(r.s.OnStepTimer(r.last_alive()), "complete:timeout") &&
          r.s.consumed_contains("ttl-key"));
    ExpiryRig t; t.begin(.15, 10000); wait_ms(220);
    check("timely_duration_completion_unchanged", completed(t.s.OnStepTimer(t.wall + 220), "complete:timeout") &&
          t.s.consumed_contains("ttl-key"));
  }
  {
    // A step with no duration of its own is never completed by the timer: it has no deadline but
    // its token's expiry, and an expiry is not a completion.
    ExpiryRig r; r.begin(0.0, 100);
    const auto before = r.s.OnStepTimer(r.not_after - 1);
    const auto at = r.s.OnStepTimer(r.not_after);
    const auto alive = r.s.OnStepTimer(r.last_alive());
    check("no_duration_step_not_completed_at_token_expiry", silent(before) && silent(at) && silent(alive) &&
          alive.step_active && !r.s.consumed_contains("ttl-key"));
    // Once the token has expired the step ends with nothing reported, its key consumed, and the
    // permit left to the recheck, which reports the expiry of the held permit.
    const auto o = r.s.OnStepTimer(r.dead());
    check("no_duration_step_ends_without_completion", silent(o) && !o.step_active && o.permit_active &&
          r.s.consumed_contains("ttl-key") && silent(r.s.OnStepTimer(r.dead() + 5000)));
    const auto rc = r.s.OnRecheck(r.dead());
    check("no_duration_step_expiry_is_reported_by_the_recheck", rc.decision.state == "BLOCK" && rc.decision.reason == "ERR_EXPIRED" &&
          rc.decision.report && rc.decision.detail == "expiry:held_permit_recheck" && rc.report_token_id == "ttl-token");
    // Control: the robot's own report still completes such a step while its token is valid.
    ExpiryRig v(ReportSkill()); v.begin(0.0, 100);
    check("no_duration_step_completes_by_robot_report", completed(v.s.CompleteStep(v.last_alive(), "pick"), "complete:robot_report"));
  }
  {
    // The robot's own "done" after the token expired is not a completion.
    ExpiryRig r(ReportSkill()); r.begin(10.0, 100);
    const auto o = r.s.CompleteStep(r.dead(), "pick");
    check("robot_report_after_token_expiry_ignored", silent(o) && !r.s.consumed_contains("ttl-key") &&
          o.decision.detail.find("complete ignored") != std::string::npos &&
          o.decision.detail.find("expired") != std::string::npos);
    ExpiryRig v(ReportSkill()); v.begin(10.0, 100);
    check("robot_report_while_token_valid_completes", completed(v.s.CompleteStep(v.last_alive(), "pick"), "complete:robot_report") &&
          v.s.consumed_contains("ttl-key"));
  }
  {
    // A recheck that finds the held permit expired asks for one report, naming the permit
    // that was held. (The lookup is not consulted for an expired permit, so without the held
    // ids the report would carry none.)
    ExpiryRig r; r.begin(10.0, 100);
    const auto o = r.s.OnRecheck(r.dead());
    const auto again = r.s.OnRecheck(r.dead() + 200);
    check("recheck_expiry_reports_held_token_once",
          o.decision.state == "BLOCK" && o.decision.reason == "ERR_EXPIRED" && o.decision.report &&
          !o.decision.step_complete && !o.decision.fatal && !o.decision.forward && !o.permit_active &&
          o.decision.detail == "expiry:held_permit_recheck" &&
          o.report_chain_id == "ttl-chain" && o.report_token_id == "ttl-token" &&
          again.decision.state.empty() && !again.decision.report);
  }
  {
    // The order of the gate node and of the ABI tick: the step timer runs first, the recheck
    // after it. The timer ends the expired step without stopping the permit, so that the
    // recheck still finds the held permit and reports its expiry.
    ExpiryRig r; r.begin(10.0, 100);
    const auto t = r.s.OnStepTimer(r.dead());
    const auto o = r.s.OnRecheck(r.dead());
    const auto again = r.s.OnRecheck(r.dead() + 200);
    check("timer_then_recheck_reports_expiry",
          silent(t) && !t.step_active && t.permit_active &&
          o.decision.state == "BLOCK" && o.decision.reason == "ERR_EXPIRED" && o.decision.report &&
          o.decision.detail == "expiry:held_permit_recheck" && !o.permit_active &&
          o.report_chain_id == "ttl-chain" && o.report_token_id == "ttl-token" &&
          again.decision.state.empty() && !again.decision.report);
  }
  std::printf("step_clock failures=%d\n", failures);
  return failures ? 1 : 0;
}
