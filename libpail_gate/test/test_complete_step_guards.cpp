// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
// 0.2.8 batch 1 review (M3, L1): the robot's "done" is not a completion while the gate's clock is faulted or the
// step's chain is latched fatal. G1 and G3 are the controls: the same report completes the step when the clock is
// sound. Clock interposition as in test_clock_reanchor.cpp (process-local, Linux).
#include <sys/syscall.h>
#include <unistd.h>
#include <time.h>
#include <cerrno>
#include <cstdio>
#include <memory>
#include <string>
#include "pail_gate/gate_session.hpp"
using namespace pail_pep_gate;
namespace {
bool inject = false;
int64_t wall = 1750000000000LL, mono = 1000000;
int failures = 0;
void check(const char *name, bool ok, const std::string &note = "") {
  std::printf("%s %s %s\n", ok ? "PASS" : "FAIL", name, note.c_str());
  if (!ok) ++failures;
}
}
extern "C" int clock_gettime(clockid_t id, timespec *ts) noexcept {
  if (!inject || (id != CLOCK_REALTIME && id != CLOCK_MONOTONIC && id != CLOCK_BOOTTIME))
    return static_cast<int>(syscall(SYS_clock_gettime, id, ts));
  const int64_t n = id == CLOCK_REALTIME ? wall : mono;
  ts->tv_sec = n / 1000; ts->tv_nsec = n % 1000 * 1000000;
  return 0;
}
namespace {
struct Step {
  std::unique_ptr<GateSession> s;
  explicit Step(const std::string &skill = "pick") {
    wall = 1750000000000LL; mono = 1000000; inject = true;
    SessionConfig c; c.skills_file = PAIL_SKILLS_FIXTURE; c.robot_class = "test_class"; c.clock_skew_ms = 500;
    c.clock_reanchor_quiet_ms = 0;  // no re-anchor: these cases are about the fault itself
    SessionPolicy p; p.human_safety_enabled = false;
    s = std::make_unique<GateSession>(c, p, Keyring{});
    auto in = s->PrepareInputs(GatePath::Command, nullptr, 0);
    in.verify_ok = true; in.token_info.chain_id = "g-chain"; in.token_info.token_id = "tok-G";
    in.token_info.consumption_key = "key-G"; in.token_info.max_duration_sec = 10.0; in.token_info.skill = skill;
    in.token_info.not_after_unix_ms = wall + 60000; in.token_info.subgraph_snapshot_hash = std::string(32, 'a');
    GateDecision d; d.state = "PERMIT"; d.reason = "OK"; d.enter_permit = true; d.begin_step = true;
    s->ApplyDecision(d, in);
  }
  SessionOutcome done() { return s->CompleteStep(0, "pick"); }
};
}

int main() {
  {
    Step t;
    const auto o = t.done();
    check("G1 control: a sound clock, the report completes the step", o.fired && !t.s->step_active(), o.decision.detail);
  }
  {
    Step t;
    wall += 2000;  // the wall clock jumps 2 s ahead of the monotonic clock (beyond clock_skew_ms 500)
    const auto o = t.done();
    check("G2 wall clock drifted: the report is not a completion, the step stays",
          !o.fired && t.s->step_active() && o.decision.detail.find("clock") != std::string::npos, o.decision.detail);
    wall -= 2000;  // back within the skew
    const auto o2 = t.done();
    check("G3 control: the clock back within the skew, the same report completes", o2.fired && !t.s->step_active(), o2.decision.detail);
  }
  {
    Step t;
    t.s->OnStepTimer(0);  // the gate has read the monotonic clock once
    mono -= 5000;         // then it goes backwards: the completion itself must see the fault
    const auto o = t.done();
    check("G4 monotonic clock reversed: the report is not a completion", !o.fired && o.decision.detail.find("clock") != std::string::npos,
          o.decision.detail);
  }
  {
    Step t;
    t.s->LatchFatal("g-chain", "tok-G");
    const auto o = t.done();
    check("G5 the step's chain is latched fatal: the report is not a completion", !o.fired && o.decision.detail.find("fatal") != std::string::npos,
          o.decision.detail);
  }
  std::printf("%s\n", failures ? "SOME FAILED" : "ALL PASS");
  return failures ? 1 : 0;
}
