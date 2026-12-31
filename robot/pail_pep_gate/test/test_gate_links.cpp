// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// 0.2.11 (start-up and link robustness test LLD v1: T-LG-G1..G6, T-GT-1..6). Two things the gate node does about its links:
//
//  1. Link guard. With SROS 2 a handshake that did not finish is never tried again by the middleware, so a gate
//     that does not see the bridge (or the evidence or safety feed) stays that way. The gate leaves to be started
//     again: 90 s after its start while the links were never complete in this boot, 45 s once they were, at most
//     three times, never during a live permit, never when the count cannot be stored (LG-R1..R6, R8, R9).
//  2. Unheard output. A command that would be forwarded to a topic nobody subscribes is not judged: BLOCK
//     ERR_OUTPUT_UNHEARD, no lookup, no step (GT-R1). A held permit whose output loses its listener is stopped
//     with a stop record of that reason; the step's window then ends by the rule every refusal follows (GT-R2 as
//     revised 2026-12-23: the stop record comes first, complete:timeout after it).
//
// The links are real: this process makes and removes subscriptions and publishers and waits until the gate's own
// counts follow. Time is handed to the guard (LinkProbe::link_tick); expected seconds come from the rule, not from
// a run. The real 1 s timer and the exit code are measured by test/link_guard_exit.py with the built program.
//
// Seen on a TurtleBot3 before this existed (2026-12-23): gate and bridge unconnected after a gate restart, a plan
// accepted, "step complete: token consumed" logged, the wheels still (research/gate-delay/b3-drivecheck.json).

#define PAIL_PEP_GATE_UNDER_TEST 1
#include "../src/pep_gate_node.cpp"

#include "link_door.hpp"
#include "tb7_policy_fixture.hpp"

#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>
#include <thread>

namespace {

int g_failures = 0;

#define ROW(case_name, cond, detail)                                        \
  do {                                                                      \
    if (cond) {                                                             \
      std::printf("PASS: %s — %s\n", case_name, detail);                    \
    } else {                                                                \
      std::printf("FAIL: %s — %s\n", case_name, detail);                    \
      ++g_failures;                                                         \
    }                                                                       \
  } while (0)

template <typename Pred>
bool wait_until(int timeout_ms, Pred pred) {
  const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (std::chrono::steady_clock::now() < until) {
    if (pred()) return true;
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  return pred();
}

std::string slurp(const std::string &p) {
  std::ifstream f(p);
  return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

std::string boot_id() {
  std::ifstream f("/proc/sys/kernel/random/boot_id");
  std::string id;
  f >> id;
  return id;
}

std::string state_path(const char *phase) {
  return "/tmp/pail-test-gate-links-" + std::to_string(getpid()) + "-" + phase + ".state";
}

// The other programs of a robot, as far as the gate's link guard sees them.
struct Peers {
  rclcpp::Node::SharedPtr node;
  rclcpp::Subscription<geometry_msgs::msg::Twist>::SharedPtr bridge;      // hears /safe_cmd_vel
  rclcpp::Publisher<pail_msgs::msg::Evidence>::SharedPtr evidence;        // feeds /pail/evidence
  rclcpp::Publisher<pail_msgs::msg::SafetyState>::SharedPtr safety;       // feeds /pail/safety_state
  explicit Peers(const char *name) : node(std::make_shared<rclcpp::Node>(name)) {}
  void add_bridge() {
    bridge = node->create_subscription<geometry_msgs::msg::Twist>(
        "/safe_cmd_vel", rclcpp::QoS(10), [](const geometry_msgs::msg::Twist::SharedPtr) {});
  }
  void add_evidence() { evidence = node->create_publisher<pail_msgs::msg::Evidence>("/pail/evidence", 10); }
  void add_safety() { safety = node->create_publisher<pail_msgs::msg::SafetyState>("/pail/safety_state", 10); }
  // to-do row 129 (phase I): a planner that publishes commands, and a listener of the permit signal
  rclcpp::Publisher<geometry_msgs::msg::Twist>::SharedPtr planner;
  rclcpp::Subscription<pail_msgs::msg::Permit>::SharedPtr permit;
  void add_planner() { planner = node->create_publisher<geometry_msgs::msg::Twist>("/cmd_vel", 10); }
  void add_permit_listener() {
    permit = node->create_subscription<pail_msgs::msg::Permit>(
        "/pail/permit", rclcpp::QoS(rclcpp::KeepLast(1)).best_effort(), [](const pail_msgs::msg::Permit::SharedPtr) {});
  }
};

void init(const std::string &policy_arg);
// to-do row 129: the same start with the policy that says gate_mode: observe (the tap arrangement: no bridge by design)
void init_observe() { init(kTb7PolicyObserveFileArg); }

void init(const std::string &policy_arg) {
  static std::string keep;  // argv must outlive init
  keep = policy_arg;
  const char *args[] = {"test_gate_links", "--ros-args", "-p", "token_provider_mode:=notoken",
                        "-p", "robot_id:=links-robot", "-p", keep.c_str()};
  rclcpp::init(static_cast<int>(sizeof(args) / sizeof(args[0])), args);
}

void guard_env(const char *phase, const char *on = nullptr, const char *require = nullptr, const char *state = nullptr) {
  if (on) setenv("PAIL_LINK_GUARD", on, 1); else unsetenv("PAIL_LINK_GUARD");
  if (require) setenv("PAIL_LINK_GUARD_REQUIRE", require, 1); else unsetenv("PAIL_LINK_GUARD_REQUIRE");
  setenv("PAIL_LINK_GUARD_STATE", state ? state : state_path(phase).c_str(), 1);
  unsetenv("RUNTIME_DIRECTORY");
}

// Calls the guard once a second of guard time from `from` to `to`; true if the gate asked to be started again.
bool ticks(PepGateNode &gate, int from, int to) {
  for (int t = from; t <= to; ++t) LinkProbe::link_tick(gate, t);
  return LinkProbe::relink_requested(gate);
}

bool settle(LinkProvider *p, size_t want) {
  for (int i = 0; i < 200 && p->n() < want; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
  std::this_thread::sleep_for(std::chrono::milliseconds(40));  // nothing more may arrive
  return p->n() == want;
}

}  // namespace

int main() {
  setvbuf(stdout, nullptr, _IONBF, 0);  // a row that was printed must not be lost with the process
  unsetenv("PAIL_CORE_COMM_CONTRACT");
  setenv("PAIL_PROFILE", "dev", 1);
  setenv("PAIL_SEAL_DEADLINE_MS", "50", 1);
  setenv("PAIL_GRPC_TLS", "off", 1);
  setenv("PAIL_GRPC_INSECURE_ACK", "i-accept-plaintext", 1);
  const std::string boot = boot_id();
  ROW("Fixture", !boot.empty(), "this machine names its boot (the stored count is bound to it)");

  // =====================================================================================================
  // Phase A — T-LG-G1: complete links, then the evidence feed goes away
  // =====================================================================================================
  {
    const std::string sp = state_path("A");
    std::remove(sp.c_str());
    guard_env("A");
    init(kTb7PolicyFileArg);
    {
      PepGateNode gate;
      Peers peers("links_peers_a");
      peers.add_bridge(); peers.add_evidence(); peers.add_safety();
      ROW("Discovery", wait_until(5000, [&] {
            return LinkProbe::safe_subscribers(gate) >= 1 && LinkProbe::evidence_publishers(gate) >= 1 &&
                   LinkProbe::safety_publishers(gate) >= 1; }),
          "the gate sees a bridge, an evidence feed and a safety feed");
      // PAIL-CASE: LinksCompleteNoRestart
      const bool r1 = ticks(gate, 0, 100);
      auto st = LinkProbe::status(gate);
      ROW("LinksCompleteNoRestart",
          !r1 && st["link_guard_state"] == "ok" && st["link_guard_attempts"] == "0" && st["link_guard_missing"].empty(),
          "100 s with every needed link: no restart asked, state ok");
      // PAIL-CASE: CompleteLinksAreRemembered
      ROW("CompleteLinksAreRemembered", slurp(sp) == "v1 " + boot + " 0 1\n",
          "after 10 s of complete links the stored state says so (count 0, seen 1)");

      peers.evidence.reset();
      ROW("Discovery", wait_until(5000, [&] { return LinkProbe::evidence_publishers(gate) == 0; }),
          "the gate sees the evidence feed gone");
      // PAIL-CASE: KnownLinkLostWaits45s
      // The first tick that sees the loss is 101; the links were complete before, so the wait is 45 s: 146.
      const bool r2 = ticks(gate, 101, 145);
      st = LinkProbe::status(gate);
      ROW("KnownLinkLostWaits45s",
          !r2 && st["link_guard_state"] == "waiting" && st["link_guard_missing"] == "evidence",
          "44 s after the loss: still waiting, and it names what is missing");
      // PAIL-CASE: MissingEvidenceAsksRestart
      const bool r3 = ticks(gate, 146, 146);
      ROW("MissingEvidenceAsksRestart", r3 && slurp(sp) == "v1 " + boot + " 1 1\n",
          "45 s after the loss the gate asks to be started again and has stored attempt 1 first");
      // PAIL-CASE: RestartRequestEndsTheNode
      ROW("RestartRequestEndsTheNode", !rclcpp::ok(), "asking to be started again shuts the ROS context down (main returns 75)");
    }
    rclcpp::shutdown();
  }

  // =====================================================================================================
  // Phase B — T-LG-G4 and the count across restarts: nobody else is there, four starts in one boot
  // =====================================================================================================
  {
    const std::string sp = state_path("B");
    std::remove(sp.c_str());
    const struct { int quiet_until, leave_at; const char *file_after; const char *name; } starts[] = {
        {89, 90, " 1 0\n", "BootWaitIs90s"},        // PAIL-CASE: BootWaitIs90s
        {89, 90, " 2 0\n", "SecondStartWaits90s"},  // PAIL-CASE: SecondStartWaits90s
        {179, 180, " 3 0\n", "ThirdStartWaits180s"},  // PAIL-CASE: ThirdStartWaits180s
    };
    for (const auto &s : starts) {
      guard_env("B");
      init(kTb7PolicyFileArg);
      {
        PepGateNode gate;
        const bool early = ticks(gate, 0, s.quiet_until);
        auto st = LinkProbe::status(gate);
        const bool waiting = st["link_guard_state"] == "waiting" && st["link_guard_missing"] == "bridge,evidence,safety";
        const bool left = ticks(gate, s.leave_at, s.leave_at);
        ROW(s.name, !early && waiting && left && slurp(sp) == "v1 " + boot + s.file_after && !rclcpp::ok(),
            "alone: nothing before the wait is over, then a restart is asked and counted in the stored state");
      }
      rclcpp::shutdown();
    }
    // PAIL-CASE: FourthStartStays
    guard_env("B");
    init(kTb7PolicyFileArg);
    {
      PepGateNode gate;
      // PAIL-CASE: LastTryWaitsBeforeStuck (revised 2026-12-23 after T-TB-4 on the robot: the gate said "stuck" one
      // second after its third start, while it was still joining)
      const bool early = ticks(gate, 0, 89);
      auto mid = LinkProbe::status(gate);
      // while it waits, a command is refused as always when nobody hears the output (GT-R1): the wait opens nothing
      LinkProbe::fresh(gate, /*held=*/false);
      LinkProbe::command(gate);
      ROW("LastTryWaitsBeforeStuck",
          !early && rclcpp::ok() && mid["link_guard_state"] == "waiting" && mid["link_guard_attempts"] == "3" &&
              LinkProbe::last_state(gate) == "BLOCK" && LinkProbe::last_reason(gate) == "ERR_OUTPUT_UNHEARD",
          "the start that used the last try waits the usual 90 s before it says it is stuck; commands stay refused meanwhile");
      const bool any = ticks(gate, 90, 600);
      auto st = LinkProbe::status(gate);
      ROW("FourthStartStays",
          !any && rclcpp::ok() && st["link_guard_state"] == "gave_up" && st["link_guard_attempts"] == "3" &&
              slurp(sp) == "v1 " + boot + " 3 0\n",
          "after three restarts in this boot the gate stays up and says it gave up");
    }
    rclcpp::shutdown();
  }

  // =====================================================================================================
  // Phase C — T-LG-G2: the policy does not ask for the safety feed
  // =====================================================================================================
  {
    std::string policy = slurp(kTb7PolicyFixture);
    const std::string on = "human_safety:\n  enabled: true";
    const auto at = policy.find(on);
    ROW("Fixture", at != std::string::npos, "the policy fixture switches human_safety on in the form this test rewrites");
    if (at != std::string::npos) policy.replace(at, on.size(), "human_safety:\n  enabled: false");
    const std::string pp = "/tmp/pail-test-gate-links-" + std::to_string(getpid()) + "-policy.yaml";
    { std::ofstream f(pp, std::ios::trunc); f << policy; }
    const std::string sp = state_path("C");
    std::remove(sp.c_str());
    guard_env("C");
    init("policy_file:=" + pp);
    {
      PepGateNode gate;
      Peers peers("links_peers_c");
      peers.add_bridge(); peers.add_evidence();
      ROW("Discovery", wait_until(5000, [&] {
            return LinkProbe::safe_subscribers(gate) >= 1 && LinkProbe::evidence_publishers(gate) >= 1; }),
          "the gate sees a bridge and an evidence feed, no safety feed");
      // PAIL-CASE: SafetyFeedNotNeededWhenPolicySaysSo
      const bool any = ticks(gate, 0, 200);
      ROW("SafetyFeedNotNeededWhenPolicySaysSo", !any && LinkProbe::status(gate)["link_guard_state"] == "ok",
          "human_safety.enabled=false: a missing safety feed is not a missing link");
    }
    rclcpp::shutdown();
    std::remove(pp.c_str());
  }

  // =====================================================================================================
  // Phase D — T-LG-G3: the settings
  // =====================================================================================================
  {
    const std::string sp = state_path("D");
    std::remove(sp.c_str());
    guard_env("D", nullptr, "bridge");
    init(kTb7PolicyFileArg);
    {
      PepGateNode gate;
      Peers peers("links_peers_d");
      peers.add_bridge();
      ROW("Discovery", wait_until(5000, [&] { return LinkProbe::safe_subscribers(gate) >= 1; }), "the gate sees a bridge only");
      // PAIL-CASE: RequireListNarrowsTheNeededLinks
      const bool any = ticks(gate, 0, 200);
      ROW("RequireListNarrowsTheNeededLinks", !any && LinkProbe::status(gate)["link_guard_state"] == "ok",
          "PAIL_LINK_GUARD_REQUIRE=bridge: a robot without evidence and safety programs is complete with its bridge");
    }
    rclcpp::shutdown();

    std::remove(sp.c_str());
    guard_env("D", "off");
    init(kTb7PolicyFileArg);
    {
      PepGateNode gate;
      // PAIL-CASE: SwitchedOffNeverAsks
      const bool any = ticks(gate, 0, 600);
      ROW("SwitchedOffNeverAsks", !any && rclcpp::ok() && LinkProbe::status(gate)["link_guard_state"] == "off",
          "PAIL_LINK_GUARD=off: nobody there for 600 s and no restart is asked");
    }
    rclcpp::shutdown();

    for (const auto &bad : {std::make_pair("on", "bridge,foo"), std::make_pair("maybe", "bridge")}) {
      guard_env("D", bad.first, bad.second);
      init(kTb7PolicyFileArg);
      bool refused = false;
      try {
        PepGateNode gate;
      } catch (const pail_deploy_guard::ConfigRefused &e) {
        refused = std::string(e.what()).find("PAIL_LINK_GUARD") != std::string::npos;
      }
      // PAIL-CASE: WrongSettingRefusesTheStart
      ROW("WrongSettingRefusesTheStart", refused, "a link guard setting that is not understood refuses the start (exit 78 in main)");
      rclcpp::shutdown();
    }

    guard_env("D", nullptr, nullptr, "/no-such-directory-pail-links/x.state");
    init(kTb7PolicyFileArg);
    {
      PepGateNode gate;
      // PAIL-CASE: UnstorableCountNeverAsks
      const bool any = ticks(gate, 0, 600);
      ROW("UnstorableCountNeverAsks", !any && rclcpp::ok() && LinkProbe::status(gate)["link_guard_state"] == "off",
          "the count cannot be stored: the gate never leaves, because it could not stop at three");
    }
    rclcpp::shutdown();
  }

  // =====================================================================================================
  // Phase E — T-LG-G6: never during a live permit
  // =====================================================================================================
  {
    const std::string sp = state_path("E");
    std::remove(sp.c_str());
    guard_env("E");
    init(kTb7PolicyFileArg);
    {
      PepGateNode gate;
      LinkProbe::fresh(gate, /*held=*/true);
      ROW("Discovery", LinkProbe::permit_active(gate), "a permit is held");
      // PAIL-CASE: NoRestartWhilePermitLive
      const bool during = ticks(gate, 0, 300);
      ROW("NoRestartWhilePermitLive", !during && LinkProbe::permit_active(gate) && rclcpp::ok(),
          "300 s without any link while a permit is live: no restart is asked");
      LinkProbe::recheck(gate);  // the issuer answers NO_TOKEN: the permit ends
      // PAIL-CASE: RestartRightAfterThePermitEnded
      const bool after = !LinkProbe::permit_active(gate) && ticks(gate, 301, 301);
      ROW("RestartRightAfterThePermitEnded", after, "the first tick after the permit ended asks for the restart the wait had earned");
    }
    rclcpp::shutdown();
  }

  // =====================================================================================================
  // Phase F — T-GT-1..6: an output nobody hears
  // =====================================================================================================
  {
    guard_env("F", "off");  // this phase is about the output, not about restarts
    init(kTb7PolicyFileArg);
    {
      PepGateNode gate;
      Peers peers("links_peers_f");
      ROW("Discovery", LinkProbe::safe_subscribers(gate) == 0, "nobody subscribes /safe_cmd_vel");

      // PAIL-CASE: UnheardCommandIsNotJudged
      {
        auto *p = LinkProbe::fresh(gate, /*held=*/false);
        const uint64_t d0 = LinkProbe::decisions(gate);
        LinkProbe::command(gate);
        ROW("UnheardCommandIsNotJudged",
            LinkProbe::last_state(gate) == "BLOCK" && LinkProbe::last_reason(gate) == "ERR_OUTPUT_UNHEARD" &&
                LinkProbe::decisions(gate) == d0 + 1 && p->lookups == 0 && p->sync_blocks == 0 && settle(p, 0) &&
                !LinkProbe::step_active(gate) && !LinkProbe::permit_active(gate),
            "no listener: BLOCK ERR_OUTPUT_UNHEARD, the issuer is not asked, nothing is reported, no step begins");

        // PAIL-CASE: UnheardRefusalsAreLoggedSparingly
        const uint64_t l0 = LinkProbe::unheard_logged(gate), d1 = LinkProbe::decisions(gate);
        for (int i = 0; i < 30; ++i) { LinkProbe::command(gate); std::this_thread::sleep_for(std::chrono::milliseconds(100)); }
        const uint64_t lines = LinkProbe::unheard_logged(gate) - l0;
        ROW("UnheardRefusalsAreLoggedSparingly", LinkProbe::decisions(gate) == d1 + 30 && lines >= 1 && lines <= 4,
            "30 commands in 3 s: 30 BLOCK verdicts, at most 4 log lines");

        // PAIL-CASE: HeardCommandIsJudgedAsBefore
        peers.add_bridge();
        ROW("Discovery", wait_until(5000, [&] { return LinkProbe::safe_subscribers(gate) >= 1; }), "a bridge subscribes now");
        const int lookups0 = p->lookups;
        LinkProbe::command(gate);
        ROW("HeardCommandIsJudgedAsBefore", p->lookups == lookups0 + 1 && LinkProbe::last_reason(gate) == "ERR_NO_TOKEN",
            "with a listener the same command is looked up and judged (the test issuer has no token: ERR_NO_TOKEN)");
      }

      // PAIL-CASE: ListenerLostDuringStepStopsThePermit
      {
        auto *p = LinkProbe::fresh(gate, /*held=*/true, /*duration=*/0.5);
        peers.bridge.reset();
        ROW("Discovery", wait_until(5000, [&] { return LinkProbe::safe_subscribers(gate) == 0; }) && LinkProbe::permit_active(gate),
            "the bridge is gone while a permit is held");
        const uint64_t permits0 = LinkProbe::permits_published(gate);
        LinkProbe::command(gate);
        const bool stopped_in_the_call = !LinkProbe::permit_active(gate);
        LinkProbe::heartbeat(gate);
        const bool one = settle(p, 1);
        bool record = false;
        if (one) {
          const auto &s = p->stops[0];
          record = s.reason == "ERR_OUTPUT_UNHEARD" && s.chain == "link-chain" && s.token == "link-token" && s.detail == "stop:output_unheard";
        }
        ROW("ListenerLostDuringStepStopsThePermit",
            stopped_in_the_call && LinkProbe::permits_published(gate) == permits0 && one && record && p->lookups == 0 &&
                LinkProbe::last_state(gate) == "BLOCK" && LinkProbe::last_reason(gate) == "ERR_OUTPUT_UNHEARD",
            "the command that finds no listener stops the held permit at once, sends no further permit signal, and leaves one stop record with the held ids");

        // PAIL-CASE: OneStopRecordOnly
        LinkProbe::command(gate);
        LinkProbe::unheard_tick(gate);
        ROW("OneStopRecordOnly", settle(p, 1) && p->sync_blocks == 0, "further commands and timer runs do not write the stop record again");

        // PAIL-CASE: StopRecordComesBeforeTheWindowEnds
        // The step's window ends by the rule every refusal follows (gate_session.cpp OnStepTimer): complete:timeout.
        const bool ended = wait_until(3000, [&] { LinkProbe::step_timer(gate); return p->completions.load() == 1; });
        int stop_order = -1, done_order = -1;
        { std::lock_guard<std::mutex> lock(p->mu); stop_order = p->stops.empty() ? -1 : p->stops[0].order; done_order = p->completion_order; }
        ROW("StopRecordComesBeforeTheWindowEnds", ended && stop_order >= 0 && done_order > stop_order,
            "the stop record is written first; the end of the step's window is reported after it");
      }

      // PAIL-CASE: TimerStopsAnUnheardPermit
      {
        auto *p = LinkProbe::fresh(gate, /*held=*/true);
        ROW("Discovery", LinkProbe::safe_subscribers(gate) == 0 && LinkProbe::permit_active(gate), "a permit is held and nobody listens");
        LinkProbe::unheard_tick(gate);
        const bool first = settle(p, 1) && !LinkProbe::permit_active(gate) && p->stops[0].reason == "ERR_OUTPUT_UNHEARD";
        LinkProbe::unheard_tick(gate);
        ROW("TimerStopsAnUnheardPermit", first && settle(p, 1) && p->lookups == 0,
            "without any command the 1 s timer stops the held permit once, with the same stop record");
      }

      // PAIL-CASE: HeardPermitIsLeftAlone
      {
        peers.add_bridge();
        ROW("Discovery", wait_until(5000, [&] { return LinkProbe::safe_subscribers(gate) >= 1; }), "a bridge subscribes again");
        auto *p = LinkProbe::fresh(gate, /*held=*/true);
        LinkProbe::unheard_tick(gate);
        ROW("HeardPermitIsLeftAlone", LinkProbe::permit_active(gate) && settle(p, 0),
            "with a listener the timer leaves the held permit alone");
      }
    }
    rclcpp::shutdown();
  }

  // =====================================================================================================
  // Phase G — T-OB-N1, N2 (to-do row 129): observe mode, nobody hears the output — by design
  // The tap arrangement has no bridge: the base reads the commands itself and the gate only listens and records.
  // The rule of phase F is a rule of the enforce chain. Before this phase existed the 0.2.11 gate answered every
  // command of a shadow robot with ERR_OUTPUT_UNHEARD, unjudged (TurtleBot3, 2026-12-25: 0 reports at the issuer).
  // =====================================================================================================
  {
    guard_env("G", "off");  // this phase is about the output, not about restarts
    init_observe();
    {
      PepGateNode gate;
      ROW("Fixture", LinkProbe::observe(gate), "this gate runs in observe mode (its policy says gate_mode: observe)");
      ROW("Discovery", LinkProbe::safe_subscribers(gate) == 0, "nobody subscribes /safe_cmd_vel");

      // PAIL-CASE: ObserveJudgesWithoutListener
      {
        auto *p = LinkProbe::fresh(gate, /*held=*/false);
        const uint64_t d0 = LinkProbe::decisions(gate), l0 = LinkProbe::unheard_logged(gate);
        LinkProbe::command(gate);
        // as HeardCommandIsJudgedAsBefore of phase F: one lookup, and the verdict of the ordinary rules
        ROW("ObserveJudgesWithoutListener",
            LinkProbe::decisions(gate) == d0 + 1 && p->lookups == 1 && LinkProbe::last_reason(gate) == "ERR_NO_TOKEN" &&
                LinkProbe::unheard_logged(gate) == l0,
            "observe, no listener: the command is looked up and judged (the test issuer has no token: ERR_NO_TOKEN), not answered ERR_OUTPUT_UNHEARD");
      }
      // PAIL-CASE: ObserveHeldPermitIsNotStopped
      {
        auto *p = LinkProbe::fresh(gate, /*held=*/true);
        ROW("Discovery", LinkProbe::safe_subscribers(gate) == 0 && LinkProbe::permit_active(gate), "a permit is held and nobody listens");
        LinkProbe::unheard_tick(gate);
        LinkProbe::unheard_tick(gate);
        // the mirror of TimerStopsAnUnheardPermit (phase F, enforce): there the first run stops the permit
        ROW("ObserveHeldPermitIsNotStopped",
            LinkProbe::permit_active(gate) && LinkProbe::step_active(gate) && settle(p, 0) && p->lookups == 0,
            "observe, a held permit and no listener: the 1 s timer leaves the permit alone and writes no stop record");
      }
    }
    rclcpp::shutdown();
  }

  // =====================================================================================================
  // Phase H — T-OB-N3..N6 (to-do row 129): the link guard in observe mode needs the gate's inputs, not a bridge
  // =====================================================================================================
  {
    const std::string sp = state_path("H");
    std::remove(sp.c_str());
    guard_env("H");
    init_observe();
    {
      PepGateNode gate;
      Peers peers("links_peers_h");
      peers.add_evidence(); peers.add_safety();
      ROW("Discovery", wait_until(5000, [&] {
            return LinkProbe::evidence_publishers(gate) >= 1 && LinkProbe::safety_publishers(gate) >= 1 &&
                   LinkProbe::safe_subscribers(gate) == 0; }),
          "the gate sees an evidence feed and a safety feed, and no bridge");
      // PAIL-CASE: ObserveNeedsNoBridge
      const bool r1 = ticks(gate, 0, 200);
      auto st = LinkProbe::status(gate);
      ROW("ObserveNeedsNoBridge",
          !r1 && rclcpp::ok() && st["link_guard_state"] == "ok" && st["link_guard_attempts"] == "0" && st["link_guard_missing"].empty(),
          "observe, 200 s without a bridge: no restart asked, state ok, nothing missing");

      peers.evidence.reset();
      ROW("Discovery", wait_until(5000, [&] { return LinkProbe::evidence_publishers(gate) == 0; }),
          "the gate sees the evidence feed gone");
      // PAIL-CASE: ObserveStillNeedsEvidence
      // The first tick that sees the loss is 201; the links were complete before, so the wait is 45 s: 246.
      const bool r2 = ticks(gate, 201, 245);
      st = LinkProbe::status(gate);
      const bool waiting = !r2 && st["link_guard_state"] == "waiting" && st["link_guard_missing"] == "evidence";
      const bool r3 = ticks(gate, 246, 246);
      ROW("ObserveStillNeedsEvidence", waiting && r3 && slurp(sp) == "v1 " + boot + " 1 1\n" && !rclcpp::ok(),
          "observe: 45 s after the evidence feed is lost the gate asks to be started again, as in enforce mode");
    }
    rclcpp::shutdown();

    // PAIL-CASE: ObserveRefusesBridgeRequirement
    for (const char *bad : {"bridge", "bridge,evidence"}) {
      guard_env("H", nullptr, bad);
      init_observe();
      bool refused = false;
      try {
        PepGateNode gate;
      } catch (const pail_deploy_guard::ConfigRefused &e) {
        const std::string what = e.what();
        refused = what.find("PAIL_LINK_GUARD_REQUIRE") != std::string::npos && what.find("gate_mode=observe") != std::string::npos;
      }
      ROW("ObserveRefusesBridgeRequirement", refused,
          "observe: a link guard that is told to need the bridge refuses the start and says why (exit 78 in main)");
      rclcpp::shutdown();
    }

    // PAIL-CASE: ObserveTypoIsRefusedAsBefore
    {
      guard_env("H", nullptr, "evidence,foo");
      init_observe();
      bool refused = false;
      try {
        PepGateNode gate;
      } catch (const pail_deploy_guard::ConfigRefused &e) {
        const std::string what = e.what();
        refused = what.find("PAIL_LINK_GUARD_REQUIRE=evidence,foo") != std::string::npos && what.find("bridge is not a link") == std::string::npos;
      }
      ROW("ObserveTypoIsRefusedAsBefore", refused,
          "observe: a list with an unknown name refuses the start with the ordinary message (the words about the bridge only when the list names it)");
      rclcpp::shutdown();
    }

    // PAIL-CASE: ObserveAloneWaitsForItsInputs
    std::remove(sp.c_str());
    guard_env("H");
    init_observe();
    {
      PepGateNode gate;
      const bool early = ticks(gate, 0, 89);
      auto st = LinkProbe::status(gate);
      const bool waiting = st["link_guard_state"] == "waiting" && st["link_guard_missing"] == "evidence,safety";
      const bool left = ticks(gate, 90, 90);
      ROW("ObserveAloneWaitsForItsInputs", !early && waiting && left && slurp(sp) == "v1 " + boot + " 1 0\n" && !rclcpp::ok(),
          "observe, alone: what is missing is evidence and safety (no bridge named); after 90 s a restart is asked");
    }
    rclcpp::shutdown();
  }

  // =====================================================================================================
  // Phase I — T-OB-N7, N8 (to-do row 129, review finding 2): "serving" of the 1 s report, as the node answers it
  // Inputs: a command publisher, and evidence and safety that arrived within the last 2 s. Outputs (a subscriber of
  // /safe_cmd_vel and one of the permit signal): only in the enforce chain, where they exist by design.
  // =====================================================================================================
  for (const bool observe : {true, false}) {
    guard_env("I", "off");
    if (observe) init_observe(); else init(kTb7PolicyFileArg);
    {
      PepGateNode gate;
      Peers peers(observe ? "links_peers_i_observe" : "links_peers_i_enforce");
      peers.add_planner(); peers.add_evidence(); peers.add_safety();
      ROW("Discovery", wait_until(5000, [&] {
            return LinkProbe::command_publishers(gate) >= 1 && LinkProbe::evidence_publishers(gate) >= 1 &&
                   LinkProbe::safety_publishers(gate) >= 1 && LinkProbe::safe_subscribers(gate) == 0 &&
                   LinkProbe::permit_subscribers(gate) == 0; }) && LinkProbe::observe(gate) == observe,
          "the gate sees a planner, an evidence feed and a safety feed, and no listener of its outputs");
      // PAIL-CASE: StatusListsTheCommandReaders (to-do row 130, T-MS-N1)
      {
        // the readiness tool compares who reads the command topic with what the operator declared: in the enforce
        // chain only the gate may, and a base that reads it too is the dangerous half-switched robot
        const auto readers = [&]() {
          std::string io = LinkProbe::status(gate)["io_snapshot_json"], plain;
          for (char ch : io) if (ch != '\\') plain += ch;
          const auto at = plain.find("\"cmd_readers\":\"{");
          if (at == std::string::npos) return std::string("<no cmd_readers>");
          return plain.substr(at, plain.find("]}", at) - at);
        };
        const auto count = [](const std::string &text) { size_t n = 0; for (size_t p = 0; (p = text.find("\"node_name\"", p)) != std::string::npos; ++p) ++n; return n; };
        const bool alone = wait_until(5000, [&] { return count(readers()) == 1; });
        auto reader_node = std::make_shared<rclcpp::Node>(observe ? "links_reader_i_observe" : "links_reader_i_enforce");
        auto reader = reader_node->create_subscription<geometry_msgs::msg::Twist>("/cmd_vel", rclcpp::QoS(10), [](const geometry_msgs::msg::Twist::SharedPtr) {});
        const bool two = wait_until(5000, [&] { return count(readers()) == 2 && readers().find(reader_node->get_name()) != std::string::npos; });
        std::string io = LinkProbe::status(gate)["io_snapshot_json"], plain;
        for (char ch : io) if (ch != '\\') plain += ch;
        const auto cmd_at = plain.find("\"cmd\":\"{");
        const bool not_a_publisher = cmd_at != std::string::npos &&
            plain.substr(cmd_at, plain.find("]}", cmd_at) - cmd_at).find(reader_node->get_name()) == std::string::npos;
        if (!(alone && two && not_a_publisher))
          std::fprintf(stderr, "  [command readers] alone=%d two=%d not_a_publisher=%d now: %s\n", alone, two, not_a_publisher, readers().c_str());
        ROW("StatusListsTheCommandReaders", alone && two && not_a_publisher,
            "the status lists who subscribes the command topic: the gate alone, then the gate and a second reader by its name");
        reader.reset();
        wait_until(5000, [&] { return count(readers()) == 1; });
      }
      const bool before_inputs = LinkProbe::serving(gate);   // nothing arrived yet
      LinkProbe::inputs_arrived(gate, 3000);
      const bool stale = LinkProbe::serving(gate);            // arrived 3 s ago: older than 2 s
      LinkProbe::inputs_arrived(gate, 100);
      const bool fresh_no_listener = LinkProbe::serving(gate);
      if (observe) {
        // PAIL-CASE: ObserveServesWithoutListeners
        peers.planner.reset();
        const bool gone = wait_until(5000, [&] { return LinkProbe::command_publishers(gate) == 0; });
        LinkProbe::inputs_arrived(gate, 100);
        ROW("ObserveServesWithoutListeners", !before_inputs && !stale && fresh_no_listener && gone && !LinkProbe::serving(gate),
            "observe: serving with fresh inputs and no listener of the outputs; not serving with stale inputs or without a planner");
      } else {
        // PAIL-CASE: EnforceServingNeedsItsListeners
        peers.add_bridge();
        const bool heard = wait_until(5000, [&] { return LinkProbe::safe_subscribers(gate) >= 1; });
        LinkProbe::inputs_arrived(gate, 100);
        const bool bridge_only = LinkProbe::serving(gate);
        peers.add_permit_listener();
        const bool both = wait_until(5000, [&] { return LinkProbe::permit_subscribers(gate) >= 1; });
        LinkProbe::inputs_arrived(gate, 3000);
        const bool stale_with_listeners = LinkProbe::serving(gate);   // both listeners, inputs older than 2 s
        LinkProbe::inputs_arrived(gate, 100);
        ROW("EnforceServingNeedsItsListeners",
            !before_inputs && !stale && !fresh_no_listener && heard && !bridge_only && both && !stale_with_listeners && LinkProbe::serving(gate),
            "enforce: not serving until both outputs have a listener and the inputs are fresh (as before this change), serving then");
      }
    }
    rclcpp::shutdown();
  }

  if (g_failures) std::printf("test_gate_links: %d row(s) FAILED\n", g_failures);
  return g_failures == 0 ? 0 : 1;
}
