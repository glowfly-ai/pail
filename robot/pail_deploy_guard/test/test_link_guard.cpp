// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
//
// Tests T-LG-U: when a program that misses a link it needs leaves to be started again. No ROS, no real time, no real
// boot: the clock, the "all links are there" answer, the live permit and the stored state are handed in.
// Expected times come from the rule in the design (the start-up and link robustness functional LLD v1 §1.3): wait 90 s while the links
// were never complete in this boot, 45 s once they were; the third wait is twice as long; at most three times;
// ten seconds of complete links clear the count; never during a live permit; never when the state cannot be stored.
#include <cstdio>
#include <fstream>
#include <functional>
#include <map>
#include <string>
#include <vector>

#include "pail_deploy_guard/link_guard.hpp"

using pail_deploy_guard::LinkAction;
using pail_deploy_guard::LinkGuard;
using pail_deploy_guard::LinkGuardState;

static int failures = 0, checks = 0;
static std::string current;
#define CHECK(c) do { ++checks; if (!(c)) { ++failures; printf("FAIL %s line %d: %s\n", current.c_str(), __LINE__, #c); } } while (0)

using V = std::vector<int>;
struct Seen { V restart, gave_up; };

// calls update once a second from `from` to `end`; returns the seconds at which it said Restart and GaveUp
static Seen run(LinkGuard & g, int from, int end, const std::function<bool(int)> & all, const std::function<bool(int)> & live = nullptr) {
  Seen s;
  for (int t = from; t <= end; ++t) {
    const LinkAction a = g.update(t, all(t), live && live(t));
    if (a == LinkAction::Restart) { s.restart.push_back(t); }
    if (a == LinkAction::GaveUp) { s.gave_up.push_back(t); }
  }
  return s;
}
static LinkGuardState st(int attempts, bool seen) { LinkGuardState s; s.boot_id = "boot-a"; s.attempts = attempts; s.seen_complete = seen; return s; }
static std::string slurp(const std::string & p) { std::ifstream f(p); std::string s((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>()); return s; }
static void spit(const std::string & p, const std::string & s) { std::ofstream f(p, std::ios::trunc); f << s; }

int main(int argc, char ** argv) {
  setvbuf(stdout, nullptr, _IONBF, 0);
  const std::string dir = argc > 1 ? argv[1] : "/tmp";
  auto test = [&](const char * name, const std::function<void()> & f) { current = name; f(); };
  const auto never = [](int) { return false; };
  const auto always = [](int) { return true; };

  test("T-LG-U1", [&] {  // switched off: nothing, however long a link is missing
    LinkGuard g(false, st(0, false), true); const auto s = run(g, 0, 1000, never);
    CHECK(s.restart.empty()); CHECK(s.gave_up.empty());
  });
  test("T-LG-U2", [&] {  // never complete in this boot: exactly at 90 s, not at 89
    LinkGuard g(true, st(0, false), true); CHECK(g.wait_s() == 90);
    CHECK(run(g, 0, 89, never).restart.empty());
    CHECK(g.update(90, false, false) == LinkAction::Restart); CHECK(g.state().attempts == 1);
  });
  test("T-LG-U3", [&] {  // the second start waits 90 s again, the third 180 s
    LinkGuard g1(true, st(1, false), true); CHECK(run(g1, 0, 400, never).restart == V{90}); CHECK(g1.state().attempts == 2);
    LinkGuard g2(true, st(2, false), true); CHECK(g2.wait_s() == 180); CHECK(run(g2, 0, 400, never).restart == V{180}); CHECK(g2.state().attempts == 3);
  });
  test("T-LG-U4", [&] {  // three times were used: no fourth. The start that used the last one gets the usual wait
    // (90 s, or 45 s when the links were complete before in this boot) before the program says that it is stuck;
    // then every 60 s. Revised 2026-12-23 after T-TB-4: "at once" said "stuck" one second after the third start.
    LinkGuard g(true, st(3, false), true); CHECK(!g.gave_up());
    const auto s = run(g, 0, 700, never);
    CHECK(s.restart.empty()); CHECK(s.gave_up == (V{90, 150, 210, 270, 330, 390, 450, 510, 570, 630, 690}));
    CHECK(g.state().attempts == 3); CHECK(g.gave_up());
    LinkGuard k(true, st(3, true), true);
    CHECK(run(k, 0, 44, never).gave_up.empty()); CHECK(!k.gave_up());
    const auto sk = run(k, 45, 700, never);
    CHECK(sk.restart.empty()); CHECK(sk.gave_up == (V{45, 105, 165, 225, 285, 345, 405, 465, 525, 585, 645}));
    CHECK(k.gave_up());
  });
  test("T-LG-U18", [&] {  // the third start repairs the links inside its wait: "stuck" is never said
    LinkGuard g(true, st(3, true), true);
    const auto s = run(g, 0, 300, [](int t) { return t >= 20; });
    CHECK(s.restart.empty()); CHECK(s.gave_up.empty()); CHECK(!g.gave_up());
    CHECK(g.state().attempts == 0);  // ten seconds of complete links cleared the count
    LinkGuard h(true, st(3, false), true);  // the same with the long wait: complete at 89 s
    const auto sh = run(h, 0, 300, [](int t) { return t >= 89; });
    CHECK(sh.restart.empty()); CHECK(sh.gave_up.empty()); CHECK(!h.gave_up());
    // complete for 5 s only (the count stays), then missing again: the wait counts from the new loss, then "stuck"
    LinkGuard j(true, st(3, true), true);
    const auto sj = run(j, 0, 200, [](int t) { return t >= 20 && t < 25; });
    CHECK(sj.restart.empty()); CHECK(sj.gave_up == (V{70, 130, 190})); CHECK(j.state().attempts == 3);
    // said "stuck", then the links come: no longer stuck, and "stuck" is not said again
    LinkGuard m(true, st(3, true), true);
    const auto sm = run(m, 0, 200, [](int t) { return t >= 50; });
    CHECK(sm.gave_up == V{45}); CHECK(!m.gave_up()); CHECK(m.state().attempts == 0);
  });
  test("T-LG-U5", [&] {  // the links were complete before in this boot: 45, 45, 90 s; nothing at 44
    LinkGuard g0(true, st(0, true), true); CHECK(g0.wait_s() == 45); CHECK(run(g0, 0, 44, never).restart.empty());
    CHECK(g0.update(45, false, false) == LinkAction::Restart);
    LinkGuard g1(true, st(1, true), true); CHECK(run(g1, 0, 300, never).restart == V{45});
    LinkGuard g2(true, st(2, true), true); CHECK(run(g2, 0, 300, never).restart == V{90});
  });
  test("T-LG-U6", [&] {  // never while a permit is live; at the first call after it ended
    LinkGuard g(true, st(0, false), true); const auto s = run(g, 0, 300, never, [](int t) { return t < 200; });
    CHECK(s.restart == V{200});
  });
  test("T-LG-U7", [&] {  // ten seconds of complete links clear the count and remember that they were complete; said once
    LinkGuard g(true, st(2, false), true); run(g, 0, 9, always);
    CHECK(g.state().attempts == 2); CHECK(!g.state().seen_complete); CHECK(!g.dirty());
    run(g, 10, 10, always); CHECK(g.state().attempts == 0); CHECK(g.state().seen_complete); CHECK(g.dirty()); CHECK(!g.dirty());
    run(g, 11, 100, always); CHECK(!g.dirty());
  });
  test("T-LG-U8", [&] {  // five seconds of complete links are not enough; the wait counts from the new loss
    LinkGuard g(true, st(1, false), true); const auto s = run(g, 0, 300, [](int t) { return t < 5; });
    CHECK(s.restart == V{95}); CHECK(g.state().attempts == 2); CHECK(!g.state().seen_complete);
  });
  test("T-LG-U9", [&] {  // the state cannot be stored: it never leaves, so it cannot leave for ever
    LinkGuard g(true, st(0, false), false); const auto s = run(g, 0, 1000, never);
    CHECK(s.restart.empty()); CHECK(g.state().attempts == 0);
    LinkGuard h(true, st(0, false), true); h.set_unwritable(); CHECK(run(h, 0, 1000, never).restart.empty());
  });
  test("T-LG-U10", [&] {  // the stored state: round trip, another boot, a broken file, no file, no boot id
    const std::string p = dir + "/t-lg-u10.state"; std::remove(p.c_str());
    auto none = pail_deploy_guard::LoadLinkGuardState(p, "boot-a");
    CHECK(none.usable); CHECK(none.state.attempts == 0); CHECK(!none.state.seen_complete); CHECK(none.state.boot_id == "boot-a");
    LinkGuardState w = st(2, true); CHECK(pail_deploy_guard::SaveLinkGuardState(p, w));
    CHECK(slurp(p) == "v1 boot-a 2 1\n");
    auto same = pail_deploy_guard::LoadLinkGuardState(p, "boot-a");
    CHECK(same.usable); CHECK(same.state.attempts == 2); CHECK(same.state.seen_complete);
    auto other = pail_deploy_guard::LoadLinkGuardState(p, "boot-b");
    CHECK(other.usable); CHECK(other.state.attempts == 0); CHECK(!other.state.seen_complete); CHECK(other.state.boot_id == "boot-b");
    for (const char * bad : {"", "v1 boot-a 2\n", "v2 boot-a 2 1\n", "v1 boot-a x 1\n", "v1 boot-a 9 1\n", "v1 boot-a -1 0\n", "v1 boot-a 2 7\n", "garbage"}) {
      spit(p, bad); auto b = pail_deploy_guard::LoadLinkGuardState(p, "boot-a");
      CHECK(b.usable); CHECK(b.state.attempts == 0); CHECK(!b.state.seen_complete);
    }
    auto noboot = pail_deploy_guard::LoadLinkGuardState(p, ""); CHECK(!noboot.usable);
    CHECK(!pail_deploy_guard::SaveLinkGuardState(dir + "/no-such-dir-lg/x.state", w));
    std::remove(p.c_str());
  });
  test("T-LG-U11", [&] {  // leaving is counted and marked for storing before it is answered
    LinkGuard g(true, st(0, false), true); run(g, 0, 89, never); CHECK(!g.dirty());
    CHECK(g.update(90, false, false) == LinkAction::Restart); CHECK(g.state().attempts == 1); CHECK(g.dirty()); CHECK(!g.dirty());
  });
  test("T-LG-U12", [&] {  // missing 40 s, complete 15 s, missing again: no leaving in the first 40; then the 45 s rule
    LinkGuard g(true, st(0, false), true);
    const auto s = run(g, 0, 300, [](int t) { return t >= 40 && t < 55; });
    CHECK(s.restart == V{100}); CHECK(g.state().seen_complete); CHECK(g.state().attempts == 1);
  });
  test("T-LG-U13", [&] {  // once it said "leave" it does not say it again while the program is going down
    LinkGuard g(true, st(0, false), true); const auto s = run(g, 0, 600, never);
    CHECK(s.restart == V{90}); CHECK(s.gave_up.empty()); CHECK(g.state().attempts == 1);
  });
  test("T-LG-U14", [&] {  // the path of the state file: the named one, else the runtime directory, else /tmp with the program's name
    using pail_deploy_guard::LinkGuardStatePath;
    CHECK(LinkGuardStatePath("pep_gate", "/x/y.state", "/run/pail-gate") == "/x/y.state");
    CHECK(LinkGuardStatePath("pep_gate", "", "/run/pail-gate") == "/run/pail-gate/link_guard.state");
    CHECK(LinkGuardStatePath("pep_gate", "", "/run/a:/run/b") == "/run/a/link_guard.state");
    CHECK(LinkGuardStatePath("motion_bridge", "", "") == "/tmp/pail-motion_bridge-link_guard.state");
  });

  test("T-LG-U15", [&] {  // the lines the programs log, to the letter (the robot tests and the guides look for them)
    using namespace pail_deploy_guard;
    CHECK(LinkGuardRelinkLine("PAIL_GATE", 1, "bridge,evidence,safety", 90) ==
          "PAIL_GATE_RELINK attempt=1/3 missing=bridge,evidence,safety waited_s=90 — leaving to be started again (exit 75)");
    CHECK(LinkGuardStuckLine("PAIL_BRIDGE", "driver") ==
          "PAIL_BRIDGE_LINK_STUCK missing=driver attempts=3 — not trying again; start the missing program or restart the robot's programs");
    CHECK(LinkGuardOkLine("PAIL_GATE", 2) == "PAIL_GATE_LINK_OK after_attempts=2");
    CHECK(LinkGuardOffLine("PAIL_GATE", "PAIL_LINK_GUARD=off") == "PAIL_GATE_LINK_GUARD off (PAIL_LINK_GUARD=off)");
  });
  test("T-LG-U16", [&] {  // PAIL_LINK_GUARD: on by default, off by the word, anything else is a wrong configuration
    using pail_deploy_guard::ParseLinkGuardSwitch;
    bool on = false; std::string err;
    CHECK(ParseLinkGuardSwitch("", &on, &err) && on);
    CHECK(ParseLinkGuardSwitch("on", &on, &err) && on);
    CHECK(ParseLinkGuardSwitch("off", &on, &err) && !on);
    for (const char * bad : {"0", "false", "OFF", "yes", " on"}) { err.clear(); CHECK(!ParseLinkGuardSwitch(bad, &on, &err)); CHECK(err.find("PAIL_LINK_GUARD") != std::string::npos); }
  });
  test("T-LG-U17", [&] {  // PAIL_LINK_GUARD_REQUIRE: names out of the program's own list; the safety feed only when the policy asks for it
    using pail_deploy_guard::ParseLinkGuardRequire;
    using S = std::vector<std::string>;
    const S known{"bridge", "evidence", "safety"};
    S out; std::string err;
    CHECK(ParseLinkGuardRequire("", known, &out, &err) && out == known);                 // default: all of them
    CHECK(ParseLinkGuardRequire("bridge", known, &out, &err) && out == S{"bridge"});
    CHECK(ParseLinkGuardRequire("safety,bridge", known, &out, &err) && out == (S{"bridge", "safety"}));  // in the program's order
    CHECK(ParseLinkGuardRequire("bridge,bridge", known, &out, &err) && out == S{"bridge"});
    for (const char * bad : {"bridge,foo", "Bridge", "bridge,", ",", "bridge evidence"}) {
      err.clear(); CHECK(!ParseLinkGuardRequire(bad, known, &out, &err)); CHECK(err.find("PAIL_LINK_GUARD_REQUIRE") != std::string::npos);
    }
    using pail_deploy_guard::LinkGuardMissing;
    CHECK(LinkGuardMissing(known, {{"bridge", true}, {"evidence", false}, {"safety", false}}) == "evidence,safety");
    CHECK(LinkGuardMissing(S{"bridge"}, {{"bridge", true}, {"evidence", false}, {"safety", false}}).empty());
    CHECK(LinkGuardMissing(known, {{"bridge", true}, {"evidence", true}}) == "safety");  // a link nobody reported is missing
  });

  // ---- to-do row 129 (2026-12-26): the observe (tap) arrangement has no bridge by design ----
  test("T-OB-U1", [&] {  // the links the gate can need, by gate mode
    using pail_deploy_guard::GateLinkNames;
    using S = std::vector<std::string>;
    CHECK(GateLinkNames(false) == (S{"bridge", "evidence", "safety"}));
    CHECK(GateLinkNames(true) == (S{"evidence", "safety"}));
  });
  test("T-OB-U2", [&] {  // in observe the default needs evidence and safety, and the bridge cannot be asked for
    using pail_deploy_guard::GateLinkNames;
    using pail_deploy_guard::ParseLinkGuardRequire;
    using S = std::vector<std::string>;
    S out; std::string err;
    CHECK(ParseLinkGuardRequire("", GateLinkNames(true), &out, &err) && out == (S{"evidence", "safety"}));
    CHECK(ParseLinkGuardRequire("evidence", GateLinkNames(true), &out, &err) && out == S{"evidence"});
    for (const char * bad : {"bridge", "bridge,evidence", "evidence,bridge"}) {
      err.clear(); CHECK(!ParseLinkGuardRequire(bad, GateLinkNames(true), &out, &err));
      CHECK(err.find("PAIL_LINK_GUARD_REQUIRE") != std::string::npos && err.find("evidence,safety") != std::string::npos);
    }
    CHECK(ParseLinkGuardRequire("bridge", GateLinkNames(false), &out, &err) && out == S{"bridge"});  // enforce: as before
  });
  test("T-OB-U3", [&] {  // "serving": inputs always; outputs only where a listener exists by design
    using pail_deploy_guard::GateIoServing;
    // (observe, cmd, evidence, safety, inputs_fresh, safe, permit)
    CHECK(GateIoServing(false, true, true, true, true, true, true));
    CHECK(!GateIoServing(false, false, true, true, true, true, true));
    CHECK(!GateIoServing(false, true, false, true, true, true, true));
    CHECK(!GateIoServing(false, true, true, false, true, true, true));
    CHECK(!GateIoServing(false, true, true, true, false, true, true));
    CHECK(!GateIoServing(false, true, true, true, true, false, true));
    CHECK(!GateIoServing(false, true, true, true, true, true, false));
    for (int outputs = 0; outputs < 4; ++outputs) {  // observe: the two outputs do not matter
      const bool safe = outputs & 1, permit = outputs & 2;
      CHECK(GateIoServing(true, true, true, true, true, safe, permit));
      CHECK(!GateIoServing(true, false, true, true, true, safe, permit));
      CHECK(!GateIoServing(true, true, false, true, true, safe, permit));
      CHECK(!GateIoServing(true, true, true, false, true, safe, permit));
      CHECK(!GateIoServing(true, true, true, true, false, safe, permit));
    }
  });

  printf("%s: %d checks, %d failures\n", failures ? "FAIL" : "PASS", checks, failures);
  return failures ? 1 : 0;
}
