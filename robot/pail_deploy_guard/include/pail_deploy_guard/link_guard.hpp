// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
//
// When a program that misses a link it needs leaves, to be started again by its service manager.
//
// With SROS 2 two programs exchange nothing until their handshake has finished, and a handshake that did not finish is
// not tried again by the middleware. A program that is started again meets every other program afresh. So a program
// that needs a link (the gate needs the bridge to hear its output) and does not have it for a while leaves with
// kExitRelink; systemd (Restart=on-failure) or the container's restart policy starts it again.
//
// The rule, with the numbers measured on a TurtleBot3 (2026-12-23):
//  - wait 90 s while the links were never complete in this boot (a whole robot coming up took up to 88 s),
//    45 s once they were (another program coming back after its own restart took up to 34 s);
//  - the third wait is twice as long; after three times it does not leave again and reminds once a minute;
//  - ten seconds of complete links clear the count;
//  - never while a permit is live; never when the count cannot be stored (it could not stop at three then).
// This class holds the rule only: the caller hands in the time, the links and the permit, stores the state and leaves.
#pragma once
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace pail_deploy_guard {

constexpr int kExitRelink = 75;  // sysexits.h EX_TEMPFAIL: started again by Restart=on-failure (78 is not)

struct LinkGuardState {
  std::string boot_id;          // the boot this state belongs to
  int attempts = 0;             // how often the program left for this trouble (0..3)
  bool seen_complete = false;   // the links were complete at least once in this boot
};

enum class LinkAction { Continue, Restart, GaveUp };

class LinkGuard {
 public:
  static constexpr int kBootWait = 90, kKnownWait = 45, kMaxAttempts = 3, kSettle = 10, kRemind = 60;  // seconds

  LinkGuard(bool enabled, LinkGuardState loaded, bool writable) : on_(enabled), writable_(writable), s_(loaded) {}

  // Called once a second. now_s: seconds since the program started (monotonic). all: every needed link is there.
  // live: a permit is live. Restart: store state() and leave with kExitRelink. GaveUp: say so (once a minute).
  LinkAction update(int64_t now_s, bool all, bool live) {
    if (!on_) { return LinkAction::Continue; }
    if (all) {
      if (complete_since_ < 0) { complete_since_ = now_s; }
      if (now_s - complete_since_ >= kSettle && (s_.attempts != 0 || !s_.seen_complete)) {
        s_.attempts = 0; s_.seen_complete = true; dirty_ = true;
      }
      missing_since_ = -1; stuck_ = false; reminded_ = -1;
      return LinkAction::Continue;
    }
    complete_since_ = -1;
    if (missing_since_ < 0) { missing_since_ = now_s; }
    if (live || leaving_) { return LinkAction::Continue; }
    if (s_.attempts >= kMaxAttempts) {
      // The start that used the last try gets the usual wait before the program says that it is stuck: one second
      // after a start every link is still missing, and a third start that repairs the links must not be called
      // stuck first (found on the robot, 2026-12-23).
      if (now_s - missing_since_ < base_wait_s()) { return LinkAction::Continue; }
      if (reminded_ >= 0 && now_s - reminded_ < kRemind) { return LinkAction::Continue; }
      reminded_ = now_s; stuck_ = true;
      return LinkAction::GaveUp;
    }
    if (!writable_) { return LinkAction::Continue; }
    if (now_s - missing_since_ < wait_s()) { return LinkAction::Continue; }
    ++s_.attempts; dirty_ = true; leaving_ = true;
    return LinkAction::Restart;
  }

  const LinkGuardState & state() const { return s_; }
  bool dirty() { const bool d = dirty_; dirty_ = false; return d; }  // state() changed since the last call
  int base_wait_s() const { return s_.seen_complete ? kKnownWait : kBootWait; }
  int wait_s() const { return base_wait_s() * (s_.attempts == 2 ? 2 : 1); }
  int64_t missing_for(int64_t now_s) const { return missing_since_ < 0 ? 0 : now_s - missing_since_; }
  bool enabled() const { return on_; }
  bool writable() const { return writable_; }
  bool gave_up() const { return on_ && stuck_; }  // it said so (GaveUp) and the links have not come since
  void set_unwritable() { writable_ = false; leaving_ = false; }  // the state could not be stored: stay

 private:
  bool on_, writable_;
  LinkGuardState s_;
  bool dirty_ = false, leaving_ = false, stuck_ = false;
  int64_t missing_since_ = -1, complete_since_ = -1, reminded_ = -1;
};

// ---- the stored state: one line "v1 <boot_id> <attempts> <seen_complete 0|1>" ----

struct LinkGuardLoad {
  LinkGuardState state;
  bool usable = false;  // false: the boot is not known, so a stored count could belong to any boot: never leave
};

inline std::string ReadBootId(const std::string & path = "/proc/sys/kernel/random/boot_id") {
  std::ifstream f(path);
  std::string id;
  f >> id;
  return id;
}

// A file of another boot, a broken file and no file all give the empty state of this boot.
inline LinkGuardLoad LoadLinkGuardState(const std::string & path, const std::string & boot_id) {
  LinkGuardLoad r;
  if (boot_id.empty()) { return r; }
  r.usable = true;
  r.state.boot_id = boot_id;
  std::ifstream f(path);
  std::string line, v, id, extra;
  if (!f || !std::getline(f, line)) { return r; }
  std::istringstream in(line);
  int attempts = -1, seen = -1;
  if (!(in >> v >> id >> attempts >> seen) || (in >> extra)) { return r; }
  if (v != "v1" || id != boot_id || attempts < 0 || attempts > LinkGuard::kMaxAttempts || (seen != 0 && seen != 1)) { return r; }
  r.state.attempts = attempts;
  r.state.seen_complete = seen == 1;
  return r;
}

// Written beside the file and renamed over it, so a reader never sees half a line.
inline bool SaveLinkGuardState(const std::string & path, const LinkGuardState & s) {
  const std::string tmp = path + ".tmp";
  {
    std::ofstream f(tmp, std::ios::trunc);
    if (!f) { return false; }
    f << "v1 " << s.boot_id << ' ' << s.attempts << ' ' << (s.seen_complete ? 1 : 0) << '\n';
    f.flush();
    if (!f) { std::remove(tmp.c_str()); return false; }
  }
  if (std::rename(tmp.c_str(), path.c_str()) != 0) { std::remove(tmp.c_str()); return false; }
  return true;
}

// named: PAIL_LINK_GUARD_STATE. runtime_dir: RUNTIME_DIRECTORY as systemd sets it (the first of a ':' list).
inline std::string LinkGuardStatePath(const std::string & component, const std::string & named, const std::string & runtime_dir) {
  if (!named.empty()) { return named; }
  if (!runtime_dir.empty()) { return runtime_dir.substr(0, runtime_dir.find(':')) + "/link_guard.state"; }
  return "/tmp/pail-" + component + "-link_guard.state";
}

// ---- what the programs say, to the letter: the robot tests and the guides look for these lines ----
// prefix: "PAIL_GATE" or "PAIL_BRIDGE".

inline std::string LinkGuardRelinkLine(const std::string & prefix, int attempt, const std::string & missing, int64_t waited_s) {
  return prefix + "_RELINK attempt=" + std::to_string(attempt) + "/" + std::to_string(LinkGuard::kMaxAttempts) + " missing=" + missing +
         " waited_s=" + std::to_string(waited_s) + " — leaving to be started again (exit " + std::to_string(kExitRelink) + ")";
}
inline std::string LinkGuardStuckLine(const std::string & prefix, const std::string & missing) {
  return prefix + "_LINK_STUCK missing=" + missing + " attempts=" + std::to_string(LinkGuard::kMaxAttempts) +
         " — not trying again; start the missing program or restart the robot's programs";
}
inline std::string LinkGuardOkLine(const std::string & prefix, int after_attempts) {
  return prefix + "_LINK_OK after_attempts=" + std::to_string(after_attempts);
}
inline std::string LinkGuardOffLine(const std::string & prefix, const std::string & why) {
  return prefix + "_LINK_GUARD off (" + why + ")";
}

// ---- the two settings ----

// PAIL_LINK_GUARD: "" or "on" = on, "off" = off (the program only reports). Anything else: false and *error.
inline bool ParseLinkGuardSwitch(const std::string & text, bool * on, std::string * error) {
  if (text.empty() || text == "on") { *on = true; return true; }
  if (text == "off") { *on = false; return true; }
  *error = "PAIL_LINK_GUARD=" + text + " (want on or off)";
  return false;
}

// PAIL_LINK_GUARD_REQUIRE: a comma list out of `known` (the links this program can watch). "" = all of them.
// *out comes in the order of `known`, each name once. A name that is not known, or an empty one: false and *error.
inline bool ParseLinkGuardRequire(const std::string & text, const std::vector<std::string> & known, std::vector<std::string> * out,
                                  std::string * error) {
  if (text.empty()) { *out = known; return true; }
  std::vector<bool> want(known.size(), false);
  size_t at = 0;
  for (;;) {
    const size_t comma = text.find(',', at);
    const std::string name = text.substr(at, comma == std::string::npos ? std::string::npos : comma - at);
    size_t i = 0;
    while (i < known.size() && known[i] != name) { ++i; }
    if (i == known.size()) {
      std::string list;
      for (const auto & k : known) { list += (list.empty() ? "" : ",") + k; }
      *error = "PAIL_LINK_GUARD_REQUIRE=" + text + " (want names out of " + list + ", separated by commas)";
      return false;
    }
    want[i] = true;
    if (comma == std::string::npos) { break; }
    at = comma + 1;
  }
  out->clear();
  for (size_t i = 0; i < known.size(); ++i) { if (want[i]) { out->push_back(known[i]); } }
  return true;
}

// ---- the gate's links by its mode (to-do row 129) ----

// The links the gate can need. In the observe (tap) arrangement nothing subscribes the gate's output by design: the
// bridge is not installed, the base reads the commands itself and the gate only listens and records. So the bridge
// is not a link there, and a list that names it is a wrong configuration.
inline std::vector<std::string> GateLinkNames(bool observe) {
  return observe ? std::vector<std::string>{"evidence", "safety"} : std::vector<std::string>{"bridge", "evidence", "safety"};
}

// "serving" of the gate's 1 s report. Inputs: a command publisher, and evidence and safety that arrived within the
// last 2 s (inputs_fresh). Outputs (a subscriber of /safe_cmd_vel and one of the permit): only where a listener
// exists by design, that is in the enforce chain.
inline bool GateIoServing(bool observe, bool cmd, bool evidence, bool safety, bool inputs_fresh, bool safe, bool permit) {
  return cmd && evidence && safety && inputs_fresh && (observe || (safe && permit));
}

// The needed links that are not there, as "a,b" in the order of `needed`; "" when all are. A link that `present` does
// not name counts as missing.
inline std::string LinkGuardMissing(const std::vector<std::string> & needed, const std::map<std::string, bool> & present) {
  std::string missing;
  for (const auto & n : needed) {
    const auto it = present.find(n);
    if (it == present.end() || !it->second) { missing += (missing.empty() ? "" : ",") + n; }
  }
  return missing;
}

}  // namespace pail_deploy_guard
