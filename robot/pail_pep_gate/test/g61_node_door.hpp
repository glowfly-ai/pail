// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// G61 (0.2.8): the seam between test_g61_background_fetch and the gate node.
//
// Included after the node source (PAIL_PEP_GATE_UNDER_TEST). Before the feature exists these bodies use
// only what the node already has and return fixed markers, so the battery compiles and fails on its
// assertions. After it exists only these bodies change; the battery is locked
// (its hash is recorded; each change to this seam is recorded with the reason).
#pragma once

#include <cstdint>
#include <map>
#include <string>

struct G61NodeView {
  std::string fetch_mode;
  bool verify_cache{false};
  int64_t max_age_ms{0};
  uint64_t sync_fetches{0};
  uint64_t bg_fetches{0};
  int64_t last_fetch_age_ms{-1};
  uint64_t verify_hits{0};
};

struct G61Probe {
  static void command(PepGateNode &n, const geometry_msgs::msg::Twist::SharedPtr &m) { n.on_cmd_vel(m); }
  static void step_timer(PepGateNode &n) { n.on_step_timer(); }
  // The robot's own report that the active step is done, as the /pail/step_complete subscription delivers it.
  static void step_complete(PepGateNode &n, const pail_msgs::msg::StepComplete::SharedPtr &m) { n.on_step_complete(m); }
  static void recheck(PepGateNode &n) { n.on_permit_recheck(); }
  // One run of the background fetch timer's body.
  static void fetch_tick(PepGateNode &n) {
    n.force_fetch_.store(true);
    n.on_fetch_tick();
  }
  static bool fetch_requested(const PepGateNode &n) { return n.fetch_now_.load(); }
  // One run of the timer's body as the timer makes it (not forced): it looks up only when a lookup is due.
  static void tick(PepGateNode &n) { n.on_fetch_tick(); }
  // The gate keeps a token it consumed and waits for the next one (atomic: readable while the gate spins).
  static bool awaiting_next(const PepGateNode &n) { return n.awaiting_next_token_.load(); }
  // Completion reports the gate has read as confirmed (atomic).
  static uint64_t confirmations(const PepGateNode &n) { return n.step_confirmations_.load(); }
  // What the step report worker calls when the robot agent confirmed a completion report.
  static void report_confirmed(PepGateNode &n) { n.on_step_report_confirmed(); }
  // The second half of that hook alone (it reads awaiting_next_token_, then writes fetch_now_): the write
  // arriving after the lookup thread has already taken in the next token.
  static void late_hook_write(PepGateNode &n) { n.fetch_now_.store(true); }
  // Ages the kept answer by `ms` (test hook for the freshness rule).
  static void age_view(PepGateNode &n, int64_t ms) { n.fetched_at_mono_ns_ -= ms * 1000000LL; }
  static bool permit_active(const PepGateNode &n) { return n.session_->permit_active(); }
  static G61NodeView view(const PepGateNode &n) {
    G61NodeView v;
    v.fetch_mode = n.token_fetch_mode_;
    v.verify_cache = n.token_verify_cache_;
    v.max_age_ms = n.token_view_max_age_ms_;
    v.sync_fetches = n.sync_fetches_;
    v.bg_fetches = n.bg_fetches_;
    v.last_fetch_age_ms =
        n.fetched_at_mono_ns_ == 0 ? -1 : (pail_robotops::MonoNS() - n.fetched_at_mono_ns_) / 1000000LL;
    v.verify_hits = n.session_->verify_cache_stats().hits;
    return v;
  }
  static std::map<std::string, std::string> status_fields(const PepGateNode &n) {
    std::map<std::string, std::string> m;
    for (const auto &kv : n.status_snapshot()) m[kv.first] = kv.second;
    return m;
  }
  // The executor main() would choose for this node.
  static bool wants_multithreaded(const PepGateNode &n) { return n.fetch_mode_background(); }
};
