// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// 0.2.11: the seam between test_gate_links and the gate node (link guard, unheard output).
//
// Included after the node source (PAIL_PEP_GATE_UNDER_TEST). Before the feature exists these bodies use only what
// the node already has and return fixed markers, so the battery compiles and fails on its assertions. After it
// exists only the bodies marked SEAM change; the battery is locked (its hash is recorded).
#pragma once

#include <atomic>
#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <vector>

// Records what the gate asks of and tells the issuer, in order.
struct LinkProvider : pail_pep_gate::ITokenProvider {
  std::string status = "NO_TOKEN";
  std::atomic<int> lookups{0}, sync_blocks{0}, completions{0}, seq{0};
  std::mutex mu;
  struct Stop { std::string chain, token, reason, detail; int order; };
  std::vector<Stop> stops;
  int completion_order = -1;
  pail_pep_gate::ActiveTokenView GetActiveToken(const std::string &) override {
    lookups.fetch_add(1);
    pail_pep_gate::ActiveTokenView v; v.ok = false; v.status = status; return v;
  }
  bool ReportDecision(const std::string &, const std::string &, const std::string &, const std::string &decision,
                      const std::string &, bool done, bool, const std::string &) override {
    if (done) { std::lock_guard<std::mutex> lock(mu); completion_order = seq.fetch_add(1); completions.fetch_add(1); }
    else if (decision != "PERMIT") sync_blocks.fetch_add(1);
    return true;
  }
  bool ReportStop(const std::string &, const std::string &chain, const std::string &token, const std::string &reason,
                  const std::string &detail, const std::string &, int64_t) override {
    std::lock_guard<std::mutex> lock(mu);
    stops.push_back({chain, token, reason, detail, seq.fetch_add(1)});
    return true;
  }
  std::string Attest(const std::string &, const std::string &, const std::string &, const std::string &) override { return "OK"; }
  size_t n() { std::lock_guard<std::mutex> lock(mu); return stops.size(); }
};

struct LinkProbe {
  // A fresh session and a recording provider; `held`: a permit is held (a step of `duration` s is running).
  static LinkProvider *fresh(PepGateNode &node, bool held, double duration = 10.0, int64_t ttl_ms = 60000) {
    using namespace pail_pep_gate;
    SessionConfig c; SessionPolicy p; p.human_safety_enabled = false;
    node.stop_worker_.reset();  // bound to the provider they were built with
    node.step_worker_.reset();
    node.session_ = std::make_unique<GateSession>(c, p, Keyring{});
    auto provider = std::make_unique<LinkProvider>(); auto *observed = provider.get();
    node.token_provider_ = std::move(provider);
    node.stop_worker_ = std::make_unique<StopReportWorker>(*node.token_provider_, StopReportWorker::Hooks{});
    node.step_worker_ = std::make_unique<StepReportWorker>(*node.token_provider_, StepReportWorker::Hooks{});
    if (held) {
      // As on a robot: the lookup that granted the permit answered OK, and the session keeps that answer. With a
      // session that holds no answer, any refusal would end the held permit and "this refusal is about the held
      // permit" (GateDecision::ends_hold) would not be measured (found by mutation, 2026-12-23).
      ActiveTokenView granted; granted.ok = true; granted.status = "OK"; granted.chain_id = "link-chain"; granted.token_id = "link-token";
      node.session_->SetTokenView(granted);
      auto in = node.session_->PrepareInputs(GatePath::Command, nullptr, WallNowMs());
      in.verify_ok = true; in.token_info.chain_id = "link-chain"; in.token_info.token_id = "link-token";
      in.token_info.consumption_key = "link-key"; in.token_info.max_duration_sec = duration;
      in.token_info.not_after_unix_ms = WallNowMs() + ttl_ms; in.token_info.subgraph_snapshot_hash = std::string(32, 'a');
      GateDecision d; d.state = "PERMIT"; d.reason = "OK"; d.enter_permit = true; d.begin_step = true;
      node.session_->ApplyDecision(d, in);
    }
    return observed;
  }
  static void command(PepGateNode &n, double x = 0.05) {
    auto m = std::make_shared<geometry_msgs::msg::Twist>(); m->linear.x = x; n.on_cmd_vel(m);
  }
  static void recheck(PepGateNode &n) { n.on_permit_recheck(); }
  static void step_timer(PepGateNode &n) { n.on_step_timer(); }
  static bool permit_active(const PepGateNode &n) { return n.session_->permit_active(); }
  static bool step_active(const PepGateNode &n) { return n.session_->step_active(); }
  static size_t safe_subscribers(const PepGateNode &n) { return n.safe_pub_->get_subscription_count(); }
  static size_t evidence_publishers(const PepGateNode &n) { return n.evidence_sub_->get_publisher_count(); }
  static size_t safety_publishers(const PepGateNode &n) { return n.safety_sub_->get_publisher_count(); }
  static std::string last_reason(const PepGateNode &n) { return n.last_status_reason_; }
  static std::string last_state(const PepGateNode &n) { return n.last_status_state_; }
  static uint64_t decisions(const PepGateNode &n) { return n.status_decision_seq_; }
  static uint64_t permits_published(const PepGateNode &n) { return n.status_permit_publish_seq_; }
  static void heartbeat(PepGateNode &n) { n.on_permit_heartbeat(); }
  static std::map<std::string, std::string> status(const PepGateNode &n) {
    std::map<std::string, std::string> m;
    for (const auto &kv : n.status_snapshot()) m[kv.first] = kv.second;
    return m;
  }
  // ---- SEAM: these four bodies were stubs until the feature existed (2026-12-23) ----
  // One run of what the 1 s timer does for the link guard, at `now_s` seconds since the start.
  static void link_tick(PepGateNode &n, int64_t now_s) { PepGateNode::SessionLock lock(n); n.link_guard_tick(now_s); }
  // The node asked to be started again (main() turns this into exit 75).
  static bool relink_requested(const PepGateNode &n) { return n.relink_requested(); }
  // One run of what the 1 s timer does about an output nobody hears.
  static void unheard_tick(PepGateNode &n) { n.on_unheard_timer(); }
  // How many log lines the gate wrote about an unheard output.
  static uint64_t unheard_logged(const PepGateNode &n) { return n.unheard_log_lines_; }
  // ---- SEAM (to-do row 129, 2026-12-26): a stand-in until the node kept its mode for the two link rules ----
  // The node decided, at its start, that it runs in the observe (tap) arrangement.
  static bool observe(const PepGateNode &n) { return n.observe_; }
  // What the 1 s report would say for "serving" now (review finding 2: the node's own answer, not the rule alone).
  static bool serving(PepGateNode &n) { PepGateNode::SessionLock lock(n); return n.io_serving(pail_robotops::MonoNS(), n.io_counts()); }
  // The evidence and safety inputs arrived `age_ms` ago (the node is not spun in this battery).
  static void inputs_arrived(PepGateNode &n, int64_t age_ms) {
    PepGateNode::SessionLock lock(n);
    n.evidence_rx_ns_ = n.safety_rx_ns_ = pail_robotops::MonoNS() - age_ms * 1000000LL;
  }
  static size_t command_publishers(const PepGateNode &n) { return n.cmd_sub_->get_publisher_count(); }
  static size_t permit_subscribers(const PepGateNode &n) { return n.permit_pub_->get_subscription_count(); }
};
