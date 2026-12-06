// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
//
// test_step_report_worker — the report that a step completed is sent off the gate's executor thread, resent under
// the same identity until it is confirmed, and held in a bounded queue; a warning is logged only when a report stays
// unconfirmed for long. std-only (L1 tier): no rclcpp, no grpc.
//
// Fail-first: before this worker the node made one synchronous attempt on its executor thread under the 50 ms
// command-path deadline; on a Raspberry Pi the issuer's confirmation takes about 0.3 s, so every normal completion
// logged "not confirmed" (0.2.4: 14 of 23, 0.2.5: 9 of 9, 0.2.6 candidate: 5 of 5).

#include <atomic>
#include <chrono>
#include <cstdio>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "pail_pep_gate/step_report_worker.hpp"

namespace {

int g_failures = 0;
void Row(const char *name, bool ok, const std::string &note) {
  if (!ok) {
    std::fprintf(stderr, "  FAIL [%s] %s\n", name, note.c_str());
    ++g_failures;
  } else {
    std::printf("  ok   [%s] %s\n", name, note.c_str());
  }
}

struct Call {
  std::string chain, token, detail, id;
};

struct StepProvider : pail_pep_gate::ITokenProvider {
  std::atomic<int> fail_first{0};
  std::atomic<bool> always_fail{false};
  std::atomic<int> block_ms{0};
  std::atomic<int> other_calls{0};
  mutable std::mutex mu;
  std::vector<Call> calls;
  std::vector<Call> delivered;

  pail_pep_gate::ActiveTokenView GetActiveToken(const std::string &) override { return {}; }
  bool ReportDecision(const std::string &, const std::string &, const std::string &, const std::string &,
                      const std::string &, bool, bool, const std::string &) override {
    other_calls.fetch_add(1);  // the worker must not use the unidentified call
    return true;
  }
  std::string Attest(const std::string &, const std::string &, const std::string &, const std::string &) override {
    return "OK";
  }
  pail_pep_gate::ReportOutcome ReportStepCompleteOutcome(const std::string &, const std::string &chain,
                                                         const std::string &token, const std::string &detail,
                                                         const std::string &id) override {
    if (block_ms.load() > 0) std::this_thread::sleep_for(std::chrono::milliseconds(block_ms.load()));
    Call c{chain, token, detail, id};
    std::lock_guard<std::mutex> lock(mu);
    calls.push_back(c);
    if (chain == "bad") return pail_pep_gate::ReportOutcome::TerminalUnconfirmed;
    if (always_fail.load()) return pail_pep_gate::ReportOutcome::Retry;
    if (fail_first.load() > 0) {
      fail_first.fetch_sub(1);
      return pail_pep_gate::ReportOutcome::Retry;
    }
    delivered.push_back(c);
    return pail_pep_gate::ReportOutcome::Confirmed;
  }
  std::size_t n_calls() const { std::lock_guard<std::mutex> lock(mu); return calls.size(); }
  std::size_t n_delivered() const { std::lock_guard<std::mutex> lock(mu); return delivered.size(); }
};

template <class Pred>
bool wait_until(Pred pred, int max_ms) {
  const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(max_ms);
  while (std::chrono::steady_clock::now() < end) {
    if (pred()) return true;
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
  return pred();
}

pail_pep_gate::StepReport Step(const std::string &chain) {
  pail_pep_gate::StepReport r;
  r.robot_id = "robot-1";
  r.chain_id = chain;
  r.token_id = "tok-" + chain;
  r.detail = "step_complete:duration";
  return r;
}

// SR1: same identity until confirmed; the unidentified call is never used.
void resends_same_identity() {
  StepProvider p;
  p.fail_first = 2;
  pail_pep_gate::StepReportWorker w(p, {}, 64, std::chrono::milliseconds(5), std::chrono::milliseconds(20), std::chrono::milliseconds(60000));
  w.Enqueue(Step("c1"));
  const bool done = wait_until([&] { return p.n_delivered() == 1; }, 2000);
  std::lock_guard<std::mutex> lock(p.mu);
  bool same = p.calls.size() == 3 && !p.calls[0].id.empty();
  for (const auto &c : p.calls) same = same && c.id == p.calls[0].id;
  Row("step_worker_resends_same_identity_until_confirmed", done && same && p.other_calls.load() == 0,
      "calls=" + std::to_string(p.calls.size()) + " other=" + std::to_string(p.other_calls.load()));
}

// SR2: a report the receiver refuses for good is given up at once.
void gives_up_a_refused_report() {
  StepProvider p;
  std::atomic<int> rejected{0};
  pail_pep_gate::StepReportWorker::Hooks hooks;
  hooks.on_rejected = [&](const pail_pep_gate::StepReport &, int) { rejected.fetch_add(1); };
  pail_pep_gate::StepReportWorker w(p, hooks, 64, std::chrono::milliseconds(5), std::chrono::milliseconds(20), std::chrono::milliseconds(60000));
  w.Enqueue(Step("bad"));
  w.Enqueue(Step("c2"));
  const bool done = wait_until([&] { return p.n_delivered() == 1 && rejected.load() == 1; }, 2000);
  std::this_thread::sleep_for(std::chrono::milliseconds(60));
  Row("step_worker_gives_up_a_refused_report", done && p.n_calls() == 2, "calls=" + std::to_string(p.n_calls()));
}

// SR3: Enqueue never waits for the link.
void enqueue_does_not_block() {
  StepProvider p;
  p.block_ms = 300;
  pail_pep_gate::StepReportWorker w(p, {}, 64, std::chrono::milliseconds(5), std::chrono::milliseconds(20), std::chrono::milliseconds(60000));
  const auto t0 = std::chrono::steady_clock::now();
  for (int i = 0; i < 5; ++i) w.Enqueue(Step("c" + std::to_string(i)));
  const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
  Row("step_worker_enqueue_does_not_block", ms < 50, "enqueue of 5 took " + std::to_string(ms) + " ms");
  w.Stop();
}

// SR4: a full queue gives up its oldest report and says so.
void bounded_queue_drops_oldest() {
  StepProvider p;
  p.always_fail = true;
  std::vector<std::string> dropped;
  std::mutex mu;
  pail_pep_gate::StepReportWorker::Hooks hooks;
  hooks.on_dropped = [&](const pail_pep_gate::StepReport &r, int) { std::lock_guard<std::mutex> l(mu); dropped.push_back(r.chain_id); };
  pail_pep_gate::StepReportWorker w(p, hooks, 2, std::chrono::milliseconds(5), std::chrono::milliseconds(20), std::chrono::milliseconds(60000));
  w.Enqueue(Step("a"));
  w.Enqueue(Step("b"));
  w.Enqueue(Step("c"));
  std::lock_guard<std::mutex> l(mu);
  Row("step_worker_bounded_queue_drops_oldest", dropped.size() == 1 && dropped[0] == "a" && w.pending() == 2,
      "dropped=" + std::to_string(dropped.size()) + " pending=" + std::to_string(w.pending()));
}

// SR5: no warning for a report confirmed after a few quick resends; one warning for a report unconfirmed past warn_after.
void warns_only_when_long_unconfirmed() {
  {
    StepProvider p;
    p.fail_first = 2;
    std::atomic<int> warned{0};
    pail_pep_gate::StepReportWorker::Hooks hooks;
    hooks.on_unconfirmed = [&](const pail_pep_gate::StepReport &, int) { warned.fetch_add(1); };
    pail_pep_gate::StepReportWorker w(p, hooks, 64, std::chrono::milliseconds(5), std::chrono::milliseconds(20), std::chrono::milliseconds(200));
    w.Enqueue(Step("quick"));
    wait_until([&] { return p.n_delivered() == 1; }, 2000);
    Row("step_worker_no_warning_for_a_quick_confirmation", warned.load() == 0, "warned=" + std::to_string(warned.load()));
  }
  {
    StepProvider p;
    p.always_fail = true;
    std::atomic<int> warned{0};
    pail_pep_gate::StepReportWorker::Hooks hooks;
    hooks.on_unconfirmed = [&](const pail_pep_gate::StepReport &, int) { warned.fetch_add(1); };
    pail_pep_gate::StepReportWorker w(p, hooks, 64, std::chrono::milliseconds(5), std::chrono::milliseconds(20), std::chrono::milliseconds(150));
    w.Enqueue(Step("slow"));
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    const int before = warned.load();
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    const int after = warned.load();
    Row("step_worker_warns_once_when_long_unconfirmed", before == 0 && after == 1,
        "before=" + std::to_string(before) + " after=" + std::to_string(after));
  }
}

// The defaults the node uses: a step report is retried from 200 ms up to 2 s and warned about after 30 s.
void defaults() {
  StepProvider p;
  pail_pep_gate::StepReportWorker w(p, {});
  Row("step_worker_defaults", w.capacity() == 64 && w.warn_after() == std::chrono::milliseconds(30000), "capacity/warn_after");
}

// SR6 (review finding 2): the node asks whether a token's completion is still on its way, so that a command arriving
// before the issuer heard of it is not reported again as a replay (ERR_TOKEN_CONSUMED). Held while queued, not after.
void holds_a_queued_token() {
  StepProvider p;
  p.fail_first = 3;
  pail_pep_gate::StepReportWorker w(p, {}, 64, std::chrono::milliseconds(20), std::chrono::milliseconds(40), std::chrono::milliseconds(60000));
  w.Enqueue(Step("h1"));
  const bool held = w.Holds("tok-h1") && !w.Holds("tok-other") && !w.Holds("");
  const bool done = wait_until([&] { return p.n_delivered() == 1; }, 2000);
  const bool released = wait_until([&] { return !w.Holds("tok-h1"); }, 500);
  Row("step_worker_holds_a_queued_token_until_confirmed", held && done && released,
      std::string("held=") + (held ? "1" : "0") + " released=" + (released ? "1" : "0"));
}

// SR7 (review finding 1): one mapping from the transport's answer to the worker's outcome. A receipt that says the
// issuer refused this very report for good (terminal), or a caller error the receiver names (refused), is given up;
// only an unanswered or not-yet-applied report is resent.
void outcome_mapping() {
  using pail_pep_gate::ReportOutcome;
  using pail_pep_gate::ReportOutcomeOf;
  const bool ok = ReportOutcomeOf(true, false, false) == ReportOutcome::Confirmed &&
                  ReportOutcomeOf(false, true, false) == ReportOutcome::TerminalUnconfirmed &&
                  ReportOutcomeOf(false, false, true) == ReportOutcome::TerminalUnconfirmed &&
                  ReportOutcomeOf(false, true, true) == ReportOutcome::TerminalUnconfirmed &&
                  ReportOutcomeOf(false, false, false) == ReportOutcome::Retry;
  Row("report_outcome_mapping_terminal_and_refused_give_up", ok, "confirmed/terminal/refused/retry");
}

}  // namespace

int main() {
  std::printf("---- step_report_worker\n");
  resends_same_identity();
  gives_up_a_refused_report();
  enqueue_does_not_block();
  bounded_queue_drops_oldest();
  warns_only_when_long_unconfirmed();
  defaults();
  holds_a_queued_token();
  outcome_mapping();
  std::printf("---- step_report_worker: %d failure(s)\n", g_failures);
  return g_failures == 0 ? 0 : 1;
}
