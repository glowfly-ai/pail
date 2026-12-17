// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
//
// test_stop_report_worker — the report of a stop that a recheck decided is sent off the caller's
// thread, resent under the same identity and decision time until it is confirmed, and held in a
// bounded queue. std-only (L1 tier): no rclcpp, no grpc.
//
// Fail-first: before this worker the node made one synchronous attempt on its executor thread and
// forgot the report when it was not confirmed.

#include <atomic>
#include <chrono>
#include <cstdio>
#include <stdexcept>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "pail_pep_gate/stop_report_worker.hpp"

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
  std::string chain, token, reason, detail, id;
  int64_t decided{0};
  std::chrono::steady_clock::time_point at;
};

// A provider whose agent link drops the first `fail_first` stop reports, can refuse all of them, and
// can take `block_ms` per call (a link that answers late).
struct StopProvider : pail_pep_gate::ITokenProvider {
  std::atomic<int> fail_first{0};
  std::atomic<bool> always_fail{false};
  std::atomic<int> block_ms{0};
  std::atomic<int> other_calls{0};
  mutable std::mutex mu;
  std::vector<Call> calls;      // every ReportStop attempt, in order
  std::vector<Call> delivered;  // confirmed ones, in order

  pail_pep_gate::ActiveTokenView GetActiveToken(const std::string &) override { return {}; }
  bool ReportDecision(const std::string &, const std::string &, const std::string &, const std::string &,
                      const std::string &, bool, bool, const std::string &) override {
    other_calls.fetch_add(1);  // the worker must not use the unidentified call
    return true;
  }
  std::string Attest(const std::string &, const std::string &, const std::string &, const std::string &) override {
    return "OK";
  }
  bool ReportStop(const std::string &, const std::string &chain, const std::string &token, const std::string &reason,
                  const std::string &detail, const std::string &id, int64_t decided) override {
    if (block_ms.load() > 0) std::this_thread::sleep_for(std::chrono::milliseconds(block_ms.load()));
    Call c{chain, token, reason, detail, id, decided, std::chrono::steady_clock::now()};
    std::lock_guard<std::mutex> lock(mu);
    calls.push_back(c);
    if (always_fail.load()) return false;
    if (fail_first.load() > 0) {
      fail_first.fetch_sub(1);
      return false;
    }
    delivered.push_back(c);
    return true;
  }
  std::size_t n_calls() const { std::lock_guard<std::mutex> lock(mu); return calls.size(); }
  std::size_t n_delivered() const { std::lock_guard<std::mutex> lock(mu); return delivered.size(); }
};

// A receiver that refuses the reports of chain "bad" for good (a caller error no resend can change), and a
// link whose first `throw_first` calls throw.
struct JudgingProvider : StopProvider {
  std::atomic<int> throw_first{0};
  pail_pep_gate::ReportOutcome ReportStopOutcome(const std::string &robot, const std::string &chain, const std::string &token,
                                                 const std::string &reason, const std::string &detail, const std::string &id,
                                                 int64_t decided) override {
    if (throw_first.load() > 0) {
      throw_first.fetch_sub(1);
      { std::lock_guard<std::mutex> lock(mu); calls.push_back(Call{chain, token, reason, detail, id, decided, std::chrono::steady_clock::now()}); }
      throw std::runtime_error("link fault");
    }
    if (chain == "bad") {
      std::lock_guard<std::mutex> lock(mu);
      calls.push_back(Call{chain, token, reason, detail, id, decided, std::chrono::steady_clock::now()});
      return pail_pep_gate::ReportOutcome::TerminalUnconfirmed;
    }
    return ReportStop(robot, chain, token, reason, detail, id, decided) ? pail_pep_gate::ReportOutcome::Confirmed
                                                                         : pail_pep_gate::ReportOutcome::Retry;
  }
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

pail_pep_gate::StopReport Stop(const std::string &chain, int64_t decided = 1700000000123) {
  pail_pep_gate::StopReport r;
  r.robot_id = "robot-1";
  r.chain_id = chain;
  r.token_id = "tok-" + chain;
  r.reason_code = "ERR_NO_TOKEN";
  r.detail = "stop:issuer_answered_no_token";
  r.decided_unix_ms = decided;
  return r;
}

using ms = std::chrono::milliseconds;

}  // namespace

int main() {
  using pail_pep_gate::StopReport;
  using pail_pep_gate::StopReportWorker;

  // PAIL-CASE: stop_worker_enqueue_does_not_block
  {
    StopProvider p;
    p.block_ms = 300;
    StopReportWorker w(p, {}, 64, ms(5), ms(20));
    const auto t0 = std::chrono::steady_clock::now();
    w.Enqueue(Stop("a"));
    const auto took = std::chrono::duration_cast<ms>(std::chrono::steady_clock::now() - t0).count();
    const bool sent = wait_until([&] { return p.n_delivered() == 1; }, 2000);
    Row("stop_worker_enqueue_does_not_block", took < 50 && sent, "enqueue took " + std::to_string(took) + " ms while the link takes 300 ms; delivered=" + std::to_string(p.n_delivered()));
    w.Stop();
  }

  // PAIL-CASE: stop_worker_resends_same_identity_until_confirmed
  {
    StopProvider p;
    p.fail_first = 3;
    std::atomic<int> confirmed_attempts{0};
    StopReportWorker::Hooks h;
    h.on_confirmed = [&](const StopReport &, int attempts) { confirmed_attempts = attempts; };
    StopReportWorker w(p, h, 64, ms(5), ms(20));
    w.Enqueue(Stop("a", 1700000000456));
    // The worker counts the confirmation before it calls on_confirmed: wait for the hook's value too, then judge it.
    const bool done = wait_until([&] { return w.confirmed() == 1 && confirmed_attempts.load() != 0; }, 2000);
    bool same = p.calls.size() == 4;
    for (const auto &c : p.calls) same = same && !c.id.empty() && c.id == p.calls[0].id && c.decided == 1700000000456 && c.chain == "a" && c.detail == "stop:issuer_answered_no_token";
    Row("stop_worker_resends_same_identity_until_confirmed", done && same && confirmed_attempts == 4 && w.pending() == 0 && p.other_calls == 0,
        "calls=" + std::to_string(p.n_calls()) + " confirmed_after=" + std::to_string(confirmed_attempts.load()));
    w.Stop();
  }

  // PAIL-CASE: stop_worker_distinct_identities
  {
    StopProvider p;
    StopReportWorker w(p, {}, 64, ms(5), ms(20));
    w.Enqueue(Stop("a"));
    w.Enqueue(Stop("b"));
    const bool done = wait_until([&] { return p.n_delivered() == 2; }, 2000);
    Row("stop_worker_distinct_identities", done && p.delivered[0].id != p.delivered[1].id && p.delivered[0].chain == "a" && p.delivered[1].chain == "b",
        "two reports, two ids, in the order they were queued");
    w.Stop();
  }

  // PAIL-CASE: stop_worker_bounded_queue_drops_oldest
  {
    StopProvider p;
    p.always_fail = true;
    std::mutex mu;
    std::vector<std::string> dropped;
    StopReportWorker::Hooks h;
    h.on_dropped = [&](const StopReport &r, int) { std::lock_guard<std::mutex> lock(mu); dropped.push_back(r.chain_id); };
    StopReportWorker w(p, h, 4, ms(5), ms(20));
    for (int i = 0; i < 6; ++i) w.Enqueue(Stop("c" + std::to_string(i)));
    const bool two = wait_until([&] { return w.dropped() == 2; }, 1000);
    std::lock_guard<std::mutex> lock(mu);
    Row("stop_worker_bounded_queue_drops_oldest", two && w.pending() == 4 && dropped.size() == 2 && dropped[0] == "c0" && dropped[1] == "c1",
        "pending=" + std::to_string(w.pending()) + " dropped=" + std::to_string(w.dropped()));
    w.Stop();
  }

  // PAIL-CASE: stop_worker_abandons_on_stop
  {
    StopProvider p;
    p.always_fail = true;
    std::atomic<int> abandoned{0};
    StopReportWorker::Hooks h;
    h.on_abandoned = [&](const StopReport &, int) { abandoned.fetch_add(1); };
    StopReportWorker w(p, h, 64, ms(5), ms(20));
    w.Enqueue(Stop("a"));
    w.Enqueue(Stop("b"));
    wait_until([&] { return p.n_calls() >= 1; }, 1000);
    w.Stop();
    w.Stop();  // idempotent
    Row("stop_worker_abandons_on_stop", abandoned == 2 && w.pending() == 0, "abandoned=" + std::to_string(abandoned.load()));
  }

  // PAIL-CASE: stop_worker_backoff_capped
  {
    StopProvider p;
    p.always_fail = true;
    StopReportWorker w(p, {}, 64, ms(20), ms(80));
    w.Enqueue(Stop("a"));
    wait_until([&] { return p.n_calls() >= 6; }, 3000);
    w.Stop();
    bool capped = p.calls.size() >= 6, grew = false;
    for (std::size_t i = 1; i < p.calls.size(); ++i) {
      const auto gap = std::chrono::duration_cast<ms>(p.calls[i].at - p.calls[i - 1].at).count();
      if (gap > 80 + 60) capped = false;  // cap plus scheduling slack
      if (i >= 3 && gap >= 60) grew = true;  // later gaps sit near the cap, not at the floor
    }
    Row("stop_worker_backoff_capped", capped && grew, "attempts=" + std::to_string(p.calls.size()));
  }

  // PAIL-CASE: stop_worker_says_a_report_is_still_unconfirmed
  // A report that stays unconfirmed is not retried in silence: every warn_every-th failed attempt is announced.
  {
    StopProvider p;
    p.always_fail = true;
    std::mutex m;
    std::vector<int> warned;
    StopReportWorker::Hooks h;
    h.on_unconfirmed = [&](const StopReport &r, int attempts) { std::lock_guard<std::mutex> lock(m); if (r.chain_id == "a") warned.push_back(attempts); };
    StopReportWorker w(p, h, 64, ms(2), ms(4), 3);
    w.Enqueue(Stop("a"));
    wait_until([&] { return p.n_calls() >= 10; }, 3000);
    w.Stop();
    std::lock_guard<std::mutex> lock(m);
    bool every_third = warned.size() >= 3;
    for (std::size_t i = 0; i < warned.size(); ++i) every_third = every_third && warned[i] == static_cast<int>(3 * (i + 1));
    Row("stop_worker_says_a_report_is_still_unconfirmed", every_third, "warnings=" + std::to_string(warned.size()) + " attempts=" + std::to_string(p.n_calls()));
  }

  // PAIL-CASE: stop_worker_retires_a_report_refused_for_good
  // A report the receiver refuses for good is given up after that answer and said out loud; it does not hold
  // back the reports behind it.
  {
    JudgingProvider p;
    std::atomic<int> rejected_attempts{0};
    std::string rejected_chain;
    StopReportWorker::Hooks h;
    h.on_rejected = [&](const StopReport &r, int attempts) { rejected_chain = r.chain_id; rejected_attempts = attempts; };
    StopReportWorker w(p, h, 64, ms(5), ms(20));
    w.Enqueue(Stop("bad"));
    w.Enqueue(Stop("good"));
    const bool done = wait_until([&] { return w.confirmed() == 1 && w.pending() == 0; }, 2000);
    Row("stop_worker_retires_a_report_refused_for_good",
        done && w.rejected() == 1 && rejected_attempts == 1 && rejected_chain == "bad" && p.n_delivered() == 1 && p.delivered[0].chain == "good" && p.n_calls() == 2,
        "rejected=" + std::to_string(w.rejected()) + " calls=" + std::to_string(p.n_calls()) + " delivered=" + std::to_string(p.n_delivered()));
    w.Stop();
  }

  // PAIL-CASE: stop_worker_survives_a_throwing_provider
  // An exception from the delivery is one failed attempt, not the end of the process.
  {
    JudgingProvider p;
    p.throw_first = 2;
    std::atomic<int> confirmed_attempts{0};
    StopReportWorker::Hooks h;
    h.on_confirmed = [&](const StopReport &, int attempts) { confirmed_attempts = attempts; };
    StopReportWorker w(p, h, 64, ms(5), ms(20));
    w.Enqueue(Stop("a"));
    // As above: the count is raised before the hook runs.
    const bool done = wait_until([&] { return w.confirmed() == 1 && confirmed_attempts.load() != 0; }, 2000);
    Row("stop_worker_survives_a_throwing_provider", done && confirmed_attempts == 3 && p.n_calls() == 3, "confirmed_after=" + std::to_string(confirmed_attempts.load()));
    w.Stop();
  }

  // PAIL-CASE: stop_worker_defaults
  // The values the node runs with (no arguments): the first resend 200 ms after a failure, the next 400 ms
  // after that, and room for 64 reports.
  {
    StopProvider p;
    p.always_fail = true;
    StopReportWorker w(p, {});
    w.Enqueue(Stop("a"));
    wait_until([&] { return p.n_calls() >= 3; }, 3000);
    long gap1 = -1, gap2 = -1;
    {
      std::lock_guard<std::mutex> lock(p.mu);
      if (p.calls.size() >= 3) {
        gap1 = std::chrono::duration_cast<ms>(p.calls[1].at - p.calls[0].at).count();
        gap2 = std::chrono::duration_cast<ms>(p.calls[2].at - p.calls[1].at).count();
      }
    }
    for (int i = 0; i < 63; ++i) w.Enqueue(Stop("q" + std::to_string(i)));
    const bool room = w.pending() == 64 && w.dropped() == 0;
    w.Enqueue(Stop("one-too-many"));
    const bool bounded = w.pending() == 64 && w.dropped() == 1;
    w.Stop();
    Row("stop_worker_defaults", gap1 >= 190 && gap1 <= 330 && gap2 >= 390 && gap2 <= 560 && room && bounded,
        "gaps=" + std::to_string(gap1) + "/" + std::to_string(gap2) + " ms");
  }

  std::printf("---- stop_report_worker: %d failure(s)\n", g_failures);
  return g_failures == 0 ? 0 : 1;
}
