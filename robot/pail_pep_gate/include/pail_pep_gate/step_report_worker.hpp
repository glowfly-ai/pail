// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
//
// step_report_worker — the report that a step completed, delivered off the gate's executor thread and resent until it
// is confirmed (0.2.7, list row 40).
//
// Why it exists: the report was one synchronous call on the executor thread under the 50 ms command-path deadline,
// and that deadline also bounded the robot agent's forward to the issuer. On a Raspberry Pi the issuer's confirmation
// comes about 0.3 s later, so every normal completion logged "not confirmed" (the agent's durable outbox delivered it
// anyway). The report now leaves through this queue under PAIL_STEP_REPORT_DEADLINE_MS per attempt.
//
// What it does (the stop report worker's design, stop_report_worker.hpp): one thread, one bounded queue, head first.
//   - Enqueue never blocks and fixes the report id once; every resend carries it, so the agent and the issuer
//     recognise a resend (a step is never completed twice).
//   - An unconfirmed report is resent after a wait that doubles from retry_floor to retry_cap. A report still
//     unconfirmed warn_after after its first attempt is announced once (on_unconfirmed); quick resends are silent.
//   - A report the receiver refuses for good (TerminalUnconfirmed) is given up at once (on_rejected). A full queue
//     gives up its oldest report (on_dropped). Stop() hands what is still queued to on_abandoned. Nothing is written to
//     disk: a gate restart forgets the queue, and the agent lease reconciles a completion the issuer never heard of.
// std-only (no rclcpp, no grpc): pinned by test_step_report_worker.
#pragma once

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <utility>

#include "pail_gate/report_identity.hpp"
#include "pail_gate/token_provider.hpp"

namespace pail_pep_gate {

struct StepReport {
  std::string robot_id;
  std::string chain_id;
  std::string token_id;
  std::string detail;
  std::string report_id;  // assigned once by Enqueue; every resend carries it
};

class StepReportWorker {
 public:
  struct Hooks {
    std::function<void(const StepReport &, int attempts)> on_confirmed;
    std::function<void(const StepReport &, int attempts)> on_dropped;    // pushed out of a full queue
    std::function<void(const StepReport &, int attempts)> on_abandoned;  // still queued at Stop()
    std::function<void(const StepReport &, int attempts)> on_unconfirmed;  // once, when unconfirmed for warn_after
    std::function<void(const StepReport &, int attempts)> on_rejected;     // refused for good by the receiver
  };

  StepReportWorker(ITokenProvider &provider, Hooks hooks, std::size_t capacity = 64,
                   std::chrono::milliseconds retry_floor = std::chrono::milliseconds(200),
                   std::chrono::milliseconds retry_cap = std::chrono::milliseconds(2000),
                   std::chrono::milliseconds warn_after = std::chrono::milliseconds(30000))
      : provider_(provider), hooks_(std::move(hooks)), capacity_(std::max<std::size_t>(capacity, 1)),
        retry_floor_(retry_floor), retry_cap_(retry_cap), warn_after_(warn_after) {
    thread_ = std::thread([this] { Run(); });
  }
  ~StepReportWorker() { Stop(); }
  StepReportWorker(const StepReportWorker &) = delete;
  StepReportWorker &operator=(const StepReportWorker &) = delete;

  // Never blocks on the network. Safe from the executor thread.
  void Enqueue(StepReport report) {
    Entry dropped;
    bool have_dropped = false;
    {
      std::lock_guard<std::mutex> lock(mu_);
      if (stopping_) return;
      if (report.report_id.empty()) report.report_id = instance_id_ + "-" + std::to_string(++report_seq_);
      // The head may be in flight; it is given up all the same. Its attempt, if it lands, is
      // recorded by the receiver — the queue only stops resending it.
      if (queue_.size() >= capacity_) {
        dropped = std::move(queue_.front());
        queue_.pop_front();
        ++dropped_;
        ++head_generation_;
        have_dropped = true;
      }
      queue_.push_back(Entry{std::move(report), 0, {}, false});
    }
    cv_.notify_all();
    if (have_dropped && hooks_.on_dropped) hooks_.on_dropped(dropped.report, dropped.attempts);
  }

  void Stop() {
    std::deque<Entry> left;
    {
      std::lock_guard<std::mutex> lock(mu_);
      if (stopping_ && !thread_.joinable()) return;
      stopping_ = true;
    }
    cv_.notify_all();
    if (thread_.joinable()) thread_.join();
    {
      std::lock_guard<std::mutex> lock(mu_);
      left.swap(queue_);
    }
    if (hooks_.on_abandoned) {
      for (const auto &e : left) hooks_.on_abandoned(e.report, e.attempts);
    }
  }

  // True while a completion of this token is queued (in flight or waiting for a resend). The node asks before it
  // reports a command refused as consumed: until the issuer has the completion it may still serve the token, and the
  // completion on its way is the report (0.2.7 review). An empty id is never held.
  bool Holds(const std::string &token_id) const {
    if (token_id.empty()) return false;
    std::lock_guard<std::mutex> lock(mu_);
    for (const auto &e : queue_)
      if (e.report.token_id == token_id) return true;
    return false;
  }

  std::size_t pending() const {
    std::lock_guard<std::mutex> lock(mu_);
    return queue_.size();
  }
  uint64_t confirmed() const { return confirmed_.load(); }
  uint64_t dropped() const {
    std::lock_guard<std::mutex> lock(mu_);
    return dropped_;
  }
  uint64_t rejected() const { return rejected_.load(); }
  std::size_t capacity() const { return capacity_; }
  std::chrono::milliseconds warn_after() const { return warn_after_; }

 private:
  struct Entry {
    StepReport report;
    int attempts{0};
    std::chrono::steady_clock::time_point first_attempt{};
    bool warned{false};
  };

  void Run() {
    std::chrono::milliseconds backoff{0};
    std::unique_lock<std::mutex> lock(mu_);
    while (!stopping_) {
      if (queue_.empty()) {
        backoff = std::chrono::milliseconds(0);
        cv_.wait(lock, [this] { return stopping_ || !queue_.empty(); });
        continue;
      }
      if (queue_.front().attempts == 0) queue_.front().first_attempt = std::chrono::steady_clock::now();
      const StepReport current = queue_.front().report;
      const uint64_t generation = head_generation_;
      lock.unlock();
      // An exception from the delivery is one failed attempt: this thread must outlive a faulty link.
      ReportOutcome outcome = ReportOutcome::Retry;
      try {
        outcome = provider_.ReportStepCompleteOutcome(current.robot_id, current.chain_id, current.token_id, current.detail,
                                                      current.report_id);
      } catch (...) {
        outcome = ReportOutcome::Retry;
      }
      const bool ok = outcome == ReportOutcome::Confirmed;
      lock.lock();
      // The head may have been dropped while the call was in flight; then this result is nobody's.
      const bool still_head = generation == head_generation_ && !queue_.empty() &&
                              queue_.front().report.report_id == current.report_id;
      if (!still_head) {
        backoff = std::chrono::milliseconds(0);
        continue;
      }
      const int attempts = ++queue_.front().attempts;
      if (ok) {
        queue_.pop_front();
        ++head_generation_;
        ++confirmed_;
        backoff = std::chrono::milliseconds(0);
        lock.unlock();
        if (hooks_.on_confirmed) hooks_.on_confirmed(current, attempts);
        lock.lock();
        continue;
      }
      if (outcome == ReportOutcome::TerminalUnconfirmed) {
        // The receiver refused this very report for good: a resend cannot change the answer, and keeping it
        // at the head would hold back every report behind it.
        queue_.pop_front();
        ++head_generation_;
        ++rejected_;
        backoff = std::chrono::milliseconds(0);
        lock.unlock();
        if (hooks_.on_rejected) hooks_.on_rejected(current, attempts);
        lock.lock();
        continue;
      }
      if (!queue_.front().warned && std::chrono::steady_clock::now() - queue_.front().first_attempt >= warn_after_ &&
          hooks_.on_unconfirmed) {
        queue_.front().warned = true;
        lock.unlock();
        hooks_.on_unconfirmed(current, attempts);
        lock.lock();
        // The head may have changed while the hook ran; the wait below notices (generation).
      }
      backoff = backoff.count() == 0 ? retry_floor_ : std::min(backoff * 2, retry_cap_);
      // Woken early by Stop() or by a drop of this head; a plain Enqueue does not shorten the wait.
      cv_.wait_for(lock, backoff, [this, generation] { return stopping_ || generation != head_generation_; });
    }
  }

  ITokenProvider &provider_;
  Hooks hooks_;
  const std::size_t capacity_;
  const std::chrono::milliseconds retry_floor_;
  const std::chrono::milliseconds retry_cap_;
  const std::chrono::milliseconds warn_after_;
  const std::string instance_id_{NewReportIdentity()};

  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::deque<Entry> queue_;
  uint64_t report_seq_{0};
  uint64_t head_generation_{0};
  uint64_t dropped_{0};
  std::atomic<uint64_t> confirmed_{0};
  std::atomic<uint64_t> rejected_{0};
  bool stopping_{false};
  std::thread thread_;
};

}  // namespace pail_pep_gate
