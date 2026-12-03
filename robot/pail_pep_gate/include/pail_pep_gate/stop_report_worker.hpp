// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
//
// stop_report_worker — the record of a stop (the decision that ended a held permit), delivered off the gate's
// executor thread and resent until it is confirmed.
//
// Why it exists: such a report was one synchronous call on the executor thread (up to
// PAIL_RPC_DEADLINE_MS during which no command, no safety input and no other timer ran), and
// when the robot agent did not acknowledge it in time it was forgotten — the permit was stopped,
// the next recheck held nothing, and the issuer's record never showed the stop.
//
// What it does: one thread, one bounded queue, head first.
//   - Enqueue never blocks. It fixes the report's identity once; every resend carries the same
//     report id and the same decision time, so the receiver can tell a resend from a new stop and
//     dates the record at the stop.
//   - An unconfirmed report is resent after a wait that doubles from retry_floor to retry_cap.
//     Every warn_every-th failed attempt is announced (on_unconfirmed), so a link that stays down is
//     not retried in silence. A report the receiver refuses for good (TerminalUnconfirmed: a caller
//     error no resend can change) is given up at once (on_rejected) and does not block the queue.
//     There is no attempt limit otherwise: the bound is the queue. When a new report finds the queue full,
//     the oldest one is given up (on_dropped) — a robot that cannot report for that long keeps the
//     newest stops, and the drop is said out loud by the hook.
//   - Stop() joins the thread and hands what is still queued to on_abandoned. Nothing is written
//     to disk: a gate restart forgets the queue.
//
// It never touches the gate session (which has no lock) and it is separate from the fatal report
// worker on purpose: a fatal report revokes a chain and may wait behind nothing.
// std-only (no rclcpp, no grpc): pinned by test_stop_report_worker.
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

struct StopReport {
  std::string robot_id;
  std::string chain_id;
  std::string token_id;
  std::string reason_code;
  std::string detail;
  std::string report_id;       // assigned once by Enqueue; every resend carries it
  int64_t decided_unix_ms{0};  // when the gate decided the stop
};

class StopReportWorker {
 public:
  struct Hooks {
    std::function<void(const StopReport &, int attempts)> on_confirmed;
    std::function<void(const StopReport &, int attempts)> on_dropped;    // pushed out of a full queue
    std::function<void(const StopReport &, int attempts)> on_abandoned;  // still queued at Stop()
    std::function<void(const StopReport &, int attempts)> on_unconfirmed;  // every warn_every-th failed attempt
    std::function<void(const StopReport &, int attempts)> on_rejected;     // refused for good by the receiver
  };

  StopReportWorker(ITokenProvider &provider, Hooks hooks, std::size_t capacity = 64,
                   std::chrono::milliseconds retry_floor = std::chrono::milliseconds(200),
                   std::chrono::milliseconds retry_cap = std::chrono::milliseconds(2000), int warn_every = 30)
      : provider_(provider), hooks_(std::move(hooks)), capacity_(std::max<std::size_t>(capacity, 1)),
        retry_floor_(retry_floor), retry_cap_(retry_cap), warn_every_(std::max(warn_every, 1)) {
    thread_ = std::thread([this] { Run(); });
  }
  ~StopReportWorker() { Stop(); }
  StopReportWorker(const StopReportWorker &) = delete;
  StopReportWorker &operator=(const StopReportWorker &) = delete;

  // Never blocks on the network. Safe from the executor thread.
  void Enqueue(StopReport report) {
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
      queue_.push_back(Entry{std::move(report), 0});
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

 private:
  struct Entry {
    StopReport report;
    int attempts{0};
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
      const StopReport current = queue_.front().report;
      const uint64_t generation = head_generation_;
      lock.unlock();
      // An exception from the delivery is one failed attempt: this thread must outlive a faulty link.
      ReportOutcome outcome = ReportOutcome::Retry;
      try {
        outcome = provider_.ReportStopOutcome(current.robot_id, current.chain_id, current.token_id, current.reason_code,
                                              current.detail, current.report_id, current.decided_unix_ms);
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
        // at the head would hold back every stop behind it.
        queue_.pop_front();
        ++head_generation_;
        ++rejected_;
        backoff = std::chrono::milliseconds(0);
        lock.unlock();
        if (hooks_.on_rejected) hooks_.on_rejected(current, attempts);
        lock.lock();
        continue;
      }
      if (attempts % warn_every_ == 0 && hooks_.on_unconfirmed) {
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
  const int warn_every_;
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
