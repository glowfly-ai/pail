// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// Latency trace for measurement builds (0.2.8).
//
// A measurement build defines PAIL_LATENCY_TRACE; then the gate and the motion bridge record, per command,
// the monotonic times at which it was received, judged and republished. A shipped build does not define it:
// PAIL_LT(...) expands to nothing and none of the code below exists.
//
// Each producing thread pushes into its own single-producer ring (no lock, no I/O on the producer); one writer
// thread drains every ring to a CSV file every 200 ms. A full ring keeps what it has and counts the record it
// could not take (the producer never writes a slot the writer may be reading).
// File: Start("gate") writes PAIL_LATENCY_TRACE_DIR/gate.csv (default directory /evidence/lat); a path with a '/'
// is used as given. PAIL_LATENCY_TRACE_DISABLE=1 keeps the build but records nothing (to measure the trace's own cost).
#pragma once

#ifdef PAIL_LATENCY_TRACE

#include <time.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace pail_pep_gate {

struct TraceRec {
  uint32_t kind{0};   // 1 gate command, 2 gate lookup (timer), 3 bridge, 4 relay in, 5 relay out
  uint32_t flags{0};  // bit0 looked up, bit1 signature reused, bit2 permit, bit3 background
  int64_t t_rx{0}, t_cb{0}, t_lock{0}, t_fetch0{0}, t_fetch1{0}, t_ver0{0}, t_ver1{0}, t_dec{0}, t_pub{0};
  int64_t rx_wall_ns{0};     // received_timestamp as the middleware gave it (wall clock)
  int64_t wall_at_cb_ns{0};  // wall clock at t_cb, to place rx_wall_ns on the monotonic clock
  double linear_x{0.0};      // carries the probe's sequence number
  char reason[24]{};
};

class LatencyTrace {
 public:
  static LatencyTrace &Instance() {
    static LatencyTrace t;
    return t;
  }
  static int64_t MonoNs() {
    timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + ts.tv_nsec;
  }
  static int64_t WallNs() {
    timespec ts{};
    clock_gettime(CLOCK_REALTIME, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + ts.tv_nsec;
  }
  bool enabled() const { return enabled_.load(std::memory_order_relaxed); }

  // Starts the writer once; later calls are ignored. `name_or_path`: a bare name -> PAIL_LATENCY_TRACE_DIR/<name>.csv.
  void Start(const std::string &name_or_path) {
    std::lock_guard<std::mutex> l(mu_);
    if (running_) return;
    const char *dis = std::getenv("PAIL_LATENCY_TRACE_DISABLE");
    if (dis && std::string(dis) == "1") return;
    std::string p = name_or_path;
    if (p.find('/') == std::string::npos) {
      const char *e = std::getenv("PAIL_LATENCY_TRACE_DIR");
      p = std::string(e && *e ? e : "/evidence/lat") + "/" + name_or_path + ".csv";
    }
    file_ = std::fopen(p.c_str(), "w");
    if (!file_) {
      std::fprintf(stderr, "PAIL_LATENCY_TRACE: cannot open %s — trace off\n", p.c_str());
      return;
    }
    Write("# clock_pair " + std::to_string(MonoNs()) + " " + std::to_string(WallNs()) + "\n");
    Write("kind,flags,t_rx,t_cb,t_lock,t_fetch0,t_fetch1,t_ver0,t_ver1,t_dec,t_pub,rx_wall_ns,wall_at_cb_ns,linear_x,reason\n");
    running_ = true;
    enabled_.store(true);
    writer_ = std::thread([this] { Loop(); });
  }
  void Stop() {
    {
      std::lock_guard<std::mutex> l(mu_);
      if (!running_) return;
      running_ = false;
      enabled_.store(false);
    }
    cv_.notify_all();
    if (writer_.joinable()) writer_.join();
    Drain();
    Write("# dropped " + std::to_string(dropped_.load()) + "\n");
    std::fclose(file_);
    file_ = nullptr;
  }
  // Producer side: no lock beyond the first push of a thread (ring registration), no I/O.
  void Push(const TraceRec &r) {
    if (!enabled()) return;
    Ring &ring = MyRing();
    const uint64_t h = ring.head.load(std::memory_order_relaxed);
    const uint64_t t = ring.tail.load(std::memory_order_acquire);
    if (h - t >= kCap) {
      dropped_.fetch_add(1, std::memory_order_relaxed);
      return;
    }
    ring.slots[h & (kCap - 1)] = r;
    ring.head.store(h + 1, std::memory_order_release);
  }
  ~LatencyTrace() { Stop(); }
  // Test seam: called on every write with the writing thread's id.
  void SetWriteObserver(std::function<void(std::thread::id)> f) { observer_ = std::move(f); }

 private:
  static constexpr uint64_t kCap = 1u << 16;
  struct Ring {
    std::atomic<uint64_t> head{0}, tail{0};
    std::vector<TraceRec> slots = std::vector<TraceRec>(kCap);
  };
  Ring &MyRing() {
    thread_local Ring *mine = nullptr;
    if (!mine) {
      auto r = std::make_unique<Ring>();
      mine = r.get();
      std::lock_guard<std::mutex> l(rings_mu_);
      rings_.push_back(std::move(r));
    }
    return *mine;
  }
  void Loop() {
    std::unique_lock<std::mutex> l(mu_);
    while (running_) {
      cv_.wait_for(l, std::chrono::milliseconds(200));
      l.unlock();
      Drain();
      l.lock();
    }
  }
  void Drain() {
    std::vector<Ring *> rings;
    {
      std::lock_guard<std::mutex> l(rings_mu_);
      for (auto &r : rings_) rings.push_back(r.get());
    }
    char line[512];
    for (Ring *r : rings) {
      for (;;) {
        const uint64_t t = r->tail.load(std::memory_order_relaxed);
        const uint64_t h = r->head.load(std::memory_order_acquire);
        if (t == h) break;
        const TraceRec rec = r->slots[t & (kCap - 1)];
        r->tail.store(t + 1, std::memory_order_release);
        std::snprintf(line, sizeof line, "%u,%u,%lld,%lld,%lld,%lld,%lld,%lld,%lld,%lld,%lld,%lld,%lld,%.9f,%s\n",
                      rec.kind, rec.flags, (long long)rec.t_rx, (long long)rec.t_cb, (long long)rec.t_lock,
                      (long long)rec.t_fetch0, (long long)rec.t_fetch1, (long long)rec.t_ver0, (long long)rec.t_ver1,
                      (long long)rec.t_dec, (long long)rec.t_pub, (long long)rec.rx_wall_ns,
                      (long long)rec.wall_at_cb_ns, rec.linear_x, rec.reason);
        Write(line);
      }
    }
    if (file_) std::fflush(file_);
  }
  void Write(const std::string &s) {
    if (observer_) observer_(std::this_thread::get_id());
    if (file_) std::fwrite(s.data(), 1, s.size(), file_);
  }
  std::mutex mu_, rings_mu_;
  std::condition_variable cv_;
  bool running_{false};
  std::atomic<bool> enabled_{false};
  std::atomic<uint64_t> dropped_{0};
  std::FILE *file_{nullptr};
  std::thread writer_;
  std::vector<std::unique_ptr<Ring>> rings_;
  std::function<void(std::thread::id)> observer_;
};

}  // namespace pail_pep_gate

// Statement(s) that exist only in measurement builds.
#define PAIL_LT(...) do { __VA_ARGS__; } while (0)

#else

#define PAIL_LT(...) do { } while (0)

#endif  // PAIL_LATENCY_TRACE
