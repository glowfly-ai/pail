// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
//
// The observer's side of the local socket of the robot agent: it gets the checked configuration there and hands its
// records over, each until the agent says that it is stored. A thread of its own, so the agent being slow or away never
// holds up the reading of topics.
#pragma once
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "pail_action/types.hpp"

namespace pail_action {

inline std::vector<std::string> split(const std::string & s, char by) {
  std::vector<std::string> out(1);
  for (char c : s) { if (c == by) { out.emplace_back(); } else { out.back() += c; } }
  return out;
}

// The configuration as `pail_robot_agent` writes it (internal/actionrecord Config.Lines). Empty when a line is not
// understood: the observer does not guess.
inline std::optional<Config> parse_config(const std::vector<std::string> & lines) {
  Config c;
  bool head = false;
  try {
    for (const auto & l : lines) {
      const auto f = split(l, '\t');
      if (f[0] == "config" && f.size() == 5) {
        c.sha256 = f[1]; c.robot_id = f[2]; c.robot_class = f[3]; c.settle_s = std::stod(f[4]); head = true;
      } else if (f[0] == "channel" && f.size() == 20) {
        Channel h;
        h.id = f[1]; h.kind = f[2]; h.reader = f[3]; h.topic = f[4]; h.type = f[5]; h.source = f[6]; h.basis = f[7];
        h.left_joint = f[8]; h.right_joint = f[9]; h.wheel_radius_m = std::stod(f[10]); h.wheel_separation_m = std::stod(f[11]);
        h.stop = f[12] == "1"; h.still = {std::stod(f[13]), std::stod(f[14])}; h.band_m = std::stod(f[15]); h.band_rad = std::stod(f[16]);
        if (f[17] != "-" && f[18] != "-") { h.uncertainty = Speed{std::stod(f[17]), std::stod(f[18])}; }
        h.max_gap = std::stoll(f[19]) * kMs;
        c.channels.push_back(h);
      } else if (f[0] == "delivered" && f.size() == 5) {
        c.delivered.push_back({f[1], f[2], f[3], split(f[4], ',')});
      } else {
        return std::nullopt;
      }
    }
  } catch (const std::exception &) {
    return std::nullopt;
  }
  if (!head || c.channels.empty()) { return std::nullopt; }
  return c;
}

class Link {
 public:
  explicit Link(std::string path, size_t keep = 1000) : path_(std::move(path)), keep_(keep), t_([this] { run(); }) {}
  ~Link() { stop_ = true; wake_.notify_all(); if (t_.joinable()) { t_.join(); } }
  Link(const Link &) = delete;
  Link & operator=(const Link &) = delete;

  // A record to hand over. With `keep` records waiting the oldest one is dropped and counted.
  void send(const std::string & line) {
    std::lock_guard<std::mutex> l(m_);
    if (q_.size() >= keep_) { q_.pop_front(); ++first_; ++dropped_; }
    q_.push_back(line);
    wake_.notify_all();
  }
  size_t pending() { std::lock_guard<std::mutex> l(m_); return q_.size(); }
  int64_t dropped() { std::lock_guard<std::mutex> l(m_); return dropped_; }
  int64_t refused() { std::lock_guard<std::mutex> l(m_); return refused_; }

  // The configuration of the agent, and how often it has changed since the first one.
  std::optional<Config> config() { std::lock_guard<std::mutex> l(m_); return config_; }
  int changes() { std::lock_guard<std::mutex> l(m_); return changes_; }
  std::string trouble() { std::lock_guard<std::mutex> l(m_); return trouble_; }

  // Waits until everything is handed over, at most `for_ms`.
  bool drained(int for_ms) {
    for (int i = 0; i < for_ms / 10; ++i) { if (pending() == 0) { return true; } std::this_thread::sleep_for(std::chrono::milliseconds(10)); }
    return pending() == 0;
  }

 private:
  void rest(int ms) { std::unique_lock<std::mutex> l(m_); wake_.wait_for(l, std::chrono::milliseconds(ms), [this] { return stop_.load(); }); }
  void say(const std::string & what) { std::lock_guard<std::mutex> l(m_); trouble_ = what; }

  bool open() {
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    if (path_.size() >= sizeof a.sun_path) { say("the path of the socket is too long"); return false; }
    std::memcpy(a.sun_path, path_.c_str(), path_.size() + 1);
    fd_ = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd_ < 0 || ::connect(fd_, reinterpret_cast<sockaddr *>(&a), sizeof a) != 0) {
      say(std::string("no connection to the robot agent at ") + path_ + ": " + std::strerror(errno));
      shut();
      return false;
    }
    timeval t{5, 0};
    ::setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, &t, sizeof t);
#ifdef SO_NOSIGPIPE
    int one = 1;
    ::setsockopt(fd_, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
    in_.clear();
    return true;
  }
  void shut() { if (fd_ >= 0) { ::close(fd_); fd_ = -1; } }

  bool write(const std::string & s) {
#ifdef MSG_NOSIGNAL
    const int flags = MSG_NOSIGNAL;
#else
    const int flags = 0;
#endif
    for (size_t i = 0; i < s.size();) {
      const ssize_t n = ::send(fd_, s.data() + i, s.size() - i, flags);
      if (n <= 0) { return false; }
      i += size_t(n);
    }
    return true;
  }
  bool line(std::string & out) {  // one line of the agent, at most 10 s
    for (int waited = 0; waited < 10000 && !stop_;) {
      const size_t e = in_.find('\n');
      if (e != std::string::npos) { out = in_.substr(0, e); in_.erase(0, e + 1); return true; }
      pollfd p{fd_, POLLIN, 0};
      const int r = ::poll(&p, 1, 100);
      if (r == 0) { waited += 100; continue; }
      char b[4096];
      const ssize_t n = r < 0 ? -1 : ::read(fd_, b, sizeof b);
      if (n <= 0 || in_.size() > (1 << 20)) { return false; }
      in_.append(b, size_t(n));
    }
    return false;
  }
  bool ask_config() {
    std::string l;
    std::vector<std::string> all;
    if (!write("config\n")) { return false; }
    while (line(l)) {
      if (l != "end") { all.push_back(l); if (all.size() > 64) { return false; } continue; }
      auto c = parse_config(all);
      if (!c) { say("the configuration of the agent is not understood: the versions of agent and observer differ"); return false; }
      std::lock_guard<std::mutex> g(m_);
      if (config_ && config_->sha256 != c->sha256) { ++changes_; }
      config_ = c;
      trouble_.clear();
      return true;
    }
    return false;
  }

  void run() {
    while (!stop_) {
      if (fd_ < 0 && (!open() || !ask_config())) { shut(); rest(1000); continue; }
      std::string next;
      uint64_t id;
      {
        std::unique_lock<std::mutex> l(m_);
        // an idle connection is looked at once a second: an agent that was started again has a new socket
        wake_.wait_for(l, std::chrono::seconds(1), [this] { return stop_ || !q_.empty(); });
        if (stop_ && q_.empty()) { break; }
        if (!q_.empty()) { next = q_.front(); }
        id = first_;
      }
      if (next.empty()) {
        pollfd p{fd_, POLLIN, 0};
        if (::poll(&p, 1, 0) > 0) { shut(); }  // closed by the agent (it never speaks first)
        continue;
      }
      std::string a;
      if (!write(next + "\n") || !line(a)) { shut(); rest(200); continue; }  // sent again; the agent knows it by its number
      const bool stored = a.rfind("ok", 0) == 0, refused = a.rfind("refused", 0) == 0;
      if (stored || refused) {
        std::lock_guard<std::mutex> l(m_);
        if (first_ == id && !q_.empty()) { q_.pop_front(); ++first_; }  // unless it was dropped meanwhile
        if (refused) { ++refused_; trouble_ = "the robot agent " + a; }
      } else {
        rest(a == "retry rate" ? 100 : 1000);
      }
    }
    shut();
  }

  std::string path_;
  size_t keep_;
  std::mutex m_;
  std::condition_variable wake_;
  std::deque<std::string> q_;
  uint64_t first_ = 0;
  int64_t dropped_ = 0, refused_ = 0;
  int changes_ = 0;
  std::optional<Config> config_;
  std::string trouble_, in_;
  std::atomic<bool> stop_{false};
  int fd_ = -1;
  std::thread t_;  // last: it uses all of the above
};

}  // namespace pail_action
