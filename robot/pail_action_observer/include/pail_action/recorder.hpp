// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
//
// What the robot was observed to do while a permit was live (oss/spec/ACTION_RECORD.md). It reads and adds up; it
// decides nothing, commands nothing and does not say whether the robot did what was permitted.
//
// Every movement goes to exactly one place: the permit that was live, the time right after it (after_end, at most
// settle_s), or motion without a permit (unlinked_motion).
#pragma once
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "pail_action/json.hpp"
#include "pail_action/types.hpp"

namespace pail_action {

constexpr int64_t kReorder = 200 * kMs;      // messages are put in order of arrival time within this window
constexpr int64_t kPermitLost = kSec;        // no /pail/permit for longer than this: the permit is over
constexpr int64_t kPart = 60 * kSec;         // a longer permit is told in parts
constexpr int64_t kStillHold = 300 * kMs;    // still for this long, with three samples: stopped
constexpr int64_t kUnlinkedHold = 500 * kMs; // moving for this long without a permit: told
constexpr int64_t kCmdGap = 500 * kMs;       // a command stream with a longer pause is not continuous
constexpr size_t kTokensKept = 256;

// A source the observer listens to: the gate (both of its topics), a delivered-command topic, a channel topic.
enum class Source { kGate, kDelivered, kChannel };

class Recorder {
 public:
  using Emit = std::function<void(const std::string &)>;

  Recorder(Config cfg, std::string run_id, std::string build_info, std::string source_auth, Emit emit)
  : cfg_(std::move(cfg)), run_id_(std::move(run_id)), build_info_(std::move(build_info)), source_auth_(std::move(source_auth)),
    emit_(std::move(emit)), ch_(cfg_.channels.size()), cmd_(cfg_.delivered.size()), cmd_off_(cfg_.delivered.size()), chan_off_(cfg_.channels.size()) {}

  // The gate's permit topic has been connected since t. A permit already live by then has a start nobody saw.
  void watching(int64_t t) { watching_ = t; is_watching_ = true; }
  void not_watching() { is_watching_ = false; }

  // t: monotonic time of arrival; wall: the wall clock (ms) at the same moment, used for display times only.
  void permit(int64_t t, int64_t wall, const std::string & token) { Event e(t, wall, Event::kPermit); e.gate.token_id = token; add(std::move(e)); }
  void gate(int64_t t, int64_t wall, const Gate & g) { Event e(t, wall, Event::kGate); e.gate = g; add(std::move(e)); }
  void command(int64_t t, int64_t wall, size_t i, double linear, double angular) {
    Event e(t, wall, Event::kCommand); e.i = i; e.a = linear; e.b = angular; add(std::move(e));
  }
  // stamp: the sensor's own time, only ever compared with other stamps of the same channel.
  void wheels(int64_t t, int64_t wall, size_t i, int64_t stamp, double left, double right) {
    Event e(t, wall, Event::kWheels); e.i = i; e.stamp = stamp; e.a = left; e.b = right; add(std::move(e));
  }
  void pose(int64_t t, int64_t wall, size_t i, int64_t stamp, double x, double y, double yaw) {
    Event e(t, wall, Event::kPose); e.i = i; e.stamp = stamp; e.a = x; e.b = y; e.c = yaw; add(std::move(e));
  }

  void advance(int64_t now) {
    // called every 50 ms; after a longer pause of this program nobody knows what began meanwhile
    if (awake_ && now - last_advance_ > kPermitLost) { seen_ = false; watching_ = now; }
    awake_ = true; last_advance_ = now;
    drain(now - kReorder);
  }

  // The observer stops in an orderly way: what is open is told as it is.
  void finish(int64_t now) {
    drain(now);
    if (open_) { end_open(now, wall_at(now), "observer_stopped", "", Gate{}); }
    if (settling_) { resolve(now, true); }
    if (unlinked_) { end_unlinked(now, wall_at(now), "observer_stopped"); }
  }

  // Whether a source is connected (it has a publisher). Nobody reporting means connected: a record then has no link field.
  void link(int64_t t, int64_t wall, Source src, size_t i, bool on) { Event e(t, wall, Event::kLink); e.src = src; e.i = i; e.on = on; add(std::move(e)); }
  // A stop channel measures motion right now. Without fresh samples nobody knows, and that is not "moving".
  bool moving(int64_t now) const {
    for (size_t i = 0; i < ch_.size(); ++i) {
      if (cfg_.channels[i].stop && ch_[i].have && ch_[i].still_since < 0 && now - ch_[i].t <= cfg_.channels[i].max_gap) { return true; }
    }
    return false;
  }
  int64_t late_end() const { return late_end_; }
  const std::string & run_id() const { return run_id_; }
  const Config & config() const { return cfg_; }
  bool live() const { return bool(open_); }

  // An entry that is not a summary (heartbeat, gap): the caller writes the body.
  void other(const char * entry, const std::function<void(Json &)> & body) {
    Json j; head(j, entry); body(j); j.close(); emit_(j.str());
  }

 private:
  struct Event {
    enum Kind { kPermit, kGate, kCommand, kWheels, kPose, kLink };
    Event(int64_t t_, int64_t wall_, Kind k) : t(t_), wall(wall_), kind(k) {}
    int64_t t, wall; Kind kind; size_t i = 0; int64_t stamp = 0; double a = 0, b = 0, c = 0; Gate gate; Source src = Source::kGate; bool on = true;
  };

  // max is the largest median of three neighbouring speeds; raw is the largest one.
  struct Peak {
    std::vector<double> w; double med = 0, raw = 0; int n = 0;
    void add(double v) {
      raw = std::max(raw, v); ++n; w.push_back(v);
      if (w.size() > 3) { w.erase(w.begin()); }
      if (w.size() == 3) { auto s = w; std::sort(s.begin(), s.end()); med = std::max(med, s[1]); }
    }
    double max() const { return n >= 3 ? med : n ? *std::min_element(w.begin(), w.end()) : 0; }
  };

  // What one channel did in one period.
  struct Acc {
    double dist = 0, yaw = 0, x0 = 0, y0 = 0, x1 = 0, y1 = 0;
    bool any = false, gap_start = false, gap_middle = false, frozen_position = false, frozen_time = false;
    int64_t samples = 0, first = 0, last = 0, max_gap = 0, moving = 0, invalid = 0, same = 0, reversed = 0, late = 0;
    Peak lin, ang;
  };

  struct Cmd { int64_t count = 0; double lin = 0, ang = 0; };

  struct Seg {
    std::string token, chain, mode, digest;
    int64_t number = 1, part = 1, start = 0, start_wall = 0, part_start = 0, part_wall = 0, last_signal = 0, last_wall = 0;
    bool start_seen = true, told = false;
    std::vector<Acc> acc, after;
    std::vector<Cmd> cmd;
    bool moved_cmd = false; int64_t last_cmd = 0;
    int64_t end = 0, end_wall = 0; std::string reason, match; Gate by;
  };

  struct Chan {
    bool have = false, speed_known = false, rebased = false;
    double x = 0, y = 0, yaw = 0, ax = 0, ay = 0, ayaw = 0, left = 0, right = 0;
    int64_t t = 0, wall = 0, stamp = 0, last_stamp = 0; bool stamp_known = false;
    int64_t still_since = -1, same_run = 0; int still_n = 0; bool moving = false;
    int64_t ident_since = 0, ident_n = 0;
  };

  struct CmdState { bool on = false; int64_t since = 0, last = 0; };

  // The times a source was not connected; the last one is still going on when its end is kOpen.
  struct Off {
    std::vector<std::pair<int64_t, int64_t>> spans;
    void set(int64_t t, bool on) {
      const bool off = !spans.empty() && spans.back().second == kOpen;
      if (on && off) { spans.back().second = t; }
      if (!on && !off) { if (spans.size() >= 512) { spans.erase(spans.begin()); } spans.emplace_back(t, kOpen); }
    }
    int64_t within(int64_t a, int64_t b) const {
      int64_t n = 0;
      for (auto & s : spans) { n += std::max<int64_t>(0, std::min(s.second, b) - std::max(s.first, a)); }
      return n;
    }
    // nullptr: connected all the time from a to b
    const char * word(int64_t a, int64_t b) const {
      if (b <= a) { return !spans.empty() && spans.back().second == kOpen && spans.back().first <= a ? "not_connected" : nullptr; }
      const int64_t n = within(a, b);
      return n <= 0 ? nullptr : n >= b - a ? "not_connected" : "partly";
    }
    static constexpr int64_t kOpen = INT64_MAX;
  };

  // ---- order of arrival ----
  void add(Event e) {
    wall_t_ = e.t; wall_ms_ = e.wall;
    if (e.t < mark_) {
      if (e.kind == Event::kWheels || e.kind == Event::kPose) { ++late(e.i); return; }
      e.t = mark_;  // a message of the gate or a command is never dropped
    }
    queue_.emplace(e.t, std::move(e));
  }
  int64_t & late(size_t i) {
    Seg * s = open_ ? open_.get() : settling_ ? settling_.get() : unlinked_ ? unlinked_.get() : nullptr;
    if (!s) { return nowhere_.late; }
    return s->acc[i].late;
  }
  void drain(int64_t mark) {
    while (!queue_.empty() && queue_.begin()->first <= mark) {
      Event e = std::move(queue_.begin()->second); queue_.erase(queue_.begin());
      tick(e.t); handle(e);
    }
    if (mark > mark_) { mark_ = mark; }
    tick(mark);
  }
  int64_t wall_at(int64_t t) const { return wall_ms_ + (t - wall_t_) / kMs; }

  // ---- what time alone changes ----
  void tick(int64_t t) {
    if (open_ && t - open_->last_signal > kPermitLost) {
      auto held = std::move(held_); held_.clear();
      const int64_t end = open_->last_signal;
      size_t i = 0;
      for (; i < held.size() && held[i].t <= end; ++i) { cut(held[i].t); observe(held[i]); }
      end_open(end, open_->last_wall, "permit_lost", "signal", Gate{});
      for (; i < held.size(); ++i) { settle_by(held[i].t); observe(held[i]); }
    }
    settle_by(t);
    if (unlinked_ && unlinked_->told && t - last_stop_sample_ > settle()) { end_unlinked(last_stop_sample_, last_stop_wall_, "not_measured"); }
  }
  int64_t settle() const { return int64_t(cfg_.settle_s * 1e9); }
  void settle_by(int64_t t) {
    if (!settling_) { return; }
    const int64_t due = settling_->end + settle();
    if (t > due && !(stopping() && t <= due + kStillHold)) { resolve(due, false); }
  }

  // ---- messages ----
  void handle(const Event & e) {
    if (e.kind == Event::kLink) {
      Off * o = e.src == Source::kGate ? &gate_off_ : e.src == Source::kDelivered ? (e.i < cmd_off_.size() ? &cmd_off_[e.i] : nullptr) : (e.i < chan_off_.size() ? &chan_off_[e.i] : nullptr);
      if (o) { o->set(e.t, e.on); }
      return;
    }
    if (e.kind == Event::kPermit) { signal(e, e.gate.token_id, true); return; }
    if (e.kind != Event::kGate) {
      if (open_) { held_.push_back(e); } else { observe(e); }  // held until the permit is known to be live at that time
      return;
    }
    const Gate & g = e.gate;
    if (!g.completed_token_id.empty()) {
      if (open_ && open_->token == g.completed_token_id) { flush(e.t); note(g); end_open(e.t, e.wall, "completed", "token", g); } else { ++late_end_; }
      return;
    }
    if (g.state == "PERMIT") { signal(e, g.token_id, false); if (open_) { note(g); } return; }
    if (!open_) { return; }  // nothing was live: no token is guessed
    flush(e.t); note(g);
    end_open(e.t, e.wall, g.state == "ESTOP" ? "estop" : "blocked", "state_only", g);
  }
  void note(const Gate & g) {
    if (!g.chain_id.empty()) { open_->chain = g.chain_id; }
    if (!g.mode.empty()) { open_->mode = g.mode; }
    if (!g.config_digest.empty()) { open_->digest = g.config_digest; }
  }
  void signal(const Event & e, const std::string & token, bool heartbeat) {
    if (token.empty()) { return; }
    if (open_ && open_->token != token) { flush(e.t); end_open(e.t, e.wall, "replaced", "new_token", Gate{}); }
    if (!open_) {
      if (settling_) { resolve(e.t, true); }
      if (unlinked_) { if (unlinked_->told) { end_unlinked(e.t, e.wall, "permit_started"); } else { unlinked_.reset(); } }
      open_ = segment(e.t, e.wall);
      open_->token = token; open_->number = ++count(token); open_->start_seen = seen_ || (is_watching_ && e.t - watching_ > kPermitLost);
      seen_ = true;
      open_->last_signal = e.t; open_->last_wall = e.wall;
      return;
    }
    if (heartbeat) { flush(e.t); open_->last_signal = e.t; open_->last_wall = e.wall; }
  }
  int64_t & count(const std::string & token) {
    for (auto & p : tokens_) { if (p.first == token) { return p.second; } }
    if (tokens_.size() >= kTokensKept) { tokens_.erase(tokens_.begin()); }
    tokens_.emplace_back(token, 0);
    return tokens_.back().second;
  }
  std::unique_ptr<Seg> segment(int64_t t, int64_t wall) {
    auto s = std::make_unique<Seg>();
    s->start = s->part_start = t; s->start_wall = s->part_wall = wall;
    s->acc.resize(ch_.size()); s->after.resize(ch_.size()); s->cmd.resize(cmd_.size());
    return s;
  }
  void flush(int64_t t) {
    auto held = std::move(held_); held_.clear();
    for (auto & e : held) { cut(e.t); observe(e); }
    cut(t);
  }
  void cut(int64_t t) {
    Seg * s = open_ ? open_.get() : unlinked_ && unlinked_->told ? unlinked_.get() : nullptr;
    while (s && t > s->part_start + kPart) {
      tell(*s, open_ ? "action" : "unlinked_motion", s->part_start + kPart, s->part_wall + kPart / kMs, false);
    }
  }

  // ---- ends ----
  void end_open(int64_t t, int64_t wall, const char * reason, const char * match, const Gate & by) {
    cut(t);
    settling_ = std::move(open_);
    settling_->end = t; settling_->end_wall = wall; settling_->reason = reason; settling_->match = match; settling_->by = by;
    if (confirmed()) { resolve(t, false); }  // it stood still well before the end
  }
  // now_over: something else begins (a new permit, the end of the program), so there is no more time to look.
  void resolve(int64_t t, bool now_over) {
    auto s = std::move(settling_);
    looked_until_ = std::max(t, s->end);  // the time after the end is part of what the last part tells
    stop_state_ = "not_measured"; first_still_ = confirmed_after_ = -1;
    if (confirmed()) {
      const int64_t since = still_since();
      stop_state_ = since <= s->end ? "already_still" : "stopped";
      if (since > s->end) { first_still_ = (since - s->end) / kMs; confirmed_after_ = (still_last() - s->end) / kMs; }
    } else if (now_over) {
      stop_state_ = "overlapped";
    } else if (enough(*s, t)) {
      stop_state_ = "not_seen";
    }
    tell(*s, "action", s->end, s->end_wall, true);
    if (std::string(stop_state_) == "not_seen") {  // still moving after settle_s: from here on it belongs to no permit
      unlinked_ = segment(t, s->end_wall + (t - s->end) / kMs); unlinked_->number = ++unlinked_count_; forced_ = true;
    }
  }
  bool enough(const Seg & s, int64_t t) const {
    for (size_t i = 0; i < ch_.size(); ++i) {
      if (!cfg_.channels[i].stop) { continue; }
      const Acc & a = s.after[i];
      if (a.samples < 3 || a.max_gap > cfg_.channels[i].max_gap || t - a.last > cfg_.channels[i].max_gap) { return false; }
    }
    return true;
  }
  void end_unlinked(int64_t t, int64_t wall, const char * reason) {
    auto s = std::move(unlinked_); forced_ = false;
    if (!s->told) { return; }
    s->reason = reason; s->end = t;
    tell(*s, "unlinked_motion", std::max(t, s->part_start), wall, true);
  }

  // ---- standing still ----
  bool stopping() const {
    for (size_t i = 0; i < ch_.size(); ++i) { if (cfg_.channels[i].stop && ch_[i].still_since < 0) { return false; } }
    return true;
  }
  bool confirmed() const {
    for (size_t i = 0; i < ch_.size(); ++i) {
      if (cfg_.channels[i].stop && (ch_[i].still_since < 0 || ch_[i].still_n < 3 || ch_[i].t - ch_[i].still_since < kStillHold)) { return false; }
    }
    return still_since() >= 0;
  }
  int64_t still_since() const {
    int64_t v = -1;
    for (size_t i = 0; i < ch_.size(); ++i) { if (cfg_.channels[i].stop) { v = std::max(v, ch_[i].still_since); } }
    return v;
  }
  int64_t still_last() const {
    int64_t v = -1;
    for (size_t i = 0; i < ch_.size(); ++i) { if (cfg_.channels[i].stop) { v = std::max(v, ch_[i].t); } }
    return v;
  }

  // ---- commands and measurements ----
  void observe(const Event & e) {
    if (e.kind == Event::kCommand) { commanded(e); return; }
    sample(e);
    if (settling_ && confirmed()) { resolve(e.t, false); }
  }
  void commanded(const Event & e) {
    if (!std::isfinite(e.a) || !std::isfinite(e.b)) { return; }
    const bool on = e.a != 0 || e.b != 0;
    CmdState & c = cmd_[e.i];
    if (on && (!c.on || e.t - c.last > kCmdGap)) {
      c.since = e.t;
      for (auto & h : ch_) { h.ident_since = e.t; h.ident_n = 0; }
    }
    c.on = on; c.last = e.t;
    Seg * s = open_ ? open_.get() : settling_ ? settling_.get() : nullptr;
    if (s && on) { s->moved_cmd = true; s->last_cmd = e.t; }
    if (!s || settling_) { s = unlinked_.get(); }
    if (s) { Cmd & k = s->cmd[e.i]; ++k.count; k.lin = std::max(k.lin, std::fabs(e.a)); k.ang = std::max(k.ang, std::fabs(e.b)); }
  }
  bool driven(size_t ch, int64_t t) const {  // a non-zero command has been going to this channel for a second
    for (size_t i = 0; i < cmd_.size(); ++i) {
      const auto & to = cfg_.delivered[i].channels;
      if (cmd_[i].on && t - cmd_[i].since >= kSec && t - cmd_[i].last <= kCmdGap && std::find(to.begin(), to.end(), cfg_.channels[ch].id) != to.end()) { return true; }
    }
    return false;
  }
  Acc * place(size_t i) {
    if (open_) { return &open_->acc[i]; }
    if (settling_) { return &settling_->after[i]; }
    return unlinked_ ? &unlinked_->acc[i] : nullptr;
  }

  void sample(const Event & e) {
    const Channel & c = cfg_.channels[e.i];
    Chan & h = ch_[e.i];
    Acc * a = place(e.i);
    Acc & count = a ? *a : nowhere_;
    if (!std::isfinite(e.a) || !std::isfinite(e.b) || !std::isfinite(e.c)) { ++count.invalid; return; }
    if (h.stamp_known && e.stamp == h.last_stamp) { ++count.same; if (++h.same_run >= 3 && a) { a->frozen_time = true; } return; }
    const bool back = h.stamp_known && e.stamp < h.last_stamp;
    h.last_stamp = e.stamp; h.stamp_known = true; h.same_run = 0;
    if (back) { ++count.reversed; h.rebased = true; return; }  // the next one is compared with this time

    double x = e.a, y = e.b, yaw = e.c;
    if (e.kind == Event::kWheels) {
      const double dl = h.have ? (e.a - h.left) * c.wheel_radius_m : 0, dr = h.have ? (e.b - h.right) * c.wheel_radius_m : 0;
      const double turn = (dr - dl) / c.wheel_separation_m, mid = h.yaw + turn / 2, s = (dl + dr) / 2;
      x = h.x + s * std::cos(mid); y = h.y + s * std::sin(mid); yaw = h.yaw + turn;
      h.left = e.a; h.right = e.b;
    } else {
      yaw = h.have ? h.yaw + std::remainder(yaw - h.yaw, 2 * M_PI) : yaw;
    }
    if (!h.have) {
      h.have = true; h.x = h.ax = x; h.y = h.ay = y; h.yaw = h.ayaw = yaw; h.t = e.t; h.wall = e.wall; h.stamp = e.stamp;
      h.rebased = false; h.ident_since = e.t; h.ident_n = 1;
      if (a) { count_sample(*a, c, h, e.t, e.t, x, y, x, y); }
      return;
    }

    const double step = std::hypot(x - h.x, y - h.y), turn = std::fabs(yaw - h.yaw), x0 = h.x, y0 = h.y;
    const int64_t t0 = h.t, wall0 = h.wall, dt_t = e.t - h.t, dt = h.rebased ? dt_t : e.stamp - h.stamp;
    h.x = x; h.y = y; h.yaw = yaw; h.t = e.t; h.wall = e.wall; h.stamp = e.stamp; h.rebased = false;
    const bool whole = dt_t <= c.max_gap && dt > 0;  // no speed across a hole in the measurement
    const double v = whole ? step * 1e9 / double(dt) : 0, w = whole ? turn * 1e9 / double(dt) : 0;
    h.moving = whole && (v > c.still.linear_mps || w > c.still.angular_rps);
    if (!whole || h.moving) { h.still_since = -1; h.still_n = 0; }
    else if (h.still_since < 0) { h.still_since = t0; h.still_n = 2; } else { ++h.still_n; }
    if (step == 0 && turn == 0) { ++h.ident_n; } else { h.ident_n = 1; h.ident_since = e.t; }

    if (!open_ && !settling_ && c.stop) { without_permit(t0, wall0, e.i); }
    a = place(e.i);
    double moved = std::hypot(x - h.ax, y - h.ay), turned = std::fabs(yaw - h.ayaw);
    if (moved >= c.band_m - 1e-12) { h.ax = x; h.ay = y; } else { moved = 0; }
    if (turned >= c.band_rad - 1e-12) { h.ayaw = yaw; } else { turned = 0; }
    if (a) {
      a->dist += moved; a->yaw += turned;
      count_sample(*a, c, h, t0, e.t, x0, y0, x, y);
      if (whole) { a->lin.add(v); a->ang.add(w); if (h.moving) { a->moving += dt_t; } }
      if (h.ident_n >= 10 && e.t - h.ident_since >= kSec && driven(e.i, e.t)) { a->frozen_position = true; }
    }
    if (c.stop) { last_stop_sample_ = e.t; last_stop_wall_ = e.wall; }
    if (!open_ && !settling_ && unlinked_) { after_sample(e); }
  }
  void count_sample(Acc & a, const Channel & c, const Chan &, int64_t t0, int64_t t, double x0, double y0, double x, double y) {
    const int64_t start = period_start(a);
    if (!a.any) {
      a.any = true; a.first = t; a.x0 = x0; a.y0 = y0;
      a.max_gap = std::max(a.max_gap, t - start);
      if (t - start > c.max_gap || t - t0 > c.max_gap) { a.gap_start = true; }
    } else {
      a.max_gap = std::max(a.max_gap, t - a.last);
      if (t - a.last > c.max_gap) { a.gap_middle = true; }
    }
    a.last = t; a.x1 = x; a.y1 = y; ++a.samples;
  }
  int64_t period_start(const Acc & a) const {
    const Seg * s = open_ ? open_.get() : settling_ ? settling_.get() : unlinked_.get();
    const bool after = settling_ && &a >= settling_->after.data() && &a < settling_->after.data() + settling_->after.size();
    return after ? s->end : s->part_start;
  }

  // ---- motion without a permit ----
  void without_permit(int64_t t0, int64_t wall0, size_t i) {
    if (!unlinked_ && ch_[i].moving) { unlinked_ = segment(t0, wall0); started_by_ = i; }
    else if (unlinked_ && !unlinked_->told && !forced_ && i == started_by_ && !ch_[i].moving) { unlinked_.reset(); }  // too short to tell
  }
  void after_sample(const Event & e) {
    if (!unlinked_->told) {
      if (stopping() && confirmed()) { unlinked_.reset(); forced_ = false; return; }
      if (!ch_[e.i].moving || (!forced_ && e.t - unlinked_->start < kUnlinkedHold)) { return; }
      if (!forced_) { unlinked_->number = ++unlinked_count_; }
      unlinked_->told = true; forced_ = false;
      tell(*unlinked_, "unlinked_motion", e.t, e.wall, false);  // at once: somebody may want to know now
      return;
    }
    cut(e.t);
    if (confirmed()) { end_unlinked(e.t, e.wall, "stopped"); }
  }

  // ---- writing ----
  void head(Json & j, const char * entry) {
    j.open().key("v").num(int64_t(2)).kv("entry", entry).kv("robot_id", cfg_.robot_id).kv("robot_class", cfg_.robot_class);
    j.key("observer").open().kv("run_id", run_id_).key("n").num(++n_).key("build_info").text(build_info_, 512).kv("config_sha256", cfg_.sha256).close();
  }
  void tell(Seg & s, const char * entry, int64_t t, int64_t wall, bool final) {
    Json j; head(j, entry);
    const bool permit = std::string(entry) == "action";
    if (permit) {
      j.key("permit").open().kv("token_id", s.token).kv("chain_id", s.chain).key("segment").num(s.number).kv("mode", s.mode).kv("gate_config_digest", s.digest).close();
    } else {
      j.key("unlinked").open().key("id").num(s.number).close();
    }
    j.key("part").num(s.part).kv("final", final);
    if (permit) { j.kv("start_seen", s.start_seen); }
    if (final) {
      j.key("end").open().kv("reason", s.reason);
      if (!s.match.empty()) { j.kv("match", s.match); }
      if (!s.by.state.empty()) { j.kv("state", s.by.state).kv("code", s.by.reason).kv("detail", s.by.detail); }
      j.close();
    }
    j.key("start_ms").num(s.part_wall).key("end_ms").num(wall).key("duration_ms").num((t - s.part_start) / kMs);
    const int64_t until = final && permit ? std::max(t, looked_until_) : t;  // what this part covers, for the links
    const char * heard = gate_off_.word(s.part_start, until);
    // Motion without a permit that begins within settle_s after the gate was first heard: a permit may have ended just before.
    if (!heard && !permit && gate_off_.within(s.part_start - settle(), s.part_start) > 0) { heard = "partly"; }
    if (heard) { j.kv("gate_link", heard); }
    j.key("delivered").list();
    for (size_t i = 0; i < s.cmd.size(); ++i) {
      j.open().kv("id", cfg_.delivered[i].id).key("count").num(s.cmd[i].count);
      if (s.cmd[i].count) { j.kv("max_linear_mps", s.cmd[i].lin).kv("max_angular_rps", s.cmd[i].ang); }
      if (const char * w = cmd_off_[i].word(s.part_start, until)) { j.kv("link", w); }
      j.close();
    }
    j.end();
    if (final && permit) {
      j.key("stop").open().kv("state", stop_state_);
      if (s.moved_cmd) { j.key("last_motion_command_ms").num((s.last_cmd - s.end) / kMs); }
      if (first_still_ >= 0) { j.key("first_still_after_ms").num(first_still_).key("confirmed_after_ms").num(confirmed_after_); }
      j.close();
    }
    j.key("channels").list();
    for (size_t i = 0; i < s.acc.size(); ++i) { channel(j, cfg_.channels[i], s.acc[i], final && permit ? &s.after[i] : nullptr, chan_off_[i].word(s.part_start, until), t); }
    j.end().close();
    emit_(j.str());
    ++s.part; s.part_start = t; s.part_wall = wall;
    s.acc.assign(s.acc.size(), Acc{}); s.cmd.assign(s.cmd.size(), Cmd{});
  }
  void channel(Json & j, const Channel & c, Acc a, const Acc * after, const char * link, int64_t end) {
    const bool gap_end = a.any && end - a.last > c.max_gap;
    if (a.any) { a.max_gap = std::max(a.max_gap, end - a.last); }
    const bool partial = a.gap_start || a.gap_middle || gap_end || a.frozen_time || a.samples < 2;
    j.open().kv("id", c.id).kv("kind", c.kind).kv("source", c.source).kv("source_auth", source_auth_).kv("basis", c.basis);
    j.kv("state", !a.any ? "absent" : partial ? "partial" : "ok");
    j.key("reasons").list();
    for (auto & r : {std::make_pair(a.gap_start, "gap_start"), {a.gap_middle, "gap_middle"}, {gap_end, "gap_end"},
                     {a.frozen_position, "frozen_position"}, {a.frozen_time, "frozen_time"}, {a.invalid > 0, "invalid"}}) {
      if (r.first) { j.text(r.second); }
    }
    j.end().key("samples").num(a.samples);
    if (a.any) { j.key("max_gap_ms").num(a.max_gap / kMs); }
    j.key("dropped").open().key("invalid").num(a.invalid).key("same_time").num(a.same).key("reversed").num(a.reversed).key("late").num(a.late).close();
    if (c.uncertainty) { j.key("uncertainty").open().kv("linear_mps", c.uncertainty->linear_mps).kv("angular_rps", c.uncertainty->angular_rps).close(); }
    if (a.any) {
      j.key("values").open().kv("distance_m", a.dist).kv("net_m", std::hypot(a.x1 - a.x0, a.y1 - a.y0)).kv("yaw_rad", a.yaw);
      if (a.lin.n) {
        j.kv("max_linear_mps", a.lin.max()).kv("max_raw_linear_mps", a.lin.raw).kv("max_angular_rps", a.ang.max()).kv("max_raw_angular_rps", a.ang.raw);
        j.key("moving_ms").num(a.moving / kMs);
      }
      j.close();
    }
    if (after && after->any) { j.key("after_end").open().kv("distance_m", after->dist).kv("yaw_rad", after->yaw).close(); }
    if (link) { j.kv("link", link); }
    j.close();
  }

  Config cfg_;
  std::string run_id_, build_info_, source_auth_;
  Emit emit_;
  std::vector<Chan> ch_;
  std::vector<CmdState> cmd_;
  Off gate_off_;
  std::vector<Off> cmd_off_, chan_off_;
  int64_t looked_until_ = 0;
  std::multimap<int64_t, Event> queue_;
  std::vector<Event> held_;
  std::unique_ptr<Seg> open_, settling_, unlinked_;
  std::vector<std::pair<std::string, int64_t>> tokens_;
  Acc nowhere_;  // counts of messages that fall in no period
  int64_t mark_ = INT64_MIN, wall_t_ = 0, wall_ms_ = 0, watching_ = 0, n_ = 0, late_end_ = 0, unlinked_count_ = 0;
  int64_t last_stop_sample_ = 0, last_stop_wall_ = 0, first_still_ = -1, confirmed_after_ = -1;
  size_t started_by_ = 0;
  const char * stop_state_ = "not_measured";
  int64_t last_advance_ = 0;
  bool awake_ = false;
  bool is_watching_ = false, seen_ = false, forced_ = false;
};

}  // namespace pail_action
