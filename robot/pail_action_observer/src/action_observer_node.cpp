// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
//
// The action observer: reads the gate's permit and state, the commands on their way to the drive and the robot's own
// measurements, and hands a summary of every permit to the robot agent (oss/spec/ACTION_RECORD.md). It subscribes only.
// The gate does not know it and does not wait for it.
#include <unistd.h>

#include <chrono>
#include <cmath>
#include <cstdlib>
#include <fstream>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "geometry_msgs/msg/twist.hpp"
#include "geometry_msgs/msg/twist_stamped.hpp"
#include "nav_msgs/msg/odometry.hpp"
#include "pail_action/link.hpp"
#include "pail_action/link_watch.hpp"
#include "pail_action/recorder.hpp"
#include "pail_msgs/msg/gate_state.hpp"
#include "pail_msgs/msg/permit.hpp"
#include "rclcpp/rclcpp.hpp"
#include "sensor_msgs/msg/joint_state.hpp"

#ifndef PAIL_ACTION_VERSION
#define PAIL_ACTION_VERSION "-"
#endif

using namespace std::chrono_literals;
using pail_action::kMs;
using pail_action::kSec;
using pail_action::Source;

namespace {

std::string env(const char * k, const char * def) { const char * v = std::getenv(k); return v && *v ? v : def; }

int64_t mono() { return std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch()).count(); }
int64_t wall() { return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count(); }

std::string random_id() {
  unsigned char b[16] = {};
  std::ifstream("/dev/urandom", std::ios::binary).read(reinterpret_cast<char *>(b), sizeof b);
  std::string s;
  char x[3];
  for (unsigned char c : b) { snprintf(x, sizeof x, "%02x", c); s += x; }
  return s;
}

// What lasts as long as one configuration: the records keep their run and their numbers when the node is made again.
struct Session {
  Session(pail_action::Link & l, const pail_action::Config & cfg)
  : link(l), changes(l.changes()), dropped(l.dropped()), refused(l.refused()), run_id(random_id()),
    // topics are authenticated only when SROS 2 enforces it for this process
    rec(cfg, run_id, "pail-build:v1:action_observer:" + env("PAIL_BUILD_VERSION", PAIL_ACTION_VERSION) + ":" + env("PAIL_BUILD_GIT_SHA", "-") + ":-:-",
      env("ROS_SECURITY_ENABLE", "") == "true" && env("ROS_SECURITY_STRATEGY", "") == "Enforce" ? "sros2" : "none",
      [this](const std::string & s) { link.send(s); }) {}
  pail_action::Link & link;
  int changes;
  int64_t dropped, refused, beat = 0;
  std::string run_id;
  pail_action::Recorder rec;
  pail_action::LinkWatch watch;
};

class ActionObserver : public rclcpp::Node {
 public:
  ActionObserver(Session & s, const pail_action::Config & cfg)
  : Node("pail_action_observer"), s_(s), link_(s.link), rec_(s.rec) {
    permit_ = create_subscription<pail_msgs::msg::Permit>("/pail/permit", rclcpp::QoS(50).best_effort(),
      [this](pail_msgs::msg::Permit::ConstSharedPtr m) { rec_.permit(mono(), wall(), m->active_token_id); });
    gate_ = create_subscription<pail_msgs::msg::GateState>("/pail/gate_state", rclcpp::QoS(200).reliable(),
      [this](pail_msgs::msg::GateState::ConstSharedPtr m) {
        rec_.gate(mono(), wall(), {m->state, m->reason, m->detail, m->active_chain_id, m->active_token_id, m->completed_token_id, m->effective_mode, m->config_digest});
      });
    sources_.push_back({Source::kGate, 0, "gate", nullptr});
    const rclcpp::QoS sensors = rclcpp::QoS(50).best_effort();  // reads reliable publishers too
    for (size_t i = 0; i < cfg.channels.size(); ++i) {
      const auto & c = cfg.channels[i];
      rclcpp::SubscriptionBase::SharedPtr sub;
      if (c.reader == "wheel_joints") {
        sub = create_subscription<sensor_msgs::msg::JointState>(c.topic, sensors,
          [this, i, left = c.left_joint, right = c.right_joint](sensor_msgs::msg::JointState::ConstSharedPtr m) { wheels(i, left, right, *m); });
      } else {
        sub = create_subscription<nav_msgs::msg::Odometry>(c.topic, sensors,
          [this, i](nav_msgs::msg::Odometry::ConstSharedPtr m) {
            const auto & p = m->pose.pose.position; const auto & q = m->pose.pose.orientation;
            rec_.pose(mono(), wall(), i, stamp(m->header.stamp), p.x, p.y, std::atan2(2 * (q.w * q.z + q.x * q.y), 1 - 2 * (q.y * q.y + q.z * q.z)));
          });
      }
      sources_.push_back({Source::kChannel, i, c.id, sub});
    }
    for (size_t i = 0; i < cfg.delivered.size(); ++i) {
      const auto & d = cfg.delivered[i];
      rclcpp::SubscriptionBase::SharedPtr sub;
      if (d.type == "geometry_msgs/msg/Twist") {
        sub = create_subscription<geometry_msgs::msg::Twist>(d.topic, sensors, [this, i](geometry_msgs::msg::Twist::ConstSharedPtr m) { command(i, *m); });
      } else if (d.type == "geometry_msgs/msg/TwistStamped") {
        sub = create_subscription<geometry_msgs::msg::TwistStamped>(d.topic, sensors, [this, i](geometry_msgs::msg::TwistStamped::ConstSharedPtr m) { command(i, m->twist); });
      } else {
        RCLCPP_WARN(get_logger(), "delivered %s: type %s is not read by this version", d.id.c_str(), d.type.c_str());
        continue;
      }
      sources_.push_back({Source::kDelivered, i, d.id, sub});
    }
    // nothing is connected yet: until a source has a publisher, what is not seen is not told as "there was none"
    const int64_t now = mono(), at = wall();
    for (auto & x : sources_) { rec_.link(now, at, x.kind, x.i, false); }
    timer_ = create_wall_timer(50ms, [this] { tick(); });
    RCLCPP_INFO(get_logger(), "action observer: on (%zu channels, configuration %s, run %s)", cfg.channels.size(), cfg.sha256.substr(0, 12).c_str(), s_.run_id.c_str());
  }
  ~ActionObserver() override { rec_.not_watching(); }

  void finish() { rec_.finish(mono()); }
  bool config_changed() { return link_.changes() != s_.changes; }
  // A source stayed unconnected: the caller makes the node again, which joins the ROS 2 network as a new participant.
  bool rejoin() const { return rejoin_; }

 private:
  struct Src { Source kind; size_t i; std::string name; rclcpp::SubscriptionBase::SharedPtr sub; bool on = false; };

  static int64_t stamp(const builtin_interfaces::msg::Time & t) { return int64_t(t.sec) * kSec + t.nanosec; }

  void wheels(size_t i, const std::string & left, const std::string & right, const sensor_msgs::msg::JointState & m) {
    int l = -1, r = -1;
    for (size_t k = 0; k < m.name.size() && k < m.position.size(); ++k) { if (m.name[k] == left) { l = int(k); } else if (m.name[k] == right) { r = int(k); } }
    if (l < 0 || r < 0) { return; }  // joints of another part of the robot on the same topic
    rec_.wheels(mono(), wall(), i, stamp(m.header.stamp), m.position[l], m.position[r]);
  }
  void command(size_t i, const geometry_msgs::msg::Twist & m) { rec_.command(mono(), wall(), i, std::hypot(m.linear.x, m.linear.y), m.angular.z); }

  // Which sources have a publisher. The gate counts as connected only with both of its topics.
  bool links(int64_t now) {
    bool all = true;
    for (auto & x : sources_) {
      const bool on = x.sub ? x.sub->get_publisher_count() > 0 : permit_->get_publisher_count() > 0 && gate_->get_publisher_count() > 0;
      if (on != x.on) { x.on = on; rec_.link(now, wall(), x.kind, x.i, on); }
      all = all && on;
    }
    return all;
  }

  void tick() {
    const int64_t now = mono();
    rec_.advance(now);
    if (++ticks_ % 5 == 1) {
      const bool on = permit_->get_publisher_count() > 0;
      if (on && !gate_on_) { rec_.watching(now); } else if (!on && gate_on_) { rec_.not_watching(); }
      gate_on_ = on;
      const bool all = links(now);
      std::string missing;
      for (auto & x : sources_) { if (!x.on) { missing += (missing.empty() ? "" : ", ") + x.name; } }
      if (missing != said_) {  // said once per change, so an operator can see what the records will not have
        if (all) { RCLCPP_INFO(get_logger(), "action observer: every source is connected"); }
        else if (said_.empty()) { RCLCPP_WARN(get_logger(), "action observer: not connected any more: %s", missing.c_str()); }
        else { RCLCPP_INFO(get_logger(), "action observer: not connected yet: %s", missing.c_str()); }
        said_ = missing;
      }
      if (!rejoin_ && s_.watch.update(now, all, rec_.live(), rec_.moving(now))) {
        const int64_t at = wall(), since = at - (now - s_.watch.since()) / kMs;
        rec_.other("gap", [&](pail_action::Json & j) { j.key("gap").open().kv("reason", "link_lost").kv("count", "unknown").key("start_ms").num(since).key("end_ms").num(at).close(); });
        RCLCPP_WARN(get_logger(), "action observer: joining again (not connected: %s; attempt %d)", missing.c_str(), s_.watch.attempt());
        rejoin_ = true;
      }
      tell_lost("observer_overflow", link_.dropped(), s_.dropped);
      tell_lost("observer_refused", link_.refused(), s_.refused);
      const auto t = link_.trouble();
      if (!t.empty()) { RCLCPP_WARN_THROTTLE(get_logger(), *get_clock(), 60000, "action observer: %s (%zu records wait)", t.c_str(), link_.pending()); }
    }
    if (now - s_.beat >= 60 * kSec) {
      s_.beat = now;
      rec_.other("heartbeat", [this](pail_action::Json & j) {
        j.key("heartbeat").open().key("pending").num(int64_t(link_.pending())).key("dropped").num(link_.dropped()).key("late_end").num(rec_.late_end())
          .kv("permit_live", rec_.live()).kv("gate_connected", sources_[0].on).close();
      });
    }
  }
  void tell_lost(const char * reason, int64_t count, int64_t & told) {
    if (count <= told || link_.pending() > 500) { return; }
    const int64_t n = count - told, at = wall();
    told = count;
    rec_.other("gap", [&](pail_action::Json & j) { j.key("gap").open().kv("reason", reason).key("count").num(n).key("start_ms").num(at).key("end_ms").num(at).close(); });
  }

  Session & s_;
  pail_action::Link & link_;
  pail_action::Recorder & rec_;
  uint64_t ticks_ = 0;
  bool gate_on_ = false, rejoin_ = false;
  std::string said_ = "-";  // what the log last said is not connected
  rclcpp::Subscription<pail_msgs::msg::Permit>::SharedPtr permit_;
  rclcpp::Subscription<pail_msgs::msg::GateState>::SharedPtr gate_;
  std::vector<Src> sources_;
  rclcpp::TimerBase::SharedPtr timer_;
};

}  // namespace

int main(int argc, char ** argv) {
  rclcpp::init(argc, argv);
  if (::nice(10) == -1) { /* already lower: keep it */ }
  {
    pail_action::Link link(env("PAIL_ACTION_SOCK", "/run/pail-action/action.sock"));
    auto log = rclcpp::get_logger("pail_action_observer");
    for (int i = 0; rclcpp::ok(); ++i) {
      const auto cfg = link.config();
      if (!cfg) {  // the agent is not up yet, or action recording is off there
        if (i % 600 == 20) { RCLCPP_WARN(log, "action observer: waiting for the configuration: %s", link.trouble().c_str()); }
        std::this_thread::sleep_for(100ms);
        continue;
      }
      Session session(link, *cfg);
      for (bool again = true; again && rclcpp::ok();) {
        // The ROS 2 layer makes its participant with the first node and removes it with the last one: a new node is a new
        // participant, with a new try at every connection.
        auto node = std::make_shared<ActionObserver>(session, *cfg);
        rclcpp::executors::SingleThreadedExecutor ex;
        ex.add_node(node);
        while (rclcpp::ok() && !node->config_changed() && !node->rejoin()) { ex.spin_once(100ms); }
        ex.remove_node(node);
        again = node->rejoin() && !node->config_changed();
        if (!again) { node->finish(); }
      }
      if (rclcpp::ok()) { RCLCPP_INFO(log, "action observer: the configuration changed; starting again with the new one"); }
    }
    link.drained(2000);
  }
  rclcpp::shutdown();
  return 0;
}
