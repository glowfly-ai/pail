// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
//
// The observer's side of the socket (test T-Q5, T-Q6), against an agent played by the test: what is not acknowledged is
// sent again, what is dropped is counted exactly, and a slow or absent agent holds up nothing.
#include <signal.h>

#include <cstdio>
#include <cstdlib>
#include <map>

#include "pail_action/link.hpp"

using namespace pail_action;

static int failures = 0;
#define CHECK(c) do { if (!(c)) { ++failures; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)

static const char * kConfig =
  "config\tSHA\trobot-01\tdiff_drive_amr\t5\n"
  "channel\tbase\tbase_motion\twheel_joints\t/joint_states\tsensor_msgs/msg/JointState\twheel_encoder\tmeasured\tl\tr\t0.033\t0.287\t1\t0.005\t0.02\t0.002\t0.01\t0.005\t0.02\t500\n"
  "delivered\tdrive\t/drive_cmd_vel\tgeometry_msgs/msg/Twist\tbase\nend\n";

// An agent: answers by `reply` for each line; "" = store it and cut the connection before the answer.
struct Agent {
  std::string path, config = kConfig;
  std::function<std::string(const std::string &)> reply;
  std::mutex m; std::vector<std::string> got;
  int fd = -1; std::atomic<bool> stop{false}; std::thread t;
  void start() {
    ::unlink(path.c_str());
    fd = ::socket(AF_UNIX, SOCK_STREAM, 0); sockaddr_un a{}; a.sun_family = AF_UNIX; std::strcpy(a.sun_path, path.c_str());
    if (::bind(fd, reinterpret_cast<sockaddr *>(&a), sizeof a) || ::listen(fd, 4)) { perror("agent"); exit(2); }
    stop = false;
    t = std::thread([this] { serve(); });
  }
  void end() { stop = true; if (t.joinable()) { t.join(); } ::close(fd); ::unlink(path.c_str()); }
  std::vector<std::string> all() { std::lock_guard<std::mutex> l(m); return got; }
  void serve() {
    sigset_t s; sigemptyset(&s); sigaddset(&s, SIGPIPE); pthread_sigmask(SIG_BLOCK, &s, nullptr);  // this side only: the link must not raise it
    int c = -1; std::string in;
    while (!stop) {
      pollfd p{c < 0 ? fd : c, POLLIN, 0};
      if (::poll(&p, 1, 20) <= 0) { continue; }
      if (c < 0) {
        c = ::accept(fd, nullptr, nullptr); in.clear();
#ifdef SO_NOSIGPIPE
        int one = 1; ::setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
        continue; }
      char b[4096]; const ssize_t n = ::read(c, b, sizeof b);
      if (n <= 0) { ::close(c); c = -1; continue; }
      in.append(b, size_t(n));
      for (size_t e; c >= 0 && (e = in.find('\n')) != std::string::npos;) {
        const std::string l = in.substr(0, e); in.erase(0, e + 1);
        std::string a = config;
        if (l != "config") { a = reply(l); { std::lock_guard<std::mutex> g(m); got.push_back(l); } if (a.empty()) { ::close(c); c = -1; break; } a += "\n"; }
        if (::write(c, a.data(), a.size()) < 0) { ::close(c); c = -1; }
      }
    }
    if (c >= 0) { ::close(c); }
  }
};

static bool until(const std::function<bool()> & f, int ms = 8000) { for (int i = 0; i < ms / 10; ++i) { if (f()) { return true; } std::this_thread::sleep_for(std::chrono::milliseconds(10)); } return f(); }

int main() {
  char d[] = "/tmp/plXXXXXX"; if (!mkdtemp(d)) { return 2; }
  const std::string path = std::string(d) + "/a.sock";
  {
    auto c = parse_config({split(kConfig, '\n')[0], split(kConfig, '\n')[1], split(kConfig, '\n')[2]});
    CHECK(c && c->robot_id == "robot-01" && c->channels[0].stop && c->channels[0].left_joint == "l" && c->channels[0].max_gap == 500 * kMs && c->channels[0].uncertainty && c->channels[0].uncertainty->linear_mps == 0.005 && c->delivered[0].channels[0] == "base");
    CHECK(!parse_config({"config\tSHA\trobot-01\tx\t5"})); CHECK(!parse_config({"config\tSHA\trobot-01\tx\t5", "wheel\tx"})); CHECK(!parse_config({"config\tSHA\trobot-01\tx\tfive"}));
  }
  {  // nobody listens: 1,500 records, 1,000 are kept, 500 are counted; sending never waits
    Link l(path, 1000);
    const auto t = std::chrono::steady_clock::now();
    for (int i = 0; i < 1500; ++i) { l.send(std::to_string(i)); }
    CHECK(std::chrono::steady_clock::now() - t < std::chrono::milliseconds(200));
    CHECK(l.pending() == 1000); CHECK(l.dropped() == 500); CHECK(!l.config()); CHECK(until([&] { return !l.trouble().empty(); }));
    Agent a; a.path = path; a.reply = [](const std::string &) { return "ok"; }; a.start();
    CHECK(until([&] { return l.pending() == 0; }));
    auto g = a.all(); CHECK(g.size() == 1000 && g.front() == "500" && g.back() == "1499"); CHECK(l.config() && l.changes() == 0);
    // the agent is started again with another configuration while nothing is sent
    a.end(); a.config.replace(a.config.find("SHA"), 3, "NEW"); a.start();
    CHECK(until([&] { return l.changes() == 1; })); CHECK(l.config()->sha256 == "NEW");
    a.end();
  }
  {  // the answer is lost, then "retry", then "refused": the same record again, and once refused never again
    Agent a; a.path = path; int n = 0; a.reply = [&](const std::string & s) -> std::string { ++n; return n == 1 ? "" : n == 2 ? "retry rate" : s == "bad" ? "refused format" : "ok"; }; a.start();
    Link l(path); l.send("x"); l.send("bad"); l.send("y");
    CHECK(until([&] { return l.pending() == 0; }));
    CHECK((a.all() == std::vector<std::string>{"x", "x", "x", "bad", "y"})); CHECK(l.refused() == 1); CHECK(l.dropped() == 0);
    a.end();
  }
  {  // an agent that never answers does not keep the program from ending
    Agent a; a.path = path; a.reply = [](const std::string &) { std::this_thread::sleep_for(std::chrono::seconds(1)); return "retry full"; }; a.start();
    const auto t = std::chrono::steady_clock::now();
    { Link l(path); l.send("x"); std::this_thread::sleep_for(std::chrono::milliseconds(300)); CHECK(!l.drained(200)); }
    CHECK(std::chrono::steady_clock::now() - t < std::chrono::seconds(4));
    a.end();
  }
  ::rmdir(d);
  printf("%s\n", failures ? "FAIL" : "PASS");
  return failures ? 1 : 0;
}
