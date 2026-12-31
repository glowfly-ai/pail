// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
//
// Tests T-SM-N3 and T-SM-M2 (0.2.11): what the gate node attests, and what attesting costs in memory.
//
// The real node, in the mode in which it attests (grpc), against a token service in this process that answers
// Attest and keeps what it was sent. The node measures the program it runs in, which here is this test program
// (about as large as the gate, because it contains the gate node).
//
//  T-SM-N3  every attestation carries the SHA-256 of the running program file: compared with libsodium's one-call
//           hash over the bytes of /proc/self/exe, read by this test at the very end.
//  T-SM-M2  the process's resident memory does not step up at a periodic attestation. Before the change the node
//           read its program file whole and copied it, and its memory stayed about 30 MiB higher from the first
//           periodic attestation on (TurtleBot3, 2026-12-23: 37,148 kB -> 67,084 kB). Two readings (rev. 4,
//           2026-12-25), each at most 1,024 kB:
//    M2a    across the first periodic attestation (the first work of the node's worker thread; this is where the
//           defect of 2026-12-24 showed: +13,736 kB here);
//    M2b    across the next two periodic attestations together (memory that grows with every attestation, above
//           about 512 kB each).
//           The memory is sampled 0.4 s after the start (the first periodic attestation comes 2 s after it, so a
//           held-up test thread does not sample inside it), 0.3 s after the first periodic attestation has
//           arrived, and 0.3 s after the third.
//           This program turns transparent huge pages off for itself first, and fails if it cannot. With them on,
//           resident memory moves in steps of one huge page (2,048 kB) that have nothing to do with the node: with
//           glibc 2.43 (Ubuntu 26.04) the first memory any thread takes is one huge page, resident at once, and a
//           smaller growth after it is not seen at all. Measured 2026-12-25 on Lyrical with huge pages on: 5 of 12
//           runs had such a step in the M2b window (a thread of this test's token service), and a variant that
//           kept 64 KiB at every measurement showed +0 kB. With them off both distributions read the same
//           (M2a 92-136 kB, M2b 64-256 kB). The gate alone, huge pages on, Lyrical: 2,048 kB once at the first
//           periodic attestation, then flat for 31 more (research/lyrical-memstep in the main PAIL-v2 tree).
#define PAIL_PEP_GATE_UNDER_TEST 1
#include "../src/pep_gate_node.cpp"

#include "tb7_policy_fixture.hpp"

#include <sys/prctl.h>

#include <cerrno>
#include <cstring>

#include <grpcpp/grpcpp.h>

#include "token_service.grpc.pb.h"

namespace {

long rss_kb() {
  std::ifstream f("/proc/self/status");
  std::string line;
  while (std::getline(f, line)) {
    if (line.rfind("VmRSS:", 0) == 0) { return std::stol(line.substr(6)); }
  }
  return -1;
}

#ifndef PR_SET_THP_DISABLE
#define PR_SET_THP_DISABLE 41
#endif

// THP_enabled of /proc/self/status: 1 = transparent huge pages may back this process, 0 = turned off for it,
// -1 = the kernel does not say.
int thp_enabled() {
  std::ifstream f("/proc/self/status");
  std::string line;
  while (std::getline(f, line)) {
    if (line.rfind("THP_enabled:", 0) == 0) { return std::stoi(line.substr(12)); }
  }
  return -1;
}

struct Seen {
  std::string measurement, component, robot_id;
};

class Issuer final : public pail::token::v1::TokenService::Service {
 public:
  grpc::Status Attest(grpc::ServerContext *, const pail::token::v1::AttestRequest *q,
                      pail::token::v1::AttestResponse *r) override {
    {
      std::lock_guard<std::mutex> lock(mu_);
      seen_.push_back({q->measurement_sha256(), q->component(), q->robot_id()});
    }
    r->set_status("OK");
    r->set_ttl_s(60);
    return grpc::Status::OK;
  }
  std::vector<Seen> seen() {
    std::lock_guard<std::mutex> lock(mu_);
    return seen_;
  }

 private:
  std::mutex mu_;
  std::vector<Seen> seen_;
};

std::string hex(const std::string &raw) {
  static const char *k = "0123456789abcdef";
  std::string h;
  for (unsigned char c : raw) { h.push_back(k[c >> 4]); h.push_back(k[c & 0xF]); }
  return h;
}

}  // namespace

int main() {
  setvbuf(stdout, nullptr, _IONBF, 0);
  // before any thread of this program takes memory: see T-SM-M2 above
  if (prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0) != 0) {
    std::printf("FAIL T-SM-M2 transparent huge pages could not be turned off for this process (prctl: %s); "
                "with them on the memory readings move in steps of 2,048 kB\n", std::strerror(errno));
    return 1;
  }
  if (thp_enabled() != 0) {
    std::printf("FAIL T-SM-M2 /proc/self/status does not say THP_enabled: 0 after turning them off (it reads %d)\n",
                thp_enabled());
    return 1;
  }
  unsetenv("PAIL_CORE_COMM_CONTRACT");
  setenv("PAIL_PROFILE", "dev", 1);
  setenv("PAIL_SEAL_DEADLINE_MS", "50", 1);
  setenv("PAIL_GRPC_TLS", "off", 1);
  setenv("PAIL_GRPC_INSECURE_ACK", "i-accept-plaintext", 1);
  setenv("PAIL_LINK_GUARD", "off", 1);  // nobody else is on this ROS domain; the gate must not leave for that

  Issuer issuer;
  int port = 0;
  grpc::ServerBuilder builder;
  builder.AddListeningPort("127.0.0.1:0", grpc::InsecureServerCredentials(), &port);
  builder.RegisterService(&issuer);
  std::unique_ptr<grpc::Server> server = builder.BuildAndStart();
  if (!server || port == 0) { std::printf("FAIL the token service of the test did not start\n"); return 1; }

  const std::string addr = "token_service_addr:=127.0.0.1:" + std::to_string(port);
  const char *args[] = {"test_self_measure_node", "--ros-args", "-p", "token_provider_mode:=grpc", "-p", "robot_id:=sm-robot",
                        "-p", addr.c_str(), "-p", "attest_interval_s:=2", "-p", kTb7PolicyFileArg};
  rclcpp::init(sizeof(args) / sizeof(args[0]), args);
  bool ok = true;
  auto check = [&](bool good, const char *what) { std::printf("%s %s\n", good ? "PASS" : "FAIL", what); ok = good && ok; };
  long rss_start = -1, rss_first = -1, rss_end = -1;
  std::vector<Seen> seen;
  {
    auto node = std::make_shared<PepGateNode>();  // attests once here, on this thread
    rclcpp::executors::SingleThreadedExecutor ex;
    ex.add_node(node);
    std::thread spin([&] { ex.spin(); });
    std::this_thread::sleep_for(std::chrono::milliseconds(400));
    const size_t at_start = issuer.seen().size();
    rss_start = rss_kb();  // after the attestation of the start, before the first periodic one (2 s after the start)
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(40);
    while (issuer.seen().size() < at_start + 1 && std::chrono::steady_clock::now() < until) {
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    rss_first = rss_kb();  // after the first periodic attestation (the worker thread's first work)
    while (issuer.seen().size() < at_start + 3 && std::chrono::steady_clock::now() < until) {
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    rss_end = rss_kb();
    seen = issuer.seen();
    std::printf("  attestations: %zu at the start sample, %zu at the end; resident memory %ld kB -> %ld kB -> %ld kB "
                "(first periodic attestation %+ld kB, the next two %+ld kB)\n",
                at_start, seen.size(), rss_start, rss_first, rss_end, rss_first - rss_start, rss_end - rss_first);
    check(at_start == 1, "T-SM-N3 the node attested once when it started");
    check(seen.size() >= at_start + 3, "T-SM-N3 three periodic attestations arrived (attest_interval_s:=2)");
    ex.cancel();
    spin.join();
    ex.remove_node(node);
  }
  rclcpp::shutdown();
  server->Shutdown();

  check(thp_enabled() == 0, "T-SM-M2 transparent huge pages were off for this process to the end");
  check(rss_start > 0 && rss_first > 0 && rss_first - rss_start <= 1024,
        "T-SM-M2a resident memory grew by at most 1024 kB across the first periodic attestation");
  check(rss_first > 0 && rss_end > 0 && rss_end - rss_first <= 1024,
        "T-SM-M2b resident memory grew by at most 1024 kB across the next two periodic attestations");

  // the reference, last of all: this test may hold the whole file, the node may not
  std::string whole;
  {
    std::ifstream f("/proc/self/exe", std::ios::binary);
    whole.assign((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
  }
  unsigned char digest[crypto_hash_sha256_BYTES];
  crypto_hash_sha256(digest, reinterpret_cast<const unsigned char *>(whole.data()), whole.size());
  const std::string want(reinterpret_cast<const char *>(digest), sizeof(digest));
  std::printf("  program file: %zu bytes, sha256 %s\n", whole.size(), hex(want).c_str());
  check(whole.size() > 1000000, "T-SM-N3 the reference read the program file");
  bool same = !seen.empty(), named = !seen.empty();
  for (const Seen &s : seen) {
    same = same && s.measurement == want;
    named = named && s.component == "pep_gate" && s.robot_id == "sm-robot";
    if (s.measurement != want) { std::printf("  attested %s\n", s.measurement.empty() ? "(empty)" : hex(s.measurement).c_str()); }
  }
  check(same, "T-SM-N3 every attestation carries the sha256 of the running program file");
  check(named, "T-SM-N3 every attestation names the component pep_gate and the robot");

  std::printf("%s\n", ok ? "ALL PASS" : "SOME FAILED");
  return ok ? 0 : 1;
}
