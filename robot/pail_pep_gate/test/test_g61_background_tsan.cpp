// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// G61 (0.2.8), TA-15: no data race between the two executor threads of token_fetch_mode=background.
//
// Built only with -DPAIL_TSAN=ON (ThreadSanitizer). For G61_TSAN_SECONDS (default 60) the gate runs on the
// executor main() gives it while: /cmd_vel arrives at 50 Hz; the token service cycles OK -> next token ->
// REVOKED -> a new plan; steps last 0.5 s; a new keyring bundle is placed every 10 s; the robot-ops status
// endpoint is polled by the gate's own 20 ms timer. ThreadSanitizer prints a report for every race it sees;
// the ctest entry fails on any report that names this translation unit or libpail_gate (TSAN_OPTIONS in
// CMake: halt_on_error=1, report_signal_unsafe=0, suppressions for the uninstrumented ROS/DDS/gRPC stacks).
// The check that the scenario reaches both threads: the lookup timer ran (bg_fetches > 0), some commands were
// judged without a lookup (sync lookups < commands) and the signature reuse answered (verify_hits > 0).

#define PAIL_PEP_GATE_UNDER_TEST 1
#include "../src/pep_gate_node.cpp"

#include "g61_node_door.hpp"
#include "tb7_policy_fixture.hpp"

#include <grpcpp/grpcpp.h>
#include <grpcpp/server_builder.h>
#include <sodium.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "pail.pb.h"
#include "token_service.grpc.pb.h"
#include "token_service.pb.h"

namespace {

const char kRobotId[] = "g61-tsan-robot";
const char kChainId[] = "chain-tsan";
const char kKeyId[] = "g61-tsan-issuer";

std::string b64(const unsigned char *d, size_t n) {
  std::string out(sodium_base64_ENCODED_LEN(n, sodium_base64_VARIANT_ORIGINAL), '\0');
  sodium_bin2base64(&out[0], out.size(), d, n, sodium_base64_VARIANT_ORIGINAL);
  out.resize(std::strlen(out.c_str()));
  return out;
}
void write_file(const std::string &p, const std::string &c) {
  const std::string tmp = p + ".tmp";
  {
    std::ofstream f(tmp, std::ios::trunc);
    f << c;
  }
  std::rename(tmp.c_str(), p.c_str());
}

struct Trust {
  unsigned char rpk[crypto_sign_PUBLICKEYBYTES], rsk[crypto_sign_SECRETKEYBYTES];
  unsigned char ipk[crypto_sign_PUBLICKEYBYTES], isk[crypto_sign_SECRETKEYBYTES];
  std::string dir;
  Trust() {
    crypto_sign_keypair(rpk, rsk);
    crypto_sign_keypair(ipk, isk);
    char tmpl[] = "/tmp/g61tsan.XXXXXX";
    char *d = mkdtemp(tmpl);
    dir = d ? d : "/tmp/g61tsan.fallback";
  }
  void Place(int version) {
    const std::string payload =
        "{\"bundle_version\":" + std::to_string(version) + ",\"issued_at_unix\":" +
        std::to_string((long long)std::time(nullptr)) + ",\"expires_at_unix\":" +
        std::to_string((long long)std::time(nullptr) + 3600) + ",\"keys\":[{\"key_id\":\"" + kKeyId +
        "\",\"ed25519_public_key_base64\":\"" + b64(ipk, sizeof ipk) + "\",\"role\":\"issuer\"}]}";
    unsigned char sig[crypto_sign_BYTES];
    crypto_sign_detached(sig, nullptr, reinterpret_cast<const unsigned char *>(payload.data()), payload.size(), rsk);
    write_file(dir + "/keyring_bundle.json",
               "{\"schema_version\":1,\"payload_b64\":\"" +
                   b64(reinterpret_cast<const unsigned char *>(payload.data()), payload.size()) +
                   "\",\"root_key_id\":\"root-tsan\",\"root_sig_b64\":\"" + b64(sig, sizeof sig) + "\"}");
  }
};

struct Signed {
  std::string bytes, sig;
};
Signed Mint(const Trust &t, int seq, int64_t chain_salt) {
  const int64_t now = pail_pep_gate::WallNowMs();
  pail::v1::ActionToken k;
  k.set_token_id("tok-tsan-" + std::to_string(chain_salt) + "-" + std::to_string(seq));
  k.set_chain_id(std::string(kChainId) + "-" + std::to_string(chain_salt));
  k.set_sequence_index(seq);
  k.set_robot_id(kRobotId);
  k.set_plan_id("plan-tsan");
  k.set_step_id("s" + std::to_string(seq));
  k.set_target_object_id("obj-tsan");
  k.set_issued_at_unix_ms(now);
  k.set_not_before_unix_ms(now - 1000);
  k.set_not_after_unix_ms(now + 60000);
  k.set_action_type(pail::v1::ACTION_MOVE);
  k.mutable_constraints()->set_max_linear_speed_mps(1.0);
  k.mutable_constraints()->set_max_angular_speed_rps(1.0);
  k.mutable_constraints()->set_max_duration_sec(0.5);
  k.set_schema_version(3);
  k.set_subgraph_snapshot_hash(std::string(32, '\x5a'));
  Signed s;
  s.bytes = k.SerializeAsString();
  unsigned char sig[crypto_sign_BYTES];
  crypto_sign_detached(sig, nullptr, reinterpret_cast<const unsigned char *>(s.bytes.data()), s.bytes.size(), t.isk);
  s.sig.assign(reinterpret_cast<const char *>(sig), sizeof sig);
  return s;
}

class CyclingIssuer final : public pail::token::v1::TokenService::Service {
 public:
  explicit CyclingIssuer(const Trust &t) : t_(t) { current_ = Mint(t_, 1, 0); }
  std::atomic<int> calls{0};
  grpc::Status GetActiveToken(grpc::ServerContext *ctx, const pail::token::v1::GetActiveTokenRequest *,
                              pail::token::v1::GetActiveTokenResponse *resp) override {
    auto id = ctx->client_metadata().find("pail-execution-instance");
    if (id != ctx->client_metadata().end())
      ctx->AddInitialMetadata("pail-execution-instance", std::string(id->second.data(), id->second.length()));
    calls.fetch_add(1);
    std::lock_guard<std::mutex> l(mu_);
    if (revoked_) {
      resp->set_status(pail::token::v1::REVOKED);
      return grpc::Status::OK;
    }
    resp->set_status(pail::token::v1::OK);
    resp->set_chain_id(std::string(kChainId) + "-" + std::to_string(chain_));
    resp->set_expected_sequence_index(seq_);
    resp->set_current_subgraph_hash(std::string(32, '\x5a'));
    auto *st = resp->mutable_token();
    st->set_action_token_bytes(current_.bytes);
    st->set_signature(current_.sig);
    st->set_key_id(kKeyId);
    return grpc::Status::OK;
  }
  grpc::Status ReportDecision(grpc::ServerContext *, const pail::token::v1::ReportDecisionRequest *req,
                              pail::token::v1::ReportDecisionResponse *resp) override {
    if (req->step_complete()) {
      {
        std::lock_guard<std::mutex> l(mu_);
        ++seq_;
        current_ = Mint(t_, seq_, chain_);
      }
      // 2026-12-08 (deputy decision A3): the receipt the robot agent gives for a completion it took. Without it
      // the gate never reads the report as confirmed and its confirmation hook never runs under TSan.
      auto *rc = resp->mutable_receipt();
      rc->set_contract_version(1);
      rc->set_report_id(req->report_id());
      rc->set_report_digest(req->report_digest());
      rc->set_receiver_instance_id("g61-tsan-fake-agent");
      rc->set_robot_id(req->robot_id());
      rc->set_storage(pail::token::v1::LOCAL_DURABLE);
      rc->set_effect(pail::token::v1::APPLIED);
      rc->set_disposition(pail::token::v1::NEW);
      resp->set_accepted(true);
    }
    return grpc::Status::OK;
  }
  grpc::Status Attest(grpc::ServerContext *, const pail::token::v1::AttestRequest *,
                      pail::token::v1::AttestResponse *r) override {
    r->set_status("OK");
    return grpc::Status::OK;
  }
  grpc::Status SealConfig(grpc::ServerContext *, const pail::token::v1::SealConfigRequest *,
                          pail::token::v1::SealConfigResponse *r) override {
    r->set_status("OK");
    return grpc::Status::OK;
  }
  void Revoke() {
    std::lock_guard<std::mutex> l(mu_);
    revoked_ = true;
  }
  void NewPlan() {
    std::lock_guard<std::mutex> l(mu_);
    revoked_ = false;
    ++chain_;
    seq_ = 1;
    current_ = Mint(t_, 1, chain_);
  }

 private:
  const Trust &t_;
  std::mutex mu_;
  bool revoked_{false};
  int chain_{0}, seq_{1};
  Signed current_;
};

}  // namespace

int main() {
  if (sodium_init() < 0) return 2;
  const char *secs = std::getenv("G61_TSAN_SECONDS");
  const int seconds = secs ? std::atoi(secs) : 60;
  Trust trust;
  trust.Place(1);
  write_file(trust.dir + "/root.pub", b64(trust.rpk, sizeof trust.rpk));
  setenv("PAIL_KEYRING_BUNDLE", (trust.dir + "/keyring_bundle.json").c_str(), 1);
  setenv("PAIL_ROOT_PUBKEY_FILE", (trust.dir + "/root.pub").c_str(), 1);
  setenv("PAIL_KEYRING_STATE", (trust.dir + "/keyring_bundle.state.json").c_str(), 1);
  setenv("PAIL_PROFILE", "dev", 1);
  setenv("PAIL_SEAL_DEADLINE_MS", "200", 1);
  setenv("PAIL_GRPC_TLS", "off", 1);
  setenv("PAIL_GRPC_INSECURE_ACK", "i-accept-plaintext", 1);
  setenv("PAIL_ROBOTOPS_STATUS_SOCKET", (trust.dir + "/status.sock").c_str(), 1);
  setenv("PAIL_OPS_DEPLOYMENT_ID", "6a1f0c2e-61aa-4b0c-9d61-000000000061", 1);

  CyclingIssuer issuer(trust);
  int port = 0;
  grpc::ServerBuilder b;
  b.AddListeningPort("127.0.0.1:0", grpc::InsecureServerCredentials(), &port);
  b.RegisterService(&issuer);
  auto server = b.BuildAndStart();
  if (!server || port == 0) return 2;
  const std::string addr = "token_service_addr:=127.0.0.1:" + std::to_string(port);
  const std::string robot = std::string("robot_id:=") + kRobotId;
  const char *args[] = {"test_g61_background_tsan", "--ros-args", "-p", "token_provider_mode:=grpc",
                        "-p", "attest_interval_s:=0", "-p", addr.c_str(), "-p", robot.c_str(),
                        "-p", kTb7PolicyFileArg, "-p", "token_fetch_mode:=background", "-p",
                        "token_verify_cache:=true"};
  rclcpp::init(static_cast<int>(sizeof(args) / sizeof(args[0])), args);
  int rc = 1;
  {
    auto gate = std::make_shared<PepGateNode>();
    auto probe = std::make_shared<rclcpp::Node>("g61_tsan_probe");
    auto safety = probe->create_publisher<pail_msgs::msg::SafetyState>("/pail/safety_state", 10);
    auto evidence = probe->create_publisher<pail_msgs::msg::Evidence>("/pail/evidence", 10);
    auto cmd = probe->create_publisher<geometry_msgs::msg::Twist>("/cmd_vel", 10);
    rclcpp::executors::MultiThreadedExecutor gex(rclcpp::ExecutorOptions(), 2);
    gex.add_node(gate);
    rclcpp::executors::SingleThreadedExecutor pex;
    pex.add_node(probe);
    std::thread gt([&] { gex.spin(); });
    std::thread pt([&] { pex.spin(); });
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    const auto t_end = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
    int sent = 0, version = 1;
    auto last_bundle = std::chrono::steady_clock::now();
    auto last_cycle = std::chrono::steady_clock::now();
    bool revoked = false;
    while (std::chrono::steady_clock::now() < t_end) {
      pail_msgs::msg::SafetyState s;
      s.stamp = probe->now();
      s.level = "OK";
      s.source = "G61_TSAN";
      safety->publish(s);
      pail_msgs::msg::Evidence e;
      e.stamp = probe->now();
      e.source = "VISION";
      e.object_id = "obj-tsan";
      e.confidence = 0.97f;
      evidence->publish(e);
      geometry_msgs::msg::Twist tw;
      tw.linear.x = 0.2;
      cmd->publish(tw);
      ++sent;
      const auto now = std::chrono::steady_clock::now();
      if (now - last_bundle > std::chrono::seconds(10)) {
        trust.Place(++version);
        last_bundle = now;
      }
      if (now - last_cycle > std::chrono::seconds(3)) {
        if (revoked) issuer.NewPlan(); else issuer.Revoke();
        revoked = !revoked;
        last_cycle = now;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    gex.cancel();
    pex.cancel();
    gt.join();
    pt.join();
    const auto v = G61Probe::view(*gate);
    // 2026-12-08: the gate read completion reports as confirmed, so its confirmation hook ran under TSan.
    std::printf("INFO G61BackgroundTsanScenario confirmations=%llu\n",
                static_cast<unsigned long long>(G61Probe::confirmations(*gate)));
    // Both threads did their work: the lookup timer looked up, commands were judged on a kept answer (fewer
    // synchronous lookups than commands; the revoked half of each cycle looks up synchronously by design), and
    // the signature reuse answered.
    const bool both_threads = v.bg_fetches > 0 && v.sync_fetches < static_cast<uint64_t>(sent) && v.verify_hits > 0;
    std::printf("%s G61BackgroundTsanScenario — commands=%d bg_fetches=%llu sync_fetches=%llu verify_hits=%llu "
                "bundles=%d\n",
                both_threads ? "PASS" : "FAIL", sent, (unsigned long long)v.bg_fetches,
                (unsigned long long)v.sync_fetches, (unsigned long long)v.verify_hits, version);
    rc = both_threads ? 0 : 1;
  }
  rclcpp::shutdown();
  server->Shutdown();
  return rc;
}
