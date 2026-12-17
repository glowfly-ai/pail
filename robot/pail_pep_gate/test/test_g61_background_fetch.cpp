// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// G61 (0.2.8): the gate looks its permit up off the command path.
//
// With token_fetch_mode=background a separate timer asks the token service every permit_recheck_ms and
// at the end of a step; a command judged while the kept answer is usable (fresh, OK, not a token this
// gate consumed) does not wait for a round trip. Everything else is judged as before. Cases (argv[1]),
// one process each because the node reads its parameters from the process arguments:
//   ta1          parameter refusals and the start-up line (child processes)
//   ta8          which commands look up synchronously
//   ta8pc        the same commands under per_command (control: one lookup per command)
//   ta9_<status> a kept answer that refuses is judged like the recheck judges it today
//   ta10 / ta10pc  a command does not wait for an in-flight lookup (control: it does under per_command)
//   ta11         the lookup at the end of a step, and again once the completion is confirmed
//   ta12         the safety stop is unchanged
//   ta16         status fields
//   ta17         an unanswering service falls back to the synchronous lookup and its refusals
// Expected values: the requirements of the background lookup (RA-*), the recheck-path pins of test_gate_failclosed
// (STOP-REC, G-ENF-11/12) and test_safety_level. The seam to the node is test/g61_node_door.hpp.

#define PAIL_PEP_GATE_UNDER_TEST 1
#include "../src/pep_gate_node.cpp"

#include "g61_node_door.hpp"
#include "tb7_policy_fixture.hpp"

#include <grpcpp/grpcpp.h>
#include <grpcpp/server_builder.h>
#include <sodium.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <functional>
#include <iterator>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "pail.pb.h"
#include "token_service.grpc.pb.h"
#include "token_service.pb.h"

namespace {

int g_failures = 0;

#define ROW(case_name, cond, detail)                                                         \
  do {                                                                                       \
    if (cond) {                                                                              \
      std::printf("PASS: %s — %s\n", case_name, std::string(detail).c_str());                \
    } else {                                                                                 \
      std::printf("FAIL: %s — %s\n", case_name, std::string(detail).c_str());                \
      ++g_failures;                                                                          \
    }                                                                                        \
  } while (0)

const char kRobotId[] = "g61-robot";
const char kChainId[] = "chain-g61";
const char kKeyId[] = "g61-issuer-1";
const char kObjectId[] = "pallet-61";

using Clock = std::chrono::steady_clock;
int64_t mono_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count();
}

std::string b64(const unsigned char *data, size_t len) {
  std::string out(sodium_base64_ENCODED_LEN(len, sodium_base64_VARIANT_ORIGINAL), '\0');
  sodium_bin2base64(&out[0], out.size(), data, len, sodium_base64_VARIANT_ORIGINAL);
  out.resize(std::strlen(out.c_str()));
  return out;
}

void write_file(const std::string &path, const std::string &content) {
  std::ofstream f(path, std::ios::trunc);
  f << content;
}

struct Keys {
  unsigned char ipk[crypto_sign_PUBLICKEYBYTES], isk[crypto_sign_SECRETKEYBYTES];
  Keys() { crypto_sign_keypair(ipk, isk); }
};

void install_keyring_bundle(const std::string &dir, const unsigned char *issuer_pub) {
  unsigned char root_pk[crypto_sign_PUBLICKEYBYTES], root_sk[crypto_sign_SECRETKEYBYTES];
  crypto_sign_keypair(root_pk, root_sk);
  const std::string payload =
      "{\"bundle_version\":1,\"issued_at_unix\":" + std::to_string((long long)std::time(nullptr)) +
      ",\"expires_at_unix\":" + std::to_string((long long)std::time(nullptr) + 24 * 3600) +
      ",\"keys\":[{\"key_id\":\"" + kKeyId + "\",\"ed25519_public_key_base64\":\"" +
      b64(issuer_pub, crypto_sign_PUBLICKEYBYTES) + "\",\"role\":\"issuer\"}]}";
  unsigned char sig[crypto_sign_BYTES];
  crypto_sign_detached(sig, nullptr, reinterpret_cast<const unsigned char *>(payload.data()), payload.size(),
                       root_sk);
  write_file(dir + "/keyring_bundle.json",
             "{\"schema_version\":1,\"payload_b64\":\"" +
                 b64(reinterpret_cast<const unsigned char *>(payload.data()), payload.size()) +
                 "\",\"root_key_id\":\"root-g61\",\"root_sig_b64\":\"" + b64(sig, sizeof sig) + "\"}");
  write_file(dir + "/root.pub", b64(root_pk, sizeof root_pk));
  setenv("PAIL_KEYRING_BUNDLE", (dir + "/keyring_bundle.json").c_str(), 1);
  setenv("PAIL_ROOT_PUBKEY_FILE", (dir + "/root.pub").c_str(), 1);
  setenv("PAIL_KEYRING_STATE", (dir + "/keyring_bundle.state.json").c_str(), 1);
}

// A signed token for step `seq` of the test chain.
struct Signed {
  std::string bytes, sig;
};
Signed mint(const Keys &k, int seq, double max_duration_sec) {
  const int64_t now = pail_pep_gate::WallNowMs();
  pail::v1::ActionToken t;
  t.set_token_id("tok-g61-" + std::to_string(seq));
  t.set_chain_id(kChainId);
  t.set_sequence_index(seq);
  t.set_robot_id(kRobotId);
  t.set_plan_id("plan-g61");
  t.set_step_id("step-" + std::to_string(seq));
  t.set_target_object_id(kObjectId);
  t.set_issued_at_unix_ms(now);
  t.set_not_before_unix_ms(now - 1000);
  t.set_not_after_unix_ms(now + 60000);
  t.set_action_type(pail::v1::ACTION_MOVE);
  t.mutable_constraints()->set_max_linear_speed_mps(1.0);
  t.mutable_constraints()->set_max_angular_speed_rps(1.0);
  t.mutable_constraints()->set_max_duration_sec(max_duration_sec);
  t.set_schema_version(3);
  t.set_subgraph_snapshot_hash(std::string(32, '\x5a'));
  Signed s;
  s.bytes = t.SerializeAsString();
  unsigned char sig[crypto_sign_BYTES];
  crypto_sign_detached(sig, nullptr, reinterpret_cast<const unsigned char *>(s.bytes.data()), s.bytes.size(), k.isk);
  s.sig.assign(reinterpret_cast<const char *>(sig), sizeof sig);
  return s;
}

// The same token as schema v5 states it (GDA-OSC, 2026-12-09): it names its skill, `twist`, the slot `main`, and
// its limits by name. Only a token that names a skill can have its step ended by the robot's report.
Signed mint_v5(const Keys &k, int seq, double max_duration_sec) {
  pail::v1::ActionToken t;
  t.ParseFromString(mint(k, seq, max_duration_sec).bytes);
  t.set_schema_version(5);
  t.set_skill("twist");
  t.set_slot("main");
  auto add = [&](const char *name, double max) {
    auto *g = t.mutable_constraints()->add_guardrails();
    g->set_name(name);
    g->set_max(max);
  };
  add("sls.linear_mps", t.constraints().max_linear_speed_mps());
  add("sls.angular_rps", t.constraints().max_angular_speed_rps());
  add("step.max_duration_s", max_duration_sec);
  Signed s;
  s.bytes = t.SerializeAsString();
  unsigned char sig[crypto_sign_BYTES];
  crypto_sign_detached(sig, nullptr, reinterpret_cast<const unsigned char *>(s.bytes.data()), s.bytes.size(), k.isk);
  s.sig.assign(reinterpret_cast<const char *>(sig), sizeof sig);
  return s;
}

// The shipped skill registry (config/skills.diff_drive_amr.yaml) without its comment lines, with one value
// changed: the `twist` row ends by the robot's report instead of by duration. The gate image this battery runs in
// does not carry the shipped file, so the text is held here. It is not written by hand:
// tests/contract/test_g61_report_skills.py derives it from the shipped file (--write) and checks it on every run.
// PAIL-GENERATED-BEGIN g61-report-skills
const char kReportSkillsYaml[] = R"yaml(version: 1
robot_class: diff_drive_amr
skills:
  - name: twist
    classes: [MOVE]
    evidence: {when: before, trust: identity_bearing}
    envelope: [sls.linear_mps, sls.angular_rps, step.max_duration_s]
    feeds: [safety_feed]
    complete: {signal: robot_report}
    safe_state: stop_zero_twist
  - name: pick
    classes: [MANIPULATE]
    evidence: {when: before, trust: identity_bearing}
    envelope: [step.max_duration_s]
    feeds: [safety_feed]
    complete: {signal: duration}
    safe_state: stop_zero_twist
  - name: place
    classes: [MANIPULATE]
    evidence: {when: before, trust: identity_bearing}
    envelope: [step.max_duration_s]
    feeds: [safety_feed]
    complete: {signal: duration}
    safe_state: stop_zero_twist
)yaml";
// PAIL-GENERATED-END g61-report-skills

// Removes what WriteReportSkills made. True when both the file and the directory went.
bool RemoveReportSkills(const std::string &dir) {
  const bool file_gone = std::remove((dir + "/skills.diff_drive_amr.yaml").c_str()) == 0;
  return rmdir(dir.c_str()) == 0 && file_gone;
}

// Writes that registry where a gate started with robot_class:=diff_drive_amr and skills_dir:=<the directory
// returned> reads it, and reads it back. Returns "" when the directory could not be made or the file on disk is
// not the text above.
std::string WriteReportSkills() {
  char tmpl[] = "/tmp/g61skills.XXXXXX";
  const char *d = mkdtemp(tmpl);
  if (!d) return "";
  const std::string dir = d, path = dir + "/skills.diff_drive_amr.yaml";
  write_file(path, kReportSkillsYaml);
  std::ifstream back(path, std::ios::binary);
  const std::string on_disk((std::istreambuf_iterator<char>(back)), std::istreambuf_iterator<char>());
  if (on_disk != kReportSkillsYaml) {
    RemoveReportSkills(dir);
    return "";
  }
  return dir;
}

// A programmable token service. Answers in the order the test sets; records each lookup.
class G61Issuer final : public pail::token::v1::TokenService::Service {
 public:
  enum Answer { kOk, kNoToken, kRevoked, kError, kHang };
  std::atomic<int> answer{kOk};
  std::atomic<int> hold_ms{0};              // delay before answering (any answer)
  std::atomic<bool> hold_next_only{false};  // the hold applies to one lookup, then clears
  std::atomic<int> calls{0};
  std::atomic<int> completions{0};
  std::atomic<bool> advance_on_completion{false};
  std::atomic<int64_t> completion_at_ms{0};
  std::atomic<int64_t> hold_started_ms{0}, hold_ended_ms{0};
  std::atomic<int> served_next{0};          // lookups answered with the token after the completion
  std::atomic<int64_t> first_next_start_ms{0};  // when the first of those lookups arrived (mono ms)
  std::atomic<int> answered{0};             // lookups answered OK with a token (either one)
  std::atomic<int64_t> old_hold_ms_max{0};  // the longest an answer waited under hold_old_answers
  // Event latches (2026-12-08, deputy decision A2): the order of a lookup and a completion is set by events.
  std::atomic<bool> hold_completion{false};     // a completion report waits here for release_completion (cap 800 ms)
  std::atomic<bool> release_completion{false};
  std::atomic<bool> completion_arrived{false};
  std::atomic<bool> completion_released_by_event{false};
  std::atomic<bool> hold_old_answers{false};    // an answer carrying the token before the completion waits for
  std::atomic<bool> release_answers{false};     //   release_answers (cap 150 ms; ta11race runs with a 200 ms deadline)
  std::atomic<int> old_in_flight{0};            // such answers waiting now
  std::atomic<int> old_released_by_event{0}, old_released_by_cap{0};
  std::atomic<bool> wait_old_in_flight{false};  // a completion report is taken only once old_in_flight >= 1 (cap 300 ms)
  std::atomic<bool> advance_saw_old_in_flight{false};
  std::function<void()> on_lookup;              // mu; runs inside every lookup before it is answered
  // The receipt the robot agent gives for a completion report it took (core report contract v1). Without it the
  // gate never reads the report as confirmed, and its lookup "when the completion is confirmed" (G61 RA-5) never
  // runs. Off by default: the other cases were written against a fake that confirms nothing.
  std::atomic<bool> confirm_completions{false};
  bool advanced{false};                     // mu
  std::mutex mu;
  std::vector<int64_t> call_starts;  // mono ms
  std::vector<std::string> reports;  // "reason|detail" of every non-completion report
  Signed current, next;

  grpc::Status GetActiveToken(grpc::ServerContext *context, const pail::token::v1::GetActiveTokenRequest *,
                              pail::token::v1::GetActiveTokenResponse *resp) override {
    auto id = context->client_metadata().find("pail-execution-instance");
    if (id != context->client_metadata().end())
      context->AddInitialMetadata("pail-execution-instance", std::string(id->second.data(), id->second.length()));
    const int64_t arrived = mono_ms();
    {
      std::lock_guard<std::mutex> l(mu);
      call_starts.push_back(arrived);
    }
    calls.fetch_add(1);
    const int h = hold_ms.load();
    if (h > 0) {
      hold_started_ms.store(mono_ms());
      std::this_thread::sleep_for(std::chrono::milliseconds(h));
      hold_ended_ms.store(mono_ms());
      if (hold_next_only.load()) hold_ms.store(0);
    }
    {
      // Whatever this lookup will answer, the case's hook runs while it is under way.
      std::function<void()> hook;
      {
        std::lock_guard<std::mutex> l(mu);
        hook = on_lookup;
      }
      if (hook) hook();
    }
    const int a = answer.load();
    if (a == kHang) {
      std::this_thread::sleep_for(std::chrono::milliseconds(300));
      return grpc::Status(grpc::StatusCode::UNAVAILABLE, "hang");
    }
    if (a == kNoToken) { resp->set_status(pail::token::v1::NO_TOKEN); return grpc::Status::OK; }
    if (a == kRevoked) { resp->set_status(pail::token::v1::REVOKED); return grpc::Status::OK; }
    if (a == kError) { resp->set_status(pail::token::v1::ERROR); return grpc::Status::OK; }
    Signed s;
    bool next_token = false;
    {
      std::lock_guard<std::mutex> l(mu);
      s = current;
      next_token = advanced;
    }
    if (!next_token && hold_old_answers.load()) {
      const int64_t hold_started = mono_ms();
      old_in_flight.fetch_add(1);
      bool by_event = false;
      while (!by_event && mono_ms() - hold_started < 150) {  // the cap, under the 200 ms lookup deadline of ta11race
        by_event = release_answers.load();
        if (!by_event) std::this_thread::sleep_for(std::chrono::milliseconds(1));
      }
      old_in_flight.fetch_sub(1);
      const int64_t waited_ms = mono_ms() - hold_started;
      if (waited_ms > old_hold_ms_max.load()) old_hold_ms_max.store(waited_ms);
      (by_event ? old_released_by_event : old_released_by_cap).fetch_add(1);
    }
    if (next_token) {
      int64_t none = 0;
      first_next_start_ms.compare_exchange_strong(none, arrived);
      served_next.fetch_add(1);
    }
    answered.fetch_add(1);
    resp->set_status(pail::token::v1::OK);
    resp->set_chain_id(kChainId);
    resp->set_expected_sequence_index(1);
    resp->set_current_subgraph_hash(std::string(32, '\x5a'));
    auto *st = resp->mutable_token();
    st->set_action_token_bytes(s.bytes);
    st->set_signature(s.sig);
    st->set_key_id(kKeyId);
    return grpc::Status::OK;
  }
  grpc::Status ReportDecision(grpc::ServerContext *, const pail::token::v1::ReportDecisionRequest *req,
                              pail::token::v1::ReportDecisionResponse *resp) override {
    if (req->step_complete() && confirm_completions.load()) {
      auto *rc = resp->mutable_receipt();
      rc->set_contract_version(1);
      rc->set_report_id(req->report_id());
      rc->set_report_digest(req->report_digest());
      rc->set_receiver_instance_id("g61-fake-agent");
      rc->set_robot_id(req->robot_id());
      rc->set_storage(pail::token::v1::LOCAL_DURABLE);
      rc->set_effect(pail::token::v1::APPLIED);
      rc->set_disposition(pail::token::v1::NEW);
      resp->set_accepted(true);
    }
    if (req->step_complete()) {
      completion_arrived.store(true);
      if (wait_old_in_flight.load() && completions.load() == 0) {
        bool saw = false;
        for (int i = 0; i < 300 && !saw; ++i) {
          saw = old_in_flight.load() >= 1;
          if (!saw) std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        advance_saw_old_in_flight.store(saw);
      }
      if (hold_completion.load() && completions.load() == 0) {
        bool by_event = false;
        for (int i = 0; i < 800 && !by_event; ++i) {
          by_event = release_completion.load();
          if (!by_event) std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        completion_released_by_event.store(by_event);
      }
      completions.fetch_add(1);
      completion_at_ms.store(mono_ms());
      if (advance_on_completion.load()) {
        std::lock_guard<std::mutex> l(mu);
        current = next;
        advanced = true;
      }
    } else {
      std::lock_guard<std::mutex> l(mu);
      reports.push_back(req->reason_code() + "|" + req->detail());
    }
    return grpc::Status::OK;
  }
  grpc::Status Attest(grpc::ServerContext *, const pail::token::v1::AttestRequest *,
                      pail::token::v1::AttestResponse *resp) override {
    resp->set_status("OK");
    return grpc::Status::OK;
  }
  grpc::Status SealConfig(grpc::ServerContext *, const pail::token::v1::SealConfigRequest *,
                          pail::token::v1::SealConfigResponse *resp) override {
    resp->set_status("OK");
    return grpc::Status::OK;
  }
  std::vector<int64_t> starts() {
    std::lock_guard<std::mutex> l(mu);
    return call_starts;
  }
};

// Everything one case needs: keys, trust, the service, ROS and the node.
struct Rig {
  Keys keys;
  G61Issuer issuer;
  std::unique_ptr<grpc::Server> server;
  std::shared_ptr<PepGateNode> gate;
  std::shared_ptr<rclcpp::Node> probe;
  rclcpp::Publisher<pail_msgs::msg::SafetyState>::SharedPtr safety_pub;
  rclcpp::Publisher<pail_msgs::msg::Evidence>::SharedPtr evidence_pub;
  rclcpp::Publisher<geometry_msgs::msg::Twist>::SharedPtr cmd_pub;
  std::mutex state_mu;
  std::vector<pail_msgs::msg::GateState> states;
  std::mutex safe_mu;
  std::vector<int64_t> safe_rx_ms;

  // Builds trust, starts the service and ROS with these extra parameters, makes the node.
  bool Start(const char *argv0, const std::vector<std::string> &params, double step_s = 20.0) {
    const std::string dir = [] {
      char tmpl[] = "/tmp/g61bg.XXXXXX";
      char *d = mkdtemp(tmpl);
      return std::string(d ? d : "/tmp/g61bg.fallback");
    }();
    install_keyring_bundle(dir, keys.ipk);
    issuer.current = mint(keys, 1, step_s);
    issuer.next = mint(keys, 2, step_s);
    setenv("PAIL_PROFILE", "dev", 1);
    setenv("PAIL_SEAL_DEADLINE_MS", "200", 1);
    setenv("PAIL_GRPC_TLS", "off", 1);
    setenv("PAIL_GRPC_INSECURE_ACK", "i-accept-plaintext", 1);
    int port = 0;
    grpc::ServerBuilder b;
    b.AddListeningPort("127.0.0.1:0", grpc::InsecureServerCredentials(), &port);
    b.RegisterService(&issuer);
    server = b.BuildAndStart();
    if (!server || port == 0) return false;
    static std::vector<std::string> keep;
    keep = {argv0, "--ros-args", "-p", "token_provider_mode:=grpc", "-p", "attest_interval_s:=0",
            "-p", "token_service_addr:=127.0.0.1:" + std::to_string(port), "-p",
            std::string("robot_id:=") + kRobotId, "-p", kTb7PolicyFileArg};
    for (const auto &p : params) {
      keep.push_back("-p");
      keep.push_back(p);
    }
    static std::vector<const char *> argv;
    argv.clear();
    for (const auto &s : keep) argv.push_back(s.c_str());
    rclcpp::init(static_cast<int>(argv.size()), argv.data());
    gate = std::make_shared<PepGateNode>();
    probe = std::make_shared<rclcpp::Node>("g61_probe");
    safety_pub = probe->create_publisher<pail_msgs::msg::SafetyState>("/pail/safety_state", 10);
    evidence_pub = probe->create_publisher<pail_msgs::msg::Evidence>("/pail/evidence", 10);
    cmd_pub = probe->create_publisher<geometry_msgs::msg::Twist>("/cmd_vel", 10);
    return true;
  }
  void Subscribe() {
    static rclcpp::Subscription<pail_msgs::msg::GateState>::SharedPtr s1;
    static rclcpp::Subscription<geometry_msgs::msg::Twist>::SharedPtr s2;
    s1 = probe->create_subscription<pail_msgs::msg::GateState>(
        "/pail/gate_state", rclcpp::QoS(100).reliable(), [this](const pail_msgs::msg::GateState::SharedPtr m) {
          std::lock_guard<std::mutex> l(state_mu);
          states.push_back(*m);
        });
    s2 = probe->create_subscription<geometry_msgs::msg::Twist>(
        "/safe_cmd_vel", rclcpp::QoS(100).reliable(), [this](const geometry_msgs::msg::Twist::SharedPtr) {
          std::lock_guard<std::mutex> l(safe_mu);
          safe_rx_ms.push_back(mono_ms());
        });
  }
  void Feed() {
    pail_msgs::msg::SafetyState s;
    s.stamp = probe->now();
    s.level = "OK";
    s.source = "G61_HARNESS";
    s.detail = "injected";
    safety_pub->publish(s);
    pail_msgs::msg::Evidence e;
    e.stamp = probe->now();
    e.source = "VISION";
    e.object_id = kObjectId;
    e.confidence = 0.97f;
    evidence_pub->publish(e);
  }
  pail_msgs::msg::GateState LastState() {
    std::lock_guard<std::mutex> l(state_mu);
    return states.empty() ? pail_msgs::msg::GateState{} : states.back();
  }
  bool SawState(const std::string &state, const std::string &reason, const std::string &detail) {
    std::lock_guard<std::mutex> l(state_mu);
    for (const auto &s : states)
      if (s.state == state && s.reason == reason && s.detail == detail) return true;
    return false;
  }
};

void spin_ms(rclcpp::Executor &ex, int ms) {
  const auto until = Clock::now() + std::chrono::milliseconds(ms);
  while (Clock::now() < until) {
    ex.spin_some();
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
}

geometry_msgs::msg::Twist::SharedPtr twist(double x = 0.3) {
  auto t = std::make_shared<geometry_msgs::msg::Twist>();
  t->linear.x = x;
  return t;
}

// Prepares the node to hold a permit: safety and evidence fed, one command judged. Afterwards the gate is
// taken off the executor, so none of its timers runs between the calls a case makes; the executor keeps
// spinning the probe (gate_state and safe_cmd_vel still arrive).
bool HoldPermit(Rig &r, rclcpp::executors::SingleThreadedExecutor &ex) {
  ex.add_node(r.gate);
  ex.add_node(r.probe);
  r.Subscribe();
  spin_ms(ex, 300);
  r.Feed();
  spin_ms(ex, 200);
  ex.remove_node(r.gate);
  G61Probe::command(*r.gate, twist());
  spin_ms(ex, 50);
  return G61Probe::permit_active(*r.gate);
}

// ---------------------------------------------------------------------------------------------
int CaseTa8(const char *argv0) {
  Rig r;
  if (!r.Start(argv0, {"token_fetch_mode:=background", "token_verify_cache:=true"})) return 2;
  rclcpp::executors::SingleThreadedExecutor ex;
  const bool held = HoldPermit(r, ex);
  const int after_a = r.issuer.calls.load();
  // PAIL-CASE: G61NoKeptAnswerLooksUp
  ROW("G61NoKeptAnswerLooksUp", held && after_a == 1, "permit=" + std::to_string(held) + " lookups=" + std::to_string(after_a));

  G61Probe::fetch_tick(*r.gate);
  const int after_tick = r.issuer.calls.load();
  for (int i = 0; i < 5; ++i) G61Probe::command(*r.gate, twist());
  const int after_five = r.issuer.calls.load();
  // PAIL-CASE: G61FreshKeptAnswerNoLookup
  ROW("G61FreshKeptAnswerNoLookup",
      after_tick == after_a + 1 && after_five == after_tick && G61Probe::permit_active(*r.gate),
      "tick lookups=" + std::to_string(after_tick - after_a) + " command lookups=" + std::to_string(after_five - after_tick));

  G61Probe::age_view(*r.gate, 200);
  G61Probe::command(*r.gate, twist());
  const int after_old = r.issuer.calls.load();
  // PAIL-CASE: G61OldKeptAnswerLooksUp
  ROW("G61OldKeptAnswerLooksUp", after_old == after_five + 1, "lookups=" + std::to_string(after_old - after_five));

  const auto v = G61Probe::view(*r.gate);
  // PAIL-CASE: G61ViewCountsLookups
  ROW("G61ViewCountsLookups", v.fetch_mode == "background" && v.sync_fetches == 2 && v.bg_fetches == 1,
      "mode=" + v.fetch_mode + " sync=" + std::to_string(v.sync_fetches) + " bg=" + std::to_string(v.bg_fetches));
  rclcpp::shutdown();
  return g_failures;
}

int CaseTa8Consumed(const char *argv0) {
  // (d) the kept answer is the token this gate consumed; (f) the next token kept by the end-of-step lookup.
  Rig r;
  if (!r.Start(argv0, {"token_fetch_mode:=background", "token_verify_cache:=true"}, 0.2)) return 2;
  rclcpp::executors::SingleThreadedExecutor ex;
  const bool held = HoldPermit(r, ex);
  // End the 0.2 s step while the service still serves the same (now consumed) token.
  std::this_thread::sleep_for(std::chrono::milliseconds(260));
  G61Probe::step_timer(*r.gate);
  const bool step_over = !G61Probe::permit_active(*r.gate);
  G61Probe::fetch_tick(*r.gate);  // keeps the consumed token
  const int before = r.issuer.calls.load();
  G61Probe::command(*r.gate, twist());
  const int after = r.issuer.calls.load();
  // PAIL-CASE: G61ConsumedKeptAnswerLooksUp
  ROW("G61ConsumedKeptAnswerLooksUp", held && step_over && after == before + 1 && !G61Probe::permit_active(*r.gate),
      "step_over=" + std::to_string(step_over) + " command lookups=" + std::to_string(after - before));

  {
    std::lock_guard<std::mutex> l(r.issuer.mu);
    r.issuer.current = r.issuer.next;
  }
  G61Probe::fetch_tick(*r.gate);  // keeps token 2
  const int before2 = r.issuer.calls.load();
  G61Probe::command(*r.gate, twist());
  const int after2 = r.issuer.calls.load();
  // PAIL-CASE: G61NextTokenKeptPermitsWithoutLookup
  ROW("G61NextTokenKeptPermitsWithoutLookup", after2 == before2 && G61Probe::permit_active(*r.gate),
      "command lookups=" + std::to_string(after2 - before2) + " permit=" + std::to_string(G61Probe::permit_active(*r.gate)));
  rclcpp::shutdown();
  return g_failures;
}

int CaseTa8NotOk(const char *argv0) {
  // (e) a kept answer that is not OK is not used by a command.
  Rig r;
  if (!r.Start(argv0, {"token_fetch_mode:=background", "token_verify_cache:=true"})) return 2;
  rclcpp::executors::SingleThreadedExecutor ex;
  ex.add_node(r.gate);
  ex.add_node(r.probe);
  r.Subscribe();
  spin_ms(ex, 300);
  r.Feed();
  spin_ms(ex, 200);
  ex.remove_node(r.gate);
  r.issuer.answer.store(G61Issuer::kNoToken);
  G61Probe::command(*r.gate, twist());  // learns NO_TOKEN synchronously (no permit)
  const int before = r.issuer.calls.load();
  G61Probe::command(*r.gate, twist());
  const int after = r.issuer.calls.load();
  const auto v = G61Probe::view(*r.gate);
  // PAIL-CASE: G61NotOkKeptAnswerLooksUp
  ROW("G61NotOkKeptAnswerLooksUp", after == before + 1 && v.fetch_mode == "background",
      "command lookups=" + std::to_string(after - before) + " mode=" + v.fetch_mode);
  rclcpp::shutdown();
  return g_failures;
}

int CaseTa8pc(const char *argv0) {
  Rig r;
  // GDA (0.2.8 row 63): per_command is no longer the default with a token service; this control states it.
  if (!r.Start(argv0, {"token_fetch_mode:=per_command"})) return 2;
  rclcpp::executors::SingleThreadedExecutor ex;
  const bool held = HoldPermit(r, ex);
  const int before = r.issuer.calls.load();
  for (int i = 0; i < 5; ++i) G61Probe::command(*r.gate, twist());
  const int after = r.issuer.calls.load();
  // PAIL-CASE: G61PerCommandLooksUpEveryCommand
  ROW("G61PerCommandLooksUpEveryCommand", held && after == before + 5, "lookups=" + std::to_string(after - before));
  const auto v = G61Probe::view(*r.gate);
  // PAIL-CASE: GdaExplicitPerCommandMatches027
  ROW("GdaExplicitPerCommandMatches027", v.fetch_mode == "per_command" && !v.verify_cache && !G61Probe::wants_multithreaded(*r.gate),
      "mode=" + v.fetch_mode);
  rclcpp::shutdown();
  return g_failures;
}

int CaseTa9(const char *argv0, const std::string &which) {
  struct Want {
    int answer;
    std::string grace;
    std::string reason, detail;
  };
  // test_gate_failclosed: STOP-REC (recheck path) and G-ENF-11/12.
  const std::map<std::string, Want> wants = {
      {"revoked", {G61Issuer::kRevoked, "3", "ERR_REVOKED", "stop:issuer_answered_revoked"}},
      {"notoken", {G61Issuer::kNoToken, "3", "ERR_NO_TOKEN", "stop:issuer_answered_no_token"}},
      {"error", {G61Issuer::kError, "3", "ERR_NO_TOKEN", "stop:issuer_answered_error"}},
      {"unreachable0", {G61Issuer::kHang, "0", "ERR_NO_TOKEN", "stop:lookup_unanswered"}},
  };
  const auto it = wants.find(which);
  if (it == wants.end()) return 2;
  Rig r;
  if (!r.Start(argv0, {"token_fetch_mode:=background", "token_verify_cache:=true", "permit_grace_n:=" + it->second.grace}))
    return 2;
  rclcpp::executors::SingleThreadedExecutor ex;
  const bool held = HoldPermit(r, ex);
  r.issuer.answer.store(it->second.answer);
  G61Probe::fetch_tick(*r.gate);
  spin_ms(ex, 100);
  const int reports_before_wait = [&] { std::lock_guard<std::mutex> l(r.issuer.mu); return static_cast<int>(r.issuer.reports.size()); }();
  const auto s = r.LastState();
  bool reported = false;
  for (int i = 0; i < 100 && !reported; ++i) {
    {
      std::lock_guard<std::mutex> l(r.issuer.mu);
      for (const auto &rep : r.issuer.reports)
        if (rep == it->second.reason + "|" + it->second.detail) reported = true;
    }
    if (!reported) spin_ms(ex, 20);
  }
  const std::string name = "G61KeptRefusalJudgedLikeRecheck_" + which;
  // PAIL-CASE: G61KeptRefusalJudgedLikeRecheck
  ROW(name.c_str(),
      held && r.SawState("BLOCK", it->second.reason, it->second.detail) && reported && !G61Probe::permit_active(*r.gate),
      "last state " + s.state + "/" + s.reason + " [" + s.detail + "] reported=" + std::to_string(reported) +
          " reports=" + std::to_string(reports_before_wait));
  rclcpp::shutdown();
  return g_failures;
}

int CaseTa10(const char *argv0, bool background) {
  Rig r;
  std::vector<std::string> params;
  if (background) params = {"token_fetch_mode:=background", "token_verify_cache:=true"};
  else params = {"token_fetch_mode:=per_command"};  // GDA: stated, no longer the default
  if (!r.Start(argv0, params)) return 2;
  // The gate runs on the executor main() would give it; the probe on its own.
  std::unique_ptr<rclcpp::Executor> gex;
  if (G61Probe::wants_multithreaded(*r.gate))
    gex.reset(new rclcpp::executors::MultiThreadedExecutor(rclcpp::ExecutorOptions(), 2));
  else
    gex.reset(new rclcpp::executors::SingleThreadedExecutor());
  gex->add_node(r.gate);
  rclcpp::executors::SingleThreadedExecutor pex;
  pex.add_node(r.probe);
  r.Subscribe();
  std::atomic<bool> stop{false};
  // spin(), as main() does: a MultiThreadedExecutor runs its threads only inside spin().
  std::thread gt([&] { gex->spin(); });
  std::thread pt([&] { while (!stop.load()) { pex.spin_some(); std::this_thread::sleep_for(std::chrono::milliseconds(1)); } });
  std::this_thread::sleep_for(std::chrono::milliseconds(500));
  r.Feed();
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  r.cmd_pub->publish(*twist());  // first command: permit
  std::this_thread::sleep_for(std::chrono::milliseconds(150));
  // The next lookup is held 40 ms (below the 50 ms RPC deadline, so it succeeds).
  r.issuer.hold_next_only.store(true);
  r.issuer.hold_ms.store(40);
  int64_t sent0 = 0;
  if (background) {
    // Wait for the fetch timer to start the held lookup, then command.
    for (int i = 0; i < 300 && r.issuer.hold_started_ms.load() == 0; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  const size_t rx_before = [&] { std::lock_guard<std::mutex> l(r.safe_mu); return r.safe_rx_ms.size(); }();
  std::vector<int64_t> sent;
  for (int i = 0; i < 5; ++i) {
    sent.push_back(mono_ms());
    if (i == 0) sent0 = sent.back();
    r.cmd_pub->publish(*twist(0.3 + i * 0.01));
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  stop.store(true);
  gex->cancel();
  gt.join();
  pt.join();
  std::vector<int64_t> rx;
  {
    std::lock_guard<std::mutex> l(r.safe_mu);
    rx.assign(r.safe_rx_ms.begin() + static_cast<long>(rx_before), r.safe_rx_ms.end());
  }
  const int64_t hold_started = r.issuer.hold_started_ms.load(), hold_ended = r.issuer.hold_ended_ms.load();
  if (background) {
    bool ok = rx.size() == 5 && hold_started > 0 && hold_started <= sent0;
    std::string d = "received=" + std::to_string(rx.size()) + " hold=" + std::to_string(hold_ended - hold_started) + "ms";
    for (size_t i = 0; i < rx.size() && i < sent.size(); ++i) {
      const int64_t lat = rx[i] - sent[i];
      d += " lat" + std::to_string(i) + "=" + std::to_string(lat);
      if (lat > 20) ok = false;
    }
    if (!rx.empty() && !(rx[0] < hold_ended)) ok = false;  // the first one arrived while the lookup was still held
    // PAIL-CASE: G61CommandDoesNotWaitForLookup
    ROW("G61CommandDoesNotWaitForLookup", ok, d);
  } else {
    // Control: under per_command the first command after the hold is set waits for it.
    const bool waited = !rx.empty() && rx[0] - sent[0] >= 40;
    // PAIL-CASE: G61PerCommandWaitsForLookup
    ROW("G61PerCommandWaitsForLookup", waited,
        "first latency=" + (rx.empty() ? std::string("none") : std::to_string(rx[0] - sent[0])) + "ms");
  }
  rclcpp::shutdown();
  return g_failures;
}

// What every case of this family does with the two executors: the gate on the executor main() would give it.
struct Spin {
  std::unique_ptr<rclcpp::Executor> gex;
  rclcpp::executors::SingleThreadedExecutor pex;
  std::atomic<bool> stop{false};
  std::thread gt, pt;
  explicit Spin(Rig &r) {
    if (G61Probe::wants_multithreaded(*r.gate))
      gex.reset(new rclcpp::executors::MultiThreadedExecutor(rclcpp::ExecutorOptions(), 2));
    else
      gex.reset(new rclcpp::executors::SingleThreadedExecutor());
    gex->add_node(r.gate);
    pex.add_node(r.probe);
    r.Subscribe();
    // spin(), as main() does: a MultiThreadedExecutor runs its threads only inside spin().
    gt = std::thread([this] { gex->spin(); });
    pt = std::thread([this] { while (!stop.load()) { pex.spin_some(); std::this_thread::sleep_for(std::chrono::milliseconds(1)); } });
  }
  // Stops both; a lookup under way is finished and applied before spin() returns. Returns the ms this took.
  int64_t Stop() {
    const int64_t t0 = mono_ms();
    stop.store(true);
    gex->cancel();
    gt.join();
    pt.join();
    return mono_ms() - t0;
  }
};

// Waits until `pred` holds (polled every ms, at most cap_ms). True when it held.
template <class P>
bool WaitFor(int cap_ms, P pred) {
  const int64_t until = mono_ms() + cap_ms;
  while (mono_ms() < until) {
    if (pred()) return true;
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  return pred();
}

// The time the test took to stop the executor is harness time: it is taken off the kept answer's age, and no
// more (an answer applied while the executor was stopping is at most made zero ms old). Reports as a row.
void GiveBackStopTime(Rig &r, int64_t stop_ms, const char *row) {
  const int64_t age_now = G61Probe::view(*r.gate).last_fetch_age_ms;
  const int64_t give_back = age_now < 0 ? 0 : std::min<int64_t>(stop_ms, age_now);
  G61Probe::age_view(*r.gate, -give_back);
  const int64_t age_after = G61Probe::view(*r.gate).last_fetch_age_ms;
  ROW(row, give_back >= 0 && give_back <= stop_ms && age_after >= 0 && age_after <= age_now - give_back + 2,
      "stop=" + std::to_string(stop_ms) + "ms given_back=" + std::to_string(give_back) + "ms age " +
          std::to_string(age_now) + "->" + std::to_string(age_after) + "ms");
}

int64_t WaitStepEnd(Rig &r) {
  int64_t step_end = 0;
  WaitFor(1500, [&] {
    std::lock_guard<std::mutex> l(r.state_mu);
    for (const auto &s : r.states)
      if (s.state == "BLOCK" && s.reason == "ERR_TOKEN_CONSUMED") { step_end = mono_ms(); return true; }
    return false;
  });
  return step_end;
}

int CaseTa11(const char *argv0) {
  Rig r;
  // 2026-12-08 (deputy decisions A, A2, A3). permit_recheck_ms = 2 s: no periodic lookup runs during the 0.2 s
  // step, so the lookup found near the step's end is the one the step's end asked for (before, a periodic lookup
  // 1-3 ms earlier satisfied the row also with that request removed).
  if (!r.Start(argv0, {"token_fetch_mode:=background", "token_verify_cache:=true", "permit_deadline_ms:=1000",
                       "permit_recheck_ms:=2000"}, 0.2))
    return 2;
  r.issuer.advance_on_completion.store(true);
  // Before, the fake confirmed no completion, so the gate's lookup "when the completion is confirmed" (RA-5)
  // never ran, and the rows passed only when the end-of-step lookup happened to start after the fake had moved
  // to the next token. Now the fake confirms, and the order is set by events: the completion report waits in
  // the fake until the end-of-step lookup has been answered with token 1.
  r.issuer.confirm_completions.store(true);
  r.issuer.hold_completion.store(true);
  Spin spin(r);
  std::this_thread::sleep_for(std::chrono::milliseconds(500));
  r.Feed();
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  r.cmd_pub->publish(*twist());  // token 1 permits; its step lasts 0.2 s
  const bool permitted = WaitFor(500, [&] {
    std::lock_guard<std::mutex> l(r.state_mu);
    for (const auto &st : r.states)
      if (st.state == "PERMIT") return true;
    return false;
  });
  const int answered_at_permit = r.issuer.answered.load();
  const int64_t step_end = WaitStepEnd(r);
  const bool ordered = WaitFor(700, [&] {
    return r.issuer.completion_arrived.load() && r.issuer.answered.load() >= answered_at_permit + 1;
  });
  const bool none_next_yet = r.issuer.served_next.load() == 0;
  r.Feed();  // safety and evidence for the command after the step
  r.issuer.release_completion.store(true);
  WaitFor(2000, [&] { return r.issuer.completion_at_ms.load() != 0; });
  const int64_t completed = r.issuer.completion_at_ms.load();
  // "A lookup after the completion" is one the fake answered with the next token.
  WaitFor(2000, [&] { return r.issuer.served_next.load() >= 1; });
  const int64_t stop_ms = spin.Stop();
  const auto starts = r.issuer.starts();
  int64_t first_after_end = -100000;  // "none" shows as a large negative gap
  for (int64_t t : starts)
    if (step_end && t >= step_end - 5 && first_after_end < 0) first_after_end = t;
  const int64_t first_next = r.issuer.first_next_start_ms.load() ? r.issuer.first_next_start_ms.load() : -100000;
  // PAIL-CASE: G61Ta11OrderHeld
  ROW("G61Ta11OrderHeld", permitted && ordered && none_next_yet && r.issuer.completion_released_by_event.load(),
      std::string("the end-of-step lookup was answered with token 1 before the completion was taken: ") +
          (ordered && none_next_yet ? "yes" : "NO") + ", released by the event: " +
          (r.issuer.completion_released_by_event.load() ? "yes" : "NO"));
  // PAIL-CASE: G61HarnessGivesBackOnlyStopTime
  GiveBackStopTime(r, stop_ms, "G61HarnessGivesBackOnlyStopTime");
  // The command after both lookups: judged on token 2 without a lookup of its own.
  const int before = r.issuer.calls.load();
  G61Probe::command(*r.gate, twist());
  const int after = r.issuer.calls.load();
  // PAIL-CASE: G61LookupAtStepEnd
  ROW("G61LookupAtStepEnd", step_end > 0 && first_after_end >= 0 && first_after_end - step_end <= 10,
      "step_end=" + std::to_string(step_end) + " next lookup +" + std::to_string(first_after_end - step_end) + "ms");
  // The lookup the confirmation asked for: the first one the fake answered with the next token (before: the first
  // lookup whose millisecond was not before the completion's, which the end-of-step lookup could be).
  // PAIL-CASE: G61LookupAgainAtCompletion
  ROW("G61LookupAgainAtCompletion", completed > 0 && first_next >= completed && first_next - completed <= 10,
      "completion=" + std::to_string(completed) + " lookup for the next token +" + std::to_string(first_next - completed) + "ms");
  // PAIL-CASE: G61NextStepPermitsWithoutLookup
  ROW("G61NextStepPermitsWithoutLookup", after == before && G61Probe::permit_active(*r.gate),
      "command lookups=" + std::to_string(after - before) + " permit=" + std::to_string(G61Probe::permit_active(*r.gate)));
  rclcpp::shutdown();
  return g_failures;
}

// GDA (2026-12-08): the completion is confirmed while the end-of-step lookup is still under way. That lookup comes
// back with the consumed token after the confirmation; the gate must still look up again (G61 RA-5), although the
// confirmation arrived before the gate knew it was waiting for the next token.
//
// Order by events: the end-of-step answer (token 1) waits in the fake; the completion is taken only once that
// answer is waiting; the answer is let go only once the gate has read the completion as confirmed. No periodic
// lookup runs meanwhile (permit_recheck_ms = 2 s), so the waiting answer is the end-of-step one.
// This is the integration check, on the real threads. What it cannot show is where the confirmation hook was
// between its read and its write when the answer was applied; the one-call-at-a-time cases below
// (gda_confirm_unit1..4) are the proof of the rule.
int CaseTa11Race(const char *argv0) {
  // The case is about the order of an answer and a confirmation, not about the lookup deadline: with the widest
  // deadline a starved host does not turn the waiting answer into an unanswered lookup.
  setenv("PAIL_RPC_DEADLINE_MS", "200", 1);
  Rig r;
  if (!r.Start(argv0, {"token_fetch_mode:=background", "token_verify_cache:=true", "permit_deadline_ms:=1000",
                       "permit_recheck_ms:=2000"}, 0.2))
    return 2;
  r.issuer.advance_on_completion.store(true);
  r.issuer.confirm_completions.store(true);
  Spin spin(r);
  std::this_thread::sleep_for(std::chrono::milliseconds(500));
  r.Feed();
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  r.cmd_pub->publish(*twist());  // token 1 permits; its step lasts 0.2 s
  const bool permitted = WaitFor(500, [&] {
    std::lock_guard<std::mutex> l(r.state_mu);
    for (const auto &st : r.states)
      if (st.state == "PERMIT") return true;
    return false;
  });
  const int lookups_at_permit = r.issuer.calls.load();
  r.issuer.wait_old_in_flight.store(true);
  r.issuer.hold_old_answers.store(true);
  const bool confirmed = WaitFor(3000, [&] { return G61Probe::confirmations(*r.gate) >= 1; });
  const int lookups_at_confirmation = r.issuer.calls.load();
  r.issuer.release_answers.store(true);
  r.Feed();
  WaitFor(1000, [&] { return r.issuer.served_next.load() >= 1; });
  const int served = r.issuer.served_next.load();
  const int64_t stop_ms = spin.Stop();
  // The order this case is about did happen: one lookup (the end-of-step one) since the permit, its answer waiting
  // when the completion was taken, let go by the confirmation and not by the cap.
  // PAIL-CASE: GdaRaceOrderHeld
  ROW("GdaRaceOrderHeld",
      permitted && confirmed && lookups_at_confirmation == lookups_at_permit + 1 && r.issuer.advance_saw_old_in_flight.load() &&
          r.issuer.old_released_by_event.load() == 1 && r.issuer.old_released_by_cap.load() == 0 &&
          r.issuer.old_hold_ms_max.load() < 150,
      "answer waited " + std::to_string(r.issuer.old_hold_ms_max.load()) + "ms (lookup deadline 200) confirmed=" + std::to_string(confirmed) + " lookups since the permit=" + std::to_string(lookups_at_confirmation - lookups_at_permit) +
          " answer waiting at the completion=" + std::to_string(r.issuer.advance_saw_old_in_flight.load()) +
          " let go by event/cap=" + std::to_string(r.issuer.old_released_by_event.load()) + "/" +
          std::to_string(r.issuer.old_released_by_cap.load()));
  // PAIL-CASE: GdaConfirmationDuringLookupLooksUpAgain
  ROW("GdaConfirmationDuringLookupLooksUpAgain", served >= 1,
      "next token served " + std::to_string(served) + " time(s)");
  // PAIL-CASE: GdaRaceHarnessGivesBackOnlyStopTime
  GiveBackStopTime(r, stop_ms, "GdaRaceHarnessGivesBackOnlyStopTime");
  const int before = r.issuer.calls.load();
  G61Probe::command(*r.gate, twist());
  const int after = r.issuer.calls.load();
  // PAIL-CASE: GdaConfirmationDuringLookupNextStepWithoutLookup
  ROW("GdaConfirmationDuringLookupNextStepWithoutLookup", after == before && G61Probe::permit_active(*r.gate),
      "command lookups=" + std::to_string(after - before) + " permit=" + std::to_string(G61Probe::permit_active(*r.gate)));
  rclcpp::shutdown();
  return g_failures;
}

// The same rule at its edges, one call at a time (deputy decisions A2 condition 2, A3 condition 1): the gate is
// off its executor, the test runs the timer's body itself, and a confirmation is delivered from inside a lookup
// through the node's own hook body. The fake confirms nothing here, so the only confirmations are the ones the
// case delivers. permit_recheck_ms = 2 s: no run of the timer's body looks up because a period has passed.
//   variant 1: one confirmation during the end-of-step lookup (consumed token back) -> exactly one more lookup;
//              then: no confirmation -> none; a confirmation while the gate waits -> one.
//   variant 2: two confirmations during the end-of-step lookup -> still one more lookup.
//   variant 3: a confirmation during an end-of-step lookup that comes back with the next token -> none; a
//              confirmation after it -> none; the hook's write arriving late -> one more lookup at most.
//   variant 4: a confirmation during an end-of-step lookup that is refused (no token in the answer) -> one more.
//   variant 5 (GDA-OSC, 2026-12-09): the step ends the other way, by the robot's own report on
//              /pail/step_complete, and the same holds: the gate waits, asks, and one confirmation during the
//              end-of-step lookup gives one more lookup. The gate reads a registry whose `twist` row ends by
//              robot_report (kReportSkillsYaml), the tokens are v5, and the step lasts 20 s: the step timer ends a
//              step only at its deadline, whatever the registry says, and the case is over long before that. The
//              step timer's body is run once before the report as the control.
int CaseGdaConfirmUnit(const char *argv0, int variant) {
  setenv("PAIL_RPC_DEADLINE_MS", "200", 1);  // as in ta11race: the rule under test is not the deadline
  Rig r;
  const bool by_report = variant == 5;
  const double step_s = by_report ? 20.0 : 0.2;
  std::vector<std::string> params = {"token_fetch_mode:=background", "token_verify_cache:=true", "permit_deadline_ms:=1000",
                                     "permit_recheck_ms:=2000"};
  std::string skills_dir;
  if (by_report) {
    skills_dir = WriteReportSkills();
    if (skills_dir.empty()) return 2;
    params.push_back("robot_class:=diff_drive_amr");
    params.push_back("skills_dir:=" + skills_dir);
  }
  if (!r.Start(argv0, params, step_s)) {
    if (by_report) RemoveReportSkills(skills_dir);
    return 2;
  }
  if (by_report) {
    std::lock_guard<std::mutex> l(r.issuer.mu);  // before the first lookup
    r.issuer.current = mint_v5(r.keys, 1, step_s);
    r.issuer.next = mint_v5(r.keys, 2, step_s);
  }
  rclcpp::executors::SingleThreadedExecutor ex;
  const int64_t before_permit_ms = mono_ms();  // the step starts after this
  const bool held = HoldPermit(r, ex);
  bool timer_left_step = false, ended_by_report = false, never_by_duration = false;
  int64_t report_after_ms = 0;
  if (!by_report) {
    std::this_thread::sleep_for(std::chrono::milliseconds(260));
    G61Probe::step_timer(*r.gate);  // the 0.2 s step ends: token 1 is consumed, a lookup is asked for
  } else {
    // Control: the step timer's body, run before the step's deadline, does not end the step and asks for nothing.
    G61Probe::step_timer(*r.gate);
    timer_left_step = held && G61Probe::permit_active(*r.gate) && !G61Probe::fetch_requested(*r.gate) &&
                      !G61Probe::awaiting_next(*r.gate);
    auto done = std::make_shared<pail_msgs::msg::StepComplete>();
    done->skill = "twist";
    done->token_id = "tok-g61-1";
    G61Probe::step_complete(*r.gate, done);  // the robot reports the step done: token 1 is consumed
    report_after_ms = mono_ms() - before_permit_ms;
    // The gate said which signal ended the step; the probe reads it (polled, the gate is off the executor).
    const int64_t until = mono_ms() + 1000;
    while (mono_ms() < until && !r.SawState("BLOCK", "ERR_TOKEN_CONSUMED", "complete:robot_report")) spin_ms(ex, 2);
    ended_by_report = r.SawState("BLOCK", "ERR_TOKEN_CONSUMED", "complete:robot_report");
    never_by_duration = !r.SawState("BLOCK", "ERR_TOKEN_CONSUMED", "complete:timeout") &&
                        report_after_ms < static_cast<int64_t>(step_s * 1000);
  }
  // From the step's end the gate waits for the next token (before the end-of-step lookup has run).
  const bool ready = held && !G61Probe::permit_active(*r.gate) && G61Probe::fetch_requested(*r.gate) &&
                     G61Probe::awaiting_next(*r.gate);
  auto lookups = [&](const std::function<void()> &f) {
    const int a = r.issuer.calls.load();
    f();
    return r.issuer.calls.load() - a;
  };
  auto run_once = [&] { return lookups([&] { G61Probe::tick(*r.gate); }); };
  auto set_hook = [&](std::function<void()> f) {
    std::lock_guard<std::mutex> l(r.issuer.mu);
    r.issuer.on_lookup = std::move(f);
  };
  if (variant == 3) {
    std::lock_guard<std::mutex> l(r.issuer.mu);
    r.issuer.current = r.issuer.next;
    r.issuer.advanced = true;
  }
  if (variant == 4) r.issuer.answer.store(G61Issuer::kError);
  const int confirmations = variant == 2 ? 2 : 1;
  set_hook([&] {
    for (int i = 0; i < confirmations; ++i) G61Probe::report_confirmed(*r.gate);
  });
  const int end_of_step = run_once();  // the end-of-step lookup; the confirmation(s) arrive while it is under way
  set_hook(nullptr);
  r.issuer.answer.store(G61Issuer::kOk);
  const bool asked = G61Probe::fetch_requested(*r.gate);
  const int more = run_once();
  const bool asked_again = G61Probe::fetch_requested(*r.gate);
  const int then = run_once();
  const std::string seen = "ready=" + std::to_string(ready) + " end-of-step lookups=" + std::to_string(end_of_step) +
                           " asked=" + std::to_string(asked) + " more lookups=" + std::to_string(more) + " then asked=" +
                           std::to_string(asked_again) + " lookups=" + std::to_string(then);
  if (variant == 1) {
    // PAIL-CASE: GdaOneConfirmationDuringLookupOneMore
    ROW("GdaOneConfirmationDuringLookupOneMore", ready && end_of_step == 1 && asked && more == 1 && !asked_again && then == 0, seen);
    // No confirmation during a lookup that comes back with the consumed token: nothing more is asked.
    const int forced = lookups([&] { G61Probe::fetch_tick(*r.gate); });
    const bool asked0 = G61Probe::fetch_requested(*r.gate);
    const int then0 = run_once();
    // PAIL-CASE: GdaNoConfirmationNoExtraLookup
    ROW("GdaNoConfirmationNoExtraLookup", forced == 1 && !asked0 && then0 == 0 && G61Probe::awaiting_next(*r.gate),
        "lookups=" + std::to_string(forced) + " asked=" + std::to_string(asked0) + " then " + std::to_string(then0));
    // A confirmation when the end-of-step lookup has already come back with the consumed token: one lookup.
    G61Probe::report_confirmed(*r.gate);
    const bool asked1 = G61Probe::fetch_requested(*r.gate);
    const int n1 = run_once();
    const int n1b = run_once();
    // PAIL-CASE: GdaConfirmationWhileWaitingLooksUpOnce
    ROW("GdaConfirmationWhileWaitingLooksUpOnce", asked1 && n1 == 1 && n1b == 0,
        "asked=" + std::to_string(asked1) + " lookups=" + std::to_string(n1) + " then " + std::to_string(n1b));
  } else if (variant == 2) {
    // PAIL-CASE: GdaTwoConfirmationsDuringLookupOneMore
    ROW("GdaTwoConfirmationsDuringLookupOneMore", ready && end_of_step == 1 && asked && more == 1 && !asked_again && then == 0, seen);
  } else if (variant == 3) {
    // PAIL-CASE: GdaConfirmationWithNextTokenNoExtraLookup
    ROW("GdaConfirmationWithNextTokenNoExtraLookup",
        ready && end_of_step == 1 && !asked && more == 0 && then == 0 && !G61Probe::awaiting_next(*r.gate), seen);
    // The next token is kept: a confirmation that arrives now asks for nothing.
    G61Probe::report_confirmed(*r.gate);
    const bool asked_after = G61Probe::fetch_requested(*r.gate);
    const int n_after = run_once();
    // PAIL-CASE: GdaConfirmationAfterNextTokenAsksNothing
    ROW("GdaConfirmationAfterNextTokenAsksNothing", !asked_after && n_after == 0,
        "asked=" + std::to_string(asked_after) + " lookups=" + std::to_string(n_after));
    // The hook read "waiting" before the next token was taken in and writes its request after: one lookup more
    // than needed (the write was seen), and no more than one (the write is made here as the hook's second half).
    G61Probe::late_hook_write(*r.gate);
    const int late1 = run_once();
    const bool asked_late = G61Probe::fetch_requested(*r.gate);
    const int late2 = run_once();
    // PAIL-CASE: GdaLateHookWriteOneLookupAtMost
    ROW("GdaLateHookWriteOneLookupAtMost", late1 == 1 && !asked_late && late2 == 0,
        "lookups=" + std::to_string(late1) + " then asked=" + std::to_string(asked_late) + " lookups=" + std::to_string(late2));
  } else if (variant == 5) {
    // PAIL-CASE: GdaStepTimerDidNotEndStepBeforeReport
    ROW("GdaStepTimerDidNotEndStepBeforeReport", timer_left_step && never_by_duration,
        "after the step timer's body, before the report: permit kept, nothing asked=" + std::to_string(timer_left_step) +
            "; the report came " + std::to_string(report_after_ms) + "ms after the permit, the step's deadline is at " +
            std::to_string(static_cast<int>(step_s * 1000)) + "ms, no complete:timeout seen=" + std::to_string(never_by_duration));
    // PAIL-CASE: GdaReportEndsStepGateWaitsAndAsks
    ROW("GdaReportEndsStepGateWaitsAndAsks", ready && ended_by_report,
        "ready=" + std::to_string(ready) + " (permit ended, lookup asked, waiting for the next token) gate said complete:robot_report=" +
            std::to_string(ended_by_report));
    // PAIL-CASE: GdaConfirmationAfterReportEndOneMore
    ROW("GdaConfirmationAfterReportEndOneMore",
        ready && ended_by_report && end_of_step == 1 && asked && more == 1 && !asked_again && then == 0, seen);
    // The registry file the case wrote is removed; the shipped file was never opened by this battery.
    const bool removed = RemoveReportSkills(skills_dir);
    // PAIL-CASE: GdaReportSkillsFileRemoved
    ROW("GdaReportSkillsFileRemoved", removed, "removed=" + std::to_string(removed) + " " + skills_dir);
  } else {
    // PAIL-CASE: GdaConfirmationDuringRefusedLookupOneMore
    ROW("GdaConfirmationDuringRefusedLookupOneMore", ready && end_of_step == 1 && asked && more == 1 && !asked_again && then == 0, seen);
  }
  rclcpp::shutdown();
  return g_failures;
}

int CaseTa12(const char *argv0) {
  Rig r;
  if (!r.Start(argv0, {"token_fetch_mode:=background", "token_verify_cache:=true"})) return 2;
  rclcpp::executors::SingleThreadedExecutor ex;
  const bool held = HoldPermit(r, ex);
  pail_msgs::msg::SafetyState s;
  s.stamp = r.probe->now();
  s.level = "UNSAFE";
  s.source = "G61_HARNESS";
  s.detail = "injected";
  ex.add_node(r.gate);  // the safety stop arrives on the gate's subscription
  r.safety_pub->publish(s);
  spin_ms(ex, 300);
  const auto v = G61Probe::view(*r.gate);
  // PAIL-CASE: G61SafetyStopUnchanged
  ROW("G61SafetyStopUnchanged", held && r.SawState("ESTOP", "ERR_SAFETY_UNSAFE", r.LastState().detail) &&
                                    r.LastState().state == "ESTOP" && v.fetch_mode == "background",
      "last " + r.LastState().state + "/" + r.LastState().reason + " mode=" + v.fetch_mode);
  rclcpp::shutdown();
  return g_failures;
}

int CaseTa16(const char *argv0) {
  Rig r;
  if (!r.Start(argv0, {"token_fetch_mode:=background", "token_verify_cache:=true"})) return 2;
  rclcpp::executors::SingleThreadedExecutor ex;
  const bool held = HoldPermit(r, ex);
  G61Probe::fetch_tick(*r.gate);
  for (int i = 0; i < 5; ++i) G61Probe::command(*r.gate, twist());
  const auto f = G61Probe::status_fields(*r.gate);
  auto get = [&](const char *k) { auto it = f.find(k); return it == f.end() ? std::string("<absent>") : it->second; };
  const auto v = G61Probe::view(*r.gate);
  // PAIL-CASE: G61StatusFields
  ROW("G61StatusFields",
      held && get("token_fetch_mode") == "background" && get("token_verify_cache") == "true" &&
          get("last_fetch_age_ms") != "<absent>" && get("verify_cache_hits") != "<absent>" && v.verify_hits >= 4,
      "mode=" + get("token_fetch_mode") + " cache=" + get("token_verify_cache") + " age=" + get("last_fetch_age_ms") +
          " hits=" + get("verify_cache_hits"));
  rclcpp::shutdown();
  return g_failures;
}

int CaseTa17(const char *argv0) {
  Rig r;
  if (!r.Start(argv0, {"token_fetch_mode:=background", "token_verify_cache:=true", "permit_grace_n:=0"})) return 2;
  rclcpp::executors::SingleThreadedExecutor ex;
  const bool held = HoldPermit(r, ex);
  G61Probe::fetch_tick(*r.gate);
  r.issuer.answer.store(G61Issuer::kHang);
  const auto v0 = G61Probe::view(*r.gate);
  for (int i = 0; i < 30; ++i) {
    G61Probe::command(*r.gate, twist());
    spin_ms(ex, 10);
  }
  const auto v1 = G61Probe::view(*r.gate);
  const auto s = r.LastState();
  const bool unanswered = r.SawState("BLOCK", "ERR_ISSUER_UNREACHABLE", "stop:lookup_unanswered") ||
                          r.SawState("BLOCK", "ERR_NO_TOKEN", "stop:lookup_unanswered");
  // PAIL-CASE: G61UnansweredFallsBackToSyncLookup
  ROW("G61UnansweredFallsBackToSyncLookup", held && v1.sync_fetches > v0.sync_fetches && unanswered,
      "sync " + std::to_string(v0.sync_fetches) + "->" + std::to_string(v1.sync_fetches) + " last " + s.state + "/" +
          s.reason + " [" + s.detail + "]");
  rclcpp::shutdown();
  return g_failures;
}

// ---- TA-1: parameter refusals and the start-up line, each in a child process ----
struct ChildResult {
  int exit_code{-1};
  std::string output;
};
ChildResult RunChildCase(const char *self, const std::string &child_case, const std::vector<std::string> &params) {
  int fds[2];
  if (pipe(fds) != 0) return {};
  const pid_t pid = fork();
  if (pid == 0) {
    dup2(fds[1], 1);
    dup2(fds[1], 2);
    close(fds[0]);
    std::vector<std::string> a = {self, child_case};
    for (const auto &p : params) a.push_back(p);
    std::vector<char *> argv;
    for (auto &s : a) argv.push_back(&s[0]);
    argv.push_back(nullptr);
    execv(self, argv.data());
    _exit(127);
  }
  close(fds[1]);
  ChildResult r;
  char buf[4096];
  ssize_t n;
  while ((n = read(fds[0], buf, sizeof buf)) > 0) r.output.append(buf, static_cast<size_t>(n));
  close(fds[0]);
  int status = 0;
  waitpid(pid, &status, 0);
  r.exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
  return r;
}

ChildResult RunChild(const char *self, const std::vector<std::string> &params) {
  return RunChildCase(self, "ta1child", params);
}

int CaseTa1Child(int argc, char **argv) {
  std::vector<std::string> params;
  for (int i = 2; i < argc; ++i) params.push_back(argv[i]);
  Rig r;
  if (!r.Start(argv[0], params)) return 2;
  rclcpp::shutdown();
  return 0;  // constructed: the parameters were accepted
}

int CaseTa1(const char *self) {
  const auto bad_mode = RunChild(self, {"token_fetch_mode:=sometimes"});
  // PAIL-CASE: G61RefusesUnknownFetchMode
  ROW("G61RefusesUnknownFetchMode",
      bad_mode.exit_code == pail_deploy_guard::kExitConfig &&
          bad_mode.output.find("PAIL PREFLIGHT FAIL: TOKEN_FETCH_MODE") != std::string::npos,
      "exit=" + std::to_string(bad_mode.exit_code));
  const auto too_old = RunChild(self, {"token_fetch_mode:=background", "token_view_max_age_ms:=151"});
  // PAIL-CASE: G61RefusesMaxAgeAboveCap
  ROW("G61RefusesMaxAgeAboveCap",
      too_old.exit_code == pail_deploy_guard::kExitConfig &&
          too_old.output.find("PAIL PREFLIGHT FAIL: TOKEN_FETCH_MAX_AGE") != std::string::npos,
      "exit=" + std::to_string(too_old.exit_code));
  const auto zero = RunChild(self, {"token_fetch_mode:=background", "token_view_max_age_ms:=0"});
  // PAIL-CASE: G61RefusesMaxAgeZero
  ROW("G61RefusesMaxAgeZero",
      zero.exit_code == pail_deploy_guard::kExitConfig &&
          zero.output.find("PAIL PREFLIGHT FAIL: TOKEN_FETCH_MAX_AGE") != std::string::npos,
      "exit=" + std::to_string(zero.exit_code));
  // The start line of a gate with no parameter set: gda1 (GdaDefaultWithTokenServiceIsBackground).
  const auto bg = RunChild(self, {"token_fetch_mode:=background", "token_verify_cache:=true"});
  // PAIL-CASE: G61BackgroundStartLine
  ROW("G61BackgroundStartLine",
      bg.exit_code == 0 &&
          bg.output.find("PAIL_GATE_TOKEN_FETCH mode=background verify_cache=true max_age_ms=150 recheck_ms=100") !=
              std::string::npos,
      "exit=" + std::to_string(bg.exit_code));
  return g_failures;
}

// ---- GDA (0.2.8 row 63): the default is `auto` -------------------------------------------------
// A gate without a token service: the node alone, as test_recheck_boundary starts it.
int CaseGda1ChildNoToken(int argc, char **argv) {
  unsetenv("PAIL_CORE_COMM_CONTRACT");
  setenv("PAIL_PROFILE", "dev", 1);
  setenv("PAIL_SEAL_DEADLINE_MS", "200", 1);
  setenv("PAIL_GRPC_TLS", "off", 1);
  setenv("PAIL_GRPC_INSECURE_ACK", "i-accept-plaintext", 1);
  static std::vector<std::string> keep;
  keep = {argv[0], "--ros-args", "-p", "token_provider_mode:=notoken", "-p", kTb7PolicyFileArg};
  for (int i = 2; i < argc; ++i) {
    keep.push_back("-p");
    keep.push_back(argv[i]);
  }
  static std::vector<const char *> av;
  av.clear();
  for (const auto &x : keep) av.push_back(x.c_str());
  rclcpp::init(static_cast<int>(av.size()), av.data());
  { auto gate = std::make_shared<PepGateNode>(); }
  rclcpp::shutdown();
  return 0;  // constructed: the parameters were accepted
}

int CaseGda1(const char *self) {
  const std::string kTail = " max_age_ms=150 recheck_ms=100 requested=";
  auto has = [](const ChildResult &r, const std::string &what) { return r.output.find(what) != std::string::npos; };
  const auto deflt = RunChild(self, {});
  // PAIL-CASE: GdaDefaultWithTokenServiceIsBackground
  ROW("GdaDefaultWithTokenServiceIsBackground",
      deflt.exit_code == 0 && has(deflt, "PAIL_GATE_TOKEN_FETCH mode=background verify_cache=true" + kTail + "auto"),
      "exit=" + std::to_string(deflt.exit_code));
  const auto none = RunChildCase(self, "gda1child_notoken", {});
  // PAIL-CASE: GdaDefaultWithoutTokenServiceIsPerCommand
  ROW("GdaDefaultWithoutTokenServiceIsPerCommand",
      none.exit_code == 0 && has(none, "PAIL_GATE_TOKEN_FETCH mode=per_command verify_cache=false" + kTail + "auto") &&
          !has(none, "TOKEN_FETCH_MODE_NEEDS_GRPC"),
      "exit=" + std::to_string(none.exit_code));
  // The other way a token service is configured (review finding 7): use_token_service beside a non-grpc mode.
  const auto uts = RunChildCase(self, "gda1child_notoken", {"use_token_service:=true"});
  // PAIL-CASE: GdaUseTokenServiceCountsAsTokenService
  ROW("GdaUseTokenServiceCountsAsTokenService",
      uts.exit_code == 0 && has(uts, "PAIL_GATE_TOKEN_FETCH mode=background verify_cache=true" + kTail + "auto"),
      "exit=" + std::to_string(uts.exit_code));
  const auto pc = RunChild(self, {"token_fetch_mode:=per_command"});
  // PAIL-CASE: GdaExplicitPerCommandStartLine
  ROW("GdaExplicitPerCommandStartLine",
      pc.exit_code == 0 && has(pc, "PAIL_GATE_TOKEN_FETCH mode=per_command verify_cache=false" + kTail + "per_command"),
      "exit=" + std::to_string(pc.exit_code));
  const auto bg_none = RunChildCase(self, "gda1child_notoken", {"token_fetch_mode:=background"});
  // PAIL-CASE: GdaExplicitBackgroundWithoutTokenServiceRefuses
  ROW("GdaExplicitBackgroundWithoutTokenServiceRefuses",
      bg_none.exit_code == pail_deploy_guard::kExitConfig &&
          has(bg_none, "PAIL PREFLIGHT FAIL: TOKEN_FETCH_MODE_NEEDS_GRPC"),
      "exit=" + std::to_string(bg_none.exit_code));
  const auto explicit_auto = RunChild(self, {"token_fetch_mode:=auto"});
  // PAIL-CASE: GdaExplicitAutoEqualsDefault
  ROW("GdaExplicitAutoEqualsDefault",
      explicit_auto.exit_code == 0 &&
          has(explicit_auto, "PAIL_GATE_TOKEN_FETCH mode=background verify_cache=true" + kTail + "auto"),
      "exit=" + std::to_string(explicit_auto.exit_code));
  const auto bad = RunChild(self, {"token_fetch_mode:=sometimes"});
  // PAIL-CASE: GdaRefusalNamesThreeValues
  ROW("GdaRefusalNamesThreeValues",
      bad.exit_code == pail_deploy_guard::kExitConfig && has(bad, "(want auto|per_command|background)"),
      "exit=" + std::to_string(bad.exit_code));
  const auto pc_reuse = RunChild(self, {"token_fetch_mode:=per_command", "token_verify_cache:=true"});
  // PAIL-CASE: GdaPerCommandWithReuseOn
  ROW("GdaPerCommandWithReuseOn",
      pc_reuse.exit_code == 0 && has(pc_reuse, "PAIL_GATE_TOKEN_FETCH mode=per_command verify_cache=true"),
      "exit=" + std::to_string(pc_reuse.exit_code));
  const auto bg_noreuse = RunChild(self, {"token_fetch_mode:=background", "token_verify_cache:=false"});
  // PAIL-CASE: GdaBackgroundWithReuseOff
  ROW("GdaBackgroundWithReuseOff",
      bg_noreuse.exit_code == 0 && has(bg_noreuse, "PAIL_GATE_TOKEN_FETCH mode=background verify_cache=false"),
      "exit=" + std::to_string(bg_noreuse.exit_code));
  const auto auto_noreuse = RunChild(self, {"token_verify_cache:=false"});
  // PAIL-CASE: GdaAutoWithReuseOff
  ROW("GdaAutoWithReuseOff",
      auto_noreuse.exit_code == 0 &&
          has(auto_noreuse, "PAIL_GATE_TOKEN_FETCH mode=background verify_cache=false" + kTail + "auto"),
      "exit=" + std::to_string(auto_noreuse.exit_code));
  return g_failures;
}

// A gate started with no parameter set (and a token service) behaves as the A method.
int CaseGda7(const char *argv0) {
  Rig r;
  if (!r.Start(argv0, {})) return 2;
  rclcpp::executors::SingleThreadedExecutor ex;
  const bool held = HoldPermit(r, ex);
  G61Probe::fetch_tick(*r.gate);
  const auto v = G61Probe::view(*r.gate);
  // PAIL-CASE: GdaDefaultViewIsBackgroundWithReuse
  ROW("GdaDefaultViewIsBackgroundWithReuse",
      v.fetch_mode == "background" && v.verify_cache && G61Probe::wants_multithreaded(*r.gate),
      "mode=" + v.fetch_mode + " cache=" + (v.verify_cache ? "true" : "false"));
  const int before = r.issuer.calls.load();
  for (int i = 0; i < 5; ++i) G61Probe::command(*r.gate, twist());
  const int after = r.issuer.calls.load();
  // PAIL-CASE: GdaDefaultCommandsDoNotLookUp
  ROW("GdaDefaultCommandsDoNotLookUp", held && after == before, "lookups=" + std::to_string(after - before));
  const auto f = G61Probe::status_fields(*r.gate);
  auto get = [&](const char *k) { auto it = f.find(k); return it == f.end() ? std::string("<absent>") : it->second; };
  // PAIL-CASE: GdaStatusReportsResolvedMode
  ROW("GdaStatusReportsResolvedMode", get("token_fetch_mode") == "background" && get("token_verify_cache") == "true",
      "mode=" + get("token_fetch_mode") + " cache=" + get("token_verify_cache"));
  rclcpp::shutdown();
  return g_failures;
}

}  // namespace

int main(int argc, char **argv) {
  if (sodium_init() < 0) {
    std::fprintf(stderr, "sodium_init failed\n");
    return 2;
  }
  const std::string c = argc > 1 ? argv[1] : "";
  if (c.empty()) {
    // ctest entry: every case in its own process (the node reads its parameters from the process).
    const std::vector<std::string> cases = {"ta1", "ta8", "ta8consumed", "ta8notok", "ta8pc", "ta9_revoked", "ta9_notoken",
                                            "ta9_error", "ta9_unreachable0", "ta10", "ta10pc", "ta11", "ta11race", "gda_confirm_unit1", "gda_confirm_unit2", "gda_confirm_unit3", "gda_confirm_unit4", "gda_confirm_unit5", "ta12", "ta16", "ta17", "gda1", "gda7"};
    int failed = 0;
    for (const auto &k : cases) {
      int fds[2];
      if (pipe(fds) != 0) return 2;
      const pid_t pid = fork();
      if (pid == 0) {
        dup2(fds[1], 1);
        dup2(fds[1], 2);
        close(fds[0]);
        std::string self = argv[0], kk = k;
        char *av[] = {&self[0], &kk[0], nullptr};
        execv(argv[0], av);
        _exit(127);
      }
      close(fds[1]);
      std::string out;
      char buf[4096];
      ssize_t n;
      while ((n = read(fds[0], buf, sizeof buf)) > 0) out.append(buf, static_cast<size_t>(n));
      close(fds[0]);
      int status = 0;
      waitpid(pid, &status, 0);
      const bool ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
      // Only the verdict lines: ROS logging is noise here.
      size_t pos = 0;
      while (pos < out.size()) {
        const size_t e = out.find('\n', pos);
        const std::string line = out.substr(pos, e == std::string::npos ? std::string::npos : e - pos);
        if (line.rfind("PASS", 0) == 0 || line.rfind("FAIL", 0) == 0) std::printf("%s\n", line.c_str());
        if (e == std::string::npos) break;
        pos = e + 1;
      }
      if (!ok) {
        ++failed;
        std::printf("CASE %s exit=%d\n", k.c_str(), WIFEXITED(status) ? WEXITSTATUS(status) : -1);
      }
    }
    std::printf("%s g61_background_fetch: %d case(s) failed\n", failed ? "FAIL" : "PASS", failed);
    return failed ? 1 : 0;
  }
  int rc = 2;
  if (c == "ta1") rc = CaseTa1(argv[0]);
  else if (c == "ta1child") return CaseTa1Child(argc, argv);
  else if (c == "ta8") rc = CaseTa8(argv[0]);
  else if (c == "ta8consumed") rc = CaseTa8Consumed(argv[0]);
  else if (c == "ta8notok") rc = CaseTa8NotOk(argv[0]);
  else if (c == "ta8pc") rc = CaseTa8pc(argv[0]);
  else if (c.rfind("ta9_", 0) == 0) rc = CaseTa9(argv[0], c.substr(4));
  else if (c == "ta10") rc = CaseTa10(argv[0], true);
  else if (c == "ta10pc") rc = CaseTa10(argv[0], false);
  else if (c == "ta11") rc = CaseTa11(argv[0]);
  else if (c == "ta11race") rc = CaseTa11Race(argv[0]);
  else if (c.rfind("gda_confirm_unit", 0) == 0 && c.size() == 17) rc = CaseGdaConfirmUnit(argv[0], c[16] - '0');
  else if (c == "ta12") rc = CaseTa12(argv[0]);
  else if (c == "ta16") rc = CaseTa16(argv[0]);
  else if (c == "ta17") rc = CaseTa17(argv[0]);
  else if (c == "gda1") rc = CaseGda1(argv[0]);
  else if (c == "gda1child_notoken") return CaseGda1ChildNoToken(argc, argv);
  else if (c == "gda7") rc = CaseGda7(argv[0]);
  else std::fprintf(stderr, "unknown case '%s'\n", c.c_str());
  std::printf("%s %s: %d failure(s)\n", rc ? "FAIL" : "PASS", c.c_str(), rc);
  return rc ? 1 : 0;
}
