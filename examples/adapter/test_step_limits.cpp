// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
// Test for step_limits.cpp. Build (Linux, protobuf + libsodium), from the repository root:
//   protoc -Iproto --cpp_out=$OUT proto/pail.proto
//   g++ -std=c++17 -DPAIL_ENABLE_GRPC=1 -I$OUT -Ilibpail_gate/include
//     oss/examples/adapter/test_step_limits.cpp oss/examples/adapter/step_limits.cpp
//     libpail_gate/src/strict_verify.cpp $OUT/pail.pb.cc -lprotobuf -lsodium -pthread -o $OUT/step_limits_test
#include "step_limits.hpp"
#include "pail_gate/wall_clock.hpp"
#include <sodium.h>
#include <cstdio>
#include <iomanip>
#include <iostream>

int main() {
  if (sodium_init() < 0) return 2;
  pail_pep_gate::Keyring keys;
  auto &pk = keys.pubkeys["fixture"];
  pk.resize(crypto_sign_PUBLICKEYBYTES);
  unsigned char sk[crypto_sign_SECRETKEYBYTES];
  crypto_sign_keypair(pk.data(), sk);
  const pail_example::Step current{"robot-1", "plan-v5", "s1"};
  pail::v1::ActionToken t;
  t.set_token_id("tok-v5"); t.set_chain_id("chain-v5"); t.set_sequence_index(1);
  t.set_robot_id(current.robot_id); t.set_plan_id(current.plan_id); t.set_step_id(current.step_id);
  const auto now = pail_pep_gate::WallNowMs();
  t.set_issued_at_unix_ms(now-1000); t.set_not_before_unix_ms(now-1000); t.set_not_after_unix_ms(now+60000);
  t.set_action_type(pail::v1::ACTION_MOVE); t.set_schema_version(5); t.set_skill("twist"); t.set_slot("main");
  auto *c = t.mutable_constraints();
  c->set_max_linear_speed_mps(.30); c->set_max_angular_speed_rps(.50); c->set_max_duration_sec(10);
  for (auto [name, value] : {std::pair{"sls.angular_rps", .50}, {"sls.linear_mps", .30}, {"step.max_duration_s", 10.}}) {
    auto *g = c->add_guardrails(); g->set_name(name); g->set_max(value);
  }
  auto sign = [&](const pail::v1::ActionToken &token) {
    pail::v1::SignedToken e;
    e.set_key_id("fixture"); e.set_action_token_bytes(token.SerializeAsString());
    unsigned char sig[crypto_sign_BYTES];
    crypto_sign_detached(sig, nullptr, reinterpret_cast<const unsigned char*>(e.action_token_bytes().data()), e.action_token_bytes().size(), sk);
    e.set_signature(sig, sizeof(sig));
    *e.mutable_token() = t;  // Plausible but untrusted summary contradicts the signed list.
    e.mutable_token()->set_token_id("summary");
    e.mutable_token()->mutable_constraints()->mutable_guardrails(1)->set_max(.99);
    return e;
  };
  auto envelope = sign(t);
  auto result = pail_example::read_limits(current, &envelope, keys);
  auto *k = std::get_if<pail_example::Known>(&result);
  if (!k || k->linear_mps != .30 || k->angular_rps != .50 || k->token_ref != "tok-v5" ||
      k->not_after_unix_ms != now + 60000) {
    std::cerr << "FAIL signed baseline\n"; return 1;
  }
  std::cout << std::setprecision(17) << "KNOWN " << k->linear_mps << ' ' << k->angular_rps << ' ' << k->token_ref << '\n';
  int failures = 0;
  const auto report = pail_example::deferred_report(*k);
  const auto expected = "KNOWN 0.29999999999999999 0.5 tok-v5 " + std::to_string(now + 60000);
  if (report != expected) { std::cerr << "FAIL deferred_report " << report << '\n'; ++failures; }
  else std::cout << "REPORT " << report << '\n';
  auto reject = [&](const char *id, pail_example::Step step, const pail::v1::SignedToken *e) {
    auto r = pail_example::read_limits(step, e, keys);
    auto *u = std::get_if<pail_example::Unknown>(&r);
    if (!u || u->reason.empty()) { std::cerr << "FAIL " << id << '\n'; ++failures; }
    else std::cout << "UNKNOWN " << id << ' ' << u->reason << '\n';
  };
  reject("absent", current, nullptr);
  reject("incomplete-context", {"robot-1", "", "s1"}, &envelope);
  reject("robot", {"robot-2", "plan-v5", "s1"}, &envelope);
  reject("plan", {"robot-1", "other", "s1"}, &envelope);
  reject("step", {"robot-1", "plan-v5", "s2"}, &envelope);
  auto bad = envelope; (*bad.mutable_signature())[0] ^= 1; reject("signature", current, &bad);
  bad = envelope; bad.clear_action_token_bytes(); reject("summary-only", current, &bad);
  auto changed = t; changed.set_not_after_unix_ms(now-1); bad = sign(changed); reject("expired", current, &bad);
  changed = t; changed.set_schema_version(4); bad = sign(changed); reject("legacy", current, &bad);
  changed = t; changed.mutable_constraints()->mutable_guardrails()->DeleteSubrange(0,1);
  bad = sign(changed); reject("missing-angular", current, &bad);
  return failures ? 1 : 0;
}
