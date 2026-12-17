// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// Public fixtures (libpail_gate/test/fixtures/dual): legacy.pb is a token signed by test-key-1 (ed.raw).
#include "pail_gate/gate_session.hpp"
#include "pail.pb.h"
#include <sodium.h>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <iterator>
#include <string>
using namespace pail_pep_gate;
static std::string rd(const std::string &p) { std::ifstream f(p, std::ios::binary); return {std::istreambuf_iterator<char>(f), {}}; }
static std::string b64(const std::string &s) {
  std::string o(sodium_base64_ENCODED_LEN(s.size(), sodium_base64_VARIANT_ORIGINAL), '\0');
  sodium_bin2base64(o.data(), o.size(), (const unsigned char *)s.data(), s.size(), sodium_base64_VARIANT_ORIGINAL); o.pop_back(); return o; }
int main(int, char **argv) {
  char tmp[] = "/tmp/q9-XXXXXX"; if (!mkdtemp(tmp) || sodium_init() < 0) return 2;
  const std::string fx = argv[1], dir = tmp, bundle = dir + "/bundle";
  unsigned char pk[32], sk[64]; crypto_sign_keypair(pk, sk);
  std::ofstream(dir + "/root") << b64({(char *)pk, 32});
  auto now = std::time(nullptr);
  std::string payload = "{\"bundle_version\":1,\"issued_at_unix\":" + std::to_string(now) + ",\"expires_at_unix\":" + std::to_string(now + 3600) +
    ",\"keys\":[{\"key_id\":\"test-key-1\",\"role\":\"issuer\",\"ed25519_public_key_base64\":\"" + b64(rd(fx + "/ed.raw")) + "\"}]}";
  auto place = [&]() {
  unsigned char sig[64]; crypto_sign_detached(sig, nullptr, (const unsigned char *)payload.data(), payload.size(), sk);
  std::ofstream(bundle) << "{\"schema_version\":1,\"root_key_id\":\"root-1\",\"payload_b64\":\"" << b64(payload) << "\",\"root_sig_b64\":\"" << b64({(char *)sig, 64}) << "\"}";
  }; place();
  setenv("PAIL_PROFILE", "dev", 1); setenv("PAIL_KEYRING_MODE", "bundle", 1);
  setenv("PAIL_KEYRING_STATE", (dir + "/state").c_str(), 1);
  pail::v1::SignedToken t; t.ParseFromString(rd(fx + "/legacy.pb"));
  ActiveTokenView v; v.key_id_bytes = t.key_id(); v.signature_bytes = t.signature(); v.action_token_bytes = t.action_token_bytes();
  int failures = 0;
  SessionConfig cfg{}; cfg.robot_id = "robot-1";
  auto check = [&](GateSession &session, ActiveTokenView view, std::string expected) {
    std::string why;
    bool ok = session.VerifyForCommandAt(view, 1797048564967LL, nullptr, &why);
    bool pass = ok == (expected == "OK") && why == expected;
    failures += !pass;
    std::printf("%s expected=%s actual=%s ok=%d\n", pass ? "PASS" : "FAIL", expected.c_str(), why.c_str(), ok);
  };
  auto load = [&](std::string expected) {
    std::string mode, reason;
    auto k = LoadTrustedKeyring(dir + "/legacy", &mode, &reason);
    std::printf("load=%s keys=%zu\n", reason.c_str(), k.pubkeys.size());
    if (reason != expected || k.pubkeys.size() != (expected.empty() ? 1u : 0u)) ++failures;
    return k;
  };
  auto refused = [&](const char *cause) {
    GateSession s(cfg, {}, load(cause));
    for (int i = 0; i < 2; ++i) check(s, v, "ERR_TRUST_UNAVAILABLE");
  };
  setenv("PAIL_ROOT_PUBKEY_FILE", (dir + "/root").c_str(), 1);
  setenv("PAIL_KEYRING_BUNDLE", bundle.c_str(), 1);
  unsetenv("PAIL_DUAL_TRUST_FILE");
  auto valid = load("");
  GateSession live(cfg, {}, valid);
  check(live, v, "OK");
  auto unknown = v; unknown.key_id_bytes = "not-registered";
  check(live, unknown, "ERR_UNKNOWN_KEY_ID");
  setenv("PAIL_DUAL_TRUST_FILE", (dir + "/bad").c_str(), 1);
  refused("ERR_DUAL_CONFIG");
  unsetenv("PAIL_DUAL_TRUST_FILE");
  unsetenv("PAIL_ROOT_PUBKEY_FILE");
  refused("ERR_ROOT_PUBKEY");
  setenv("PAIL_ROOT_PUBKEY_FILE", (dir + "/root").c_str(), 1);
  setenv("PAIL_KEYRING_BUNDLE", (dir + "/missing").c_str(), 1);
  refused("ERR_BUNDLE_READ");
  setenv("PAIL_KEYRING_BUNDLE", bundle.c_str(), 1);
  setenv("PAIL_KEYRING_MODE", "bad", 1);
  refused("ERR_KEYRING_MODE");
  auto failed = LoadTrustedKeyring(dir + "/legacy", nullptr, nullptr);
  setenv("PAIL_KEYRING_MODE", "bundle", 1);
  // Supply a previously accepted source explicitly; failed loads must not install one.
  if (!failed.source.bundle_path.empty()) ++failures;
  failed.source = valid.source;
  GateSession recovering(cfg, {}, failed);
  check(recovering, v, "ERR_TRUST_UNAVAILABLE");
  payload.replace(payload.find(":1,"), 3, ":2,");
  place();
  if (recovering.PollTrust().outcome != TrustApply::Applied) ++failures;
  check(recovering, v, "OK");
  check(recovering, unknown, "ERR_UNKNOWN_KEY_ID");
  payload.replace(payload.find(":2,"), 3, ":3,");
  payload.replace(payload.find("issuer"), 6, "audit");
  place();
  GateSession empty(cfg, {}, load("ERR_KEYRING_EMPTY"));
  check(empty, v, "ERR_UNKNOWN_KEY_ID");
  std::printf("failures=%d\n", failures);
  return failures != 0;
}
