// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// G61 (0.2.8): reuse of a signature check on the command path.
//
// A permit is checked in full the first time; while the same bytes, signature and key id arrive under
// the same keyring, only the validity window is checked again. What this battery fixes:
//   TA-2  the reused answer equals the full check for every token kind and time (differential);
//   TA-3  the same token is reused;
//   TA-4  a token that differs in its bytes, its signature or its key id is checked in full;
//   TA-5  a keyring that was applied makes every earlier answer void (a key revoked since is refused);
//   TA-6  a failed check is never kept;
//   TA-7  the switch is off by default and then nothing is counted.
// Expected values: the full check (StrictVerifyActiveTokenViewAt) is the reference — it is not the
// code under change; the counters and the revocation reason come from the design of the reuse store
// and C-B16.
//
// The seam to the product is test/g61_door.hpp.

#include <sodium.h>

#include <cstdio>
#include <string>
#include <vector>

#include "g61_door.hpp"
#include "h02_door.hpp"
#include "pail.pb.h"

namespace {

int g_failures = 0;

void Row(const std::string &name, bool ok, const std::string &detail) {
  std::printf("%s %s%s%s\n", ok ? "PASS" : "FAIL", name.c_str(), detail.empty() ? "" : " — ", detail.c_str());
  if (!ok) ++g_failures;
}

constexpr const char *kRobot = "robot-1";
constexpr const char *kKey = "g61-issuer-1";
constexpr const char *kKeyRevoked = "g61-issuer-old";
constexpr int64_t kSkew = 500;
constexpr int64_t kNB = 1790000000000LL;  // not_before of the timed tokens
constexpr int64_t kNA = kNB + 60000;       // not_after

struct Signer {
  unsigned char pk[crypto_sign_PUBLICKEYBYTES];
  unsigned char sk[crypto_sign_SECRETKEYBYTES];
  Signer() { crypto_sign_keypair(pk, sk); }
  std::vector<unsigned char> pub() const { return std::vector<unsigned char>(pk, pk + sizeof pk); }
};

pail::v1::ActionToken V4() {
  pail::v1::ActionToken t;
  t.set_token_id("tok-g61");
  t.set_chain_id("chain-g61");
  t.set_sequence_index(1);
  t.set_robot_id(kRobot);
  t.set_plan_id("plan-g61");
  t.set_step_id("s1");
  t.set_issued_at_unix_ms(kNB);
  t.set_not_before_unix_ms(kNB);
  t.set_not_after_unix_ms(kNA);
  t.set_action_type(static_cast<pail::v1::ActionType>(pail_pep_gate::kClassMove));
  t.set_schema_version(4);
  t.mutable_constraints()->set_max_linear_speed_mps(0.5);
  t.mutable_constraints()->set_max_angular_speed_rps(1.0);
  t.mutable_constraints()->set_max_duration_sec(20.0);
  t.set_subgraph_snapshot_hash(std::string(32, '\x5a'));
  return t;
}

pail::v1::ActionToken V5() {
  pail::v1::ActionToken t = V4();
  t.set_action_type(pail::v1::ACTION_MOVE);
  t.set_schema_version(5);
  t.set_skill("twist");
  t.set_slot("main");
  auto *c = t.mutable_constraints();
  auto add = [&](const char *n, double v) { auto *g = c->add_guardrails(); g->set_name(n); g->set_max(v); };
  add("sls.angular_rps", 1.0);
  add("sls.linear_mps", 0.5);
  add("step.max_duration_s", 20.0);
  return t;
}

pail_pep_gate::ActiveTokenView View(const pail::v1::ActionToken &t, const Signer &s, const char *key_id) {
  const std::string bytes = t.SerializeAsString();
  unsigned char sig[crypto_sign_BYTES];
  crypto_sign_detached(sig, nullptr, reinterpret_cast<const unsigned char *>(bytes.data()), bytes.size(), s.sk);
  pail_pep_gate::ActiveTokenView v;
  v.ok = true;
  v.status = "OK";
  v.chain_id = t.chain_id();
  v.token_id = t.token_id();
  v.action_token_bytes = bytes;
  v.signature_bytes.assign(reinterpret_cast<const char *>(sig), sizeof sig);
  v.key_id_bytes = key_id;
  return v;
}

struct Kind {
  std::string name;
  pail_pep_gate::ActiveTokenView view;
};

std::string Show(const g61::Verify &v) { return std::string(v.ok ? "ok" : "refused") + "/" + v.reason; }

}  // namespace

int main() {
  if (sodium_init() < 0) {
    std::fprintf(stderr, "sodium_init failed\n");
    return 2;
  }
  const Signer good, revoked, stranger;
  pail_pep_gate::Keyring kr;
  kr.pubkeys[kKey] = good.pub();
  kr.revoked[kKeyRevoked] = revoked.pub();

  // ---- TA-2: the reused answer equals the full check (ten token kinds x eleven times) ----
  std::vector<Kind> kinds;
  kinds.push_back({"v4", View(V4(), good, kKey)});
  kinds.push_back({"v5", View(V5(), good, kKey)});
  {
    auto v = View(V4(), good, kKey);
    v.action_token_bytes[3] ^= 0x01;
    kinds.push_back({"bytes_flipped", v});
  }
  {
    auto v = View(V4(), good, kKey);
    v.signature_bytes[0] ^= 0x01;
    kinds.push_back({"signature_flipped", v});
  }
  kinds.push_back({"revoked_key", View(V4(), revoked, kKeyRevoked)});
  kinds.push_back({"unknown_key", View(V4(), stranger, "g61-nobody")});
  {
    auto t = V4();
    t.set_robot_id("robot-9");
    kinds.push_back({"robot_mismatch", View(t, good, kKey)});
  }
  {
    auto t = V4();
    t.set_not_after_unix_ms(0);
    kinds.push_back({"zero_not_after", View(t, good, kKey)});
  }
  {
    auto t = V4();
    t.set_not_before_unix_ms(kNA);
    t.set_not_after_unix_ms(kNB);
    kinds.push_back({"window_inverted", View(t, good, kKey)});
  }
  {
    auto t = V4();
    t.set_schema_version(1);
    kinds.push_back({"schema_v1", View(t, good, kKey)});
  }
  const std::vector<int64_t> times = {kNB - kSkew - 1, kNB - kSkew, kNB,         kNB + 30000,
                                      kNA,             kNA + kSkew, kNA + kSkew + 1,
                                      kNB - 86400000,  kNB - 1000,  kNA + 1000,  kNA + 86400000};
  const int64_t t_mid = kNB + 30000;
  for (const auto &k : kinds) {
    bool all_equal = true;
    std::string first_diff;
    for (int64_t t : times) {
      std::string err;
      auto s = g61::MakeSession(kRobot, kr, PAIL_G61_POLICY_FIXTURE, /*verify_cache=*/true, &err);
      if (!s) {
        all_equal = false;
        first_diff = "session: " + err;
        break;
      }
      (void)g61::SessionVerifyAt(*s, k.view, t_mid);  // fills the store when the token passes at t_mid
      const g61::Verify reused = g61::SessionVerifyAt(*s, k.view, t);
      const g61::Verify full = g61::FullVerifyAt(k.view, kRobot, kr, kSkew, t);
      const bool eq = reused.ok == full.ok && reused.reason == full.reason && g61::InfoEq(reused.info, full.info);
      if (!eq && all_equal) {
        all_equal = false;
        first_diff = "t=" + std::to_string(t - kNB) + "ms after not_before: reused " + Show(reused) + ", full " +
                     Show(full);
      }
    }
    // PAIL-CASE: G61VerifyCacheEqualsFull
    Row("G61VerifyCacheEqualsFull_" + k.name, all_equal, first_diff);
  }

  // The differential above is only meaningful if the reference itself discriminates by time: a full
  // check that ignored now_ms would make every pair equal for the wrong reason.
  {
    const g61::Verify before = g61::FullVerifyAt(kinds[0].view, kRobot, kr, kSkew, kNB - kSkew - 1);
    const g61::Verify during = g61::FullVerifyAt(kinds[0].view, kRobot, kr, kSkew, t_mid);
    const g61::Verify after = g61::FullVerifyAt(kinds[0].view, kRobot, kr, kSkew, kNA + kSkew + 1);
    // PAIL-CASE: G61ReferenceIsTimed
    Row("G61ReferenceIsTimed",
        !before.ok && before.reason == "ERR_NOT_YET_VALID" && during.ok && !after.ok && after.reason == "ERR_EXPIRED",
        Show(before) + " " + Show(during) + " " + Show(after));
  }

  // ---- TA-3: the same token is reused ----
  {
    std::string err;
    auto s = g61::MakeSession(kRobot, kr, PAIL_G61_POLICY_FIXTURE, true, &err);
    const auto a = g61::SessionVerifyAt(*s, kinds[1].view, t_mid);
    const auto b = g61::SessionVerifyAt(*s, kinds[1].view, t_mid + 10);
    const auto c = g61::SessionVerifyAt(*s, kinds[1].view, t_mid + 20);
    const auto n = g61::CountersOf(*s);
    // PAIL-CASE: G61SameTokenReused
    Row("G61SameTokenReused",
        a.ok && b.ok && c.ok && n.misses == 1 && n.hits == 2 && g61::InfoEq(a.info, c.info),
        Show(a) + " hits=" + std::to_string(n.hits) + " misses=" + std::to_string(n.misses));
  }

  // ---- TA-4: any difference is checked in full ----
  {
    std::string err;
    auto s = g61::MakeSession(kRobot, kr, PAIL_G61_POLICY_FIXTURE, true, &err);
    const auto base = g61::SessionVerifyAt(*s, kinds[0].view, t_mid);
    auto other_t = V4();
    other_t.set_sequence_index(2);
    const auto other = g61::SessionVerifyAt(*s, View(other_t, good, kKey), t_mid);
    const auto n1 = g61::CountersOf(*s);
    auto sig_only = kinds[0].view;
    sig_only.signature_bytes[5] ^= 0x01;
    const auto sig = g61::SessionVerifyAt(*s, sig_only, t_mid);
    const auto n2 = g61::CountersOf(*s);
    auto kid_only = kinds[0].view;
    kid_only.key_id_bytes = "g61-nobody";
    const auto kid = g61::SessionVerifyAt(*s, kid_only, t_mid);
    const auto n3 = g61::CountersOf(*s);
    // PAIL-CASE: G61OtherTokenCheckedInFull
    Row("G61OtherTokenCheckedInFull", base.ok && other.ok && n1.misses == 2 && n1.hits == 0,
        Show(other) + " misses=" + std::to_string(n1.misses));
    // PAIL-CASE: G61SignatureOnlyChangeCheckedInFull
    Row("G61SignatureOnlyChangeCheckedInFull", !sig.ok && sig.reason == "ERR_TAMPERED" && n2.misses == 3,
        Show(sig) + " misses=" + std::to_string(n2.misses));
    // PAIL-CASE: G61KeyIdOnlyChangeCheckedInFull
    Row("G61KeyIdOnlyChangeCheckedInFull", !kid.ok && kid.reason == "ERR_UNKNOWN_KEY_ID" && n3.misses == 4,
        Show(kid) + " misses=" + std::to_string(n3.misses));
  }

  // ---- TA-4 (added after mutation V4): the change comes right after the same bytes passed ----
  {
    std::string err;
    auto s = g61::MakeSession(kRobot, kr, PAIL_G61_POLICY_FIXTURE, true, &err);
    const auto base = g61::SessionVerifyAt(*s, kinds[0].view, t_mid);
    auto sig_only = kinds[0].view;
    sig_only.signature_bytes[5] ^= 0x01;
    const auto sig = g61::SessionVerifyAt(*s, sig_only, t_mid);
    const auto n = g61::CountersOf(*s);
    // PAIL-CASE: G61SignatureChangeAfterSameBytesCheckedInFull
    Row("G61SignatureChangeAfterSameBytesCheckedInFull",
        base.ok && !sig.ok && sig.reason == "ERR_TAMPERED" && n.misses == 2 && n.hits == 0,
        Show(sig) + " hits=" + std::to_string(n.hits) + " misses=" + std::to_string(n.misses));
    auto s2 = g61::MakeSession(kRobot, kr, PAIL_G61_POLICY_FIXTURE, true, &err);
    (void)g61::SessionVerifyAt(*s2, kinds[0].view, t_mid);
    auto kid_only = kinds[0].view;
    kid_only.key_id_bytes = "g61-nobody";
    const auto kid = g61::SessionVerifyAt(*s2, kid_only, t_mid);
    const auto n2 = g61::CountersOf(*s2);
    // PAIL-CASE: G61KeyIdChangeAfterSameBytesCheckedInFull
    Row("G61KeyIdChangeAfterSameBytesCheckedInFull",
        !kid.ok && kid.reason == "ERR_UNKNOWN_KEY_ID" && n2.misses == 2 && n2.hits == 0,
        Show(kid) + " hits=" + std::to_string(n2.hits) + " misses=" + std::to_string(n2.misses));
  }

  // ---- TA-5: an applied keyring voids every earlier answer ----
  {
    h02::Trust t;
    t.env("dev");
    t.place(t.B1(3600));
    std::string mode, reason;
    pail_pep_gate::Keyring loaded = pail_pep_gate::LoadTrustedKeyring(t.dir + "/keyring.json", &mode, &reason);
    std::string err;
    auto s = g61::MakeSession(h02::kRobot, loaded, PAIL_G61_POLICY_FIXTURE, true, &err);
    const int64_t now = pail_pep_gate::WallNowMs();
    const auto r = h02::mint(t.k1, h02::kK1, "tok-g61-trust", "chain-g61-trust", now);
    pail_pep_gate::ActiveTokenView v;
    v.ok = true;
    v.status = "OK";
    v.action_token_bytes = r.token().action_token_bytes();
    v.signature_bytes = r.token().signature();
    v.key_id_bytes = r.token().key_id();
    const auto first = s ? g61::SessionVerifyAt(*s, v, now) : g61::Verify{};
    const auto gen0 = s ? g61::CountersOf(*s) : g61::Counters{};
    t.place(t.B2x(3600));  // k1 moved to revoked_keys, k2 active
    const pail_pep_gate::TrustApplyResult applied = s ? s->PollTrust() : pail_pep_gate::TrustApplyResult{};
    const auto after = s ? g61::SessionVerifyAt(*s, v, now + 10) : g61::Verify{};
    const auto gen1 = s ? g61::CountersOf(*s) : g61::Counters{};
    // PAIL-CASE: G61KeyringApplyVoidsReuse
    Row("G61KeyringApplyVoidsReuse",
        s && first.ok && applied.outcome == pail_pep_gate::TrustApply::Applied &&
            gen1.keyring_gen == gen0.keyring_gen + 1 && gen1.misses == gen0.misses + 1 && !after.ok &&
            after.reason == "ERR_REVOKED_KEY_ID",
        std::string(s ? "" : "no session: " + err + " ") + "first " + Show(first) + ", after " + Show(after) +
            " gen " + std::to_string(gen0.keyring_gen) + "->" + std::to_string(gen1.keyring_gen));
  }

  // ---- TA-6: a failed check is never kept ----
  {
    std::string err;
    auto s = g61::MakeSession(kRobot, kr, PAIL_G61_POLICY_FIXTURE, true, &err);
    const auto expired = g61::SessionVerifyAt(*s, kinds[0].view, kNA + kSkew + 1);
    const auto valid = g61::SessionVerifyAt(*s, kinds[0].view, t_mid);
    const auto n1 = g61::CountersOf(*s);
    // PAIL-CASE: G61ExpiredNotKept
    Row("G61ExpiredNotKept", !expired.ok && valid.ok && n1.misses == 2 && n1.hits == 0,
        Show(expired) + " then " + Show(valid) + " misses=" + std::to_string(n1.misses));
    auto s2 = g61::MakeSession(kRobot, kr, PAIL_G61_POLICY_FIXTURE, true, &err);
    const auto x1 = g61::SessionVerifyAt(*s2, kinds[3].view, t_mid);
    const auto x2 = g61::SessionVerifyAt(*s2, kinds[3].view, t_mid);
    const auto n2 = g61::CountersOf(*s2);
    // PAIL-CASE: G61TamperedNotKept
    Row("G61TamperedNotKept", !x1.ok && !x2.ok && n2.misses == 2 && n2.hits == 0,
        Show(x2) + " misses=" + std::to_string(n2.misses));
  }

  // ---- TA-7: off by default, and then nothing is counted ----
  {
    std::string err;
    auto s = g61::MakeSession(kRobot, kr, PAIL_G61_POLICY_FIXTURE, /*verify_cache=*/false, &err);
    const auto a = g61::SessionVerifyAt(*s, kinds[0].view, t_mid);
    const auto b = g61::SessionVerifyAt(*s, kinds[0].view, t_mid);
    const auto n = g61::CountersOf(*s);
    const auto full = g61::FullVerifyAt(kinds[0].view, kRobot, kr, kSkew, t_mid);
    // PAIL-CASE: G61CacheOffByDefault
    Row("G61CacheOffByDefault",
        a.ok && b.ok && a.ok == full.ok && n.hits == 0 && n.misses == 0 && !g61::DefaultCacheOn(),
        Show(a) + " hits=" + std::to_string(n.hits) + " misses=" + std::to_string(n.misses));
  }

  std::printf("%s: %d failure(s)\n", g_failures ? "FAIL" : "PASS", g_failures);
  return g_failures ? 1 : 0;
}
