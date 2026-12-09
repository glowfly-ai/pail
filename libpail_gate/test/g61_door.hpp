// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// G61: the one seam between test_g61_verify_cache and the product (0.2.8).
//
// Before the feature exists every function here compiles against the current library and returns
// a fixed marker, so the battery builds and fails on its assertions — not on a missing symbol.
// After it exists only the bodies below change; the battery itself is locked. Each change to this
// file is recorded with the reason in the change record of the work.
#pragma once

#include <cstdint>
#include <memory>
#include <string>

#include "pail_gate/gate_session.hpp"
#include "pail_gate/policy_load.hpp"
#include "pail_gate/strict_verify.hpp"
#include "pail_gate/token_provider.hpp"

namespace g61 {

using namespace pail_pep_gate;

struct Verify {
  bool ok{false};
  std::string reason;
  VerifiedTokenInfo info;
};

struct Counters {
  uint64_t hits{0};
  uint64_t misses{0};
  uint64_t keyring_gen{0};
};

// The full check at an explicit time: the reference the reuse path is compared with.
inline Verify FullVerifyAt(const ActiveTokenView &tv, const std::string &robot, const Keyring &kr, int64_t skew_ms,
                           int64_t now_ms) {
  Verify v;
  v.ok = StrictVerifyActiveTokenViewAt(tv, robot, kr, skew_ms, now_ms, &v.info, &v.reason);
  return v;
}

// A session as the ROS gate builds one, with the reuse switch as given.
inline std::unique_ptr<GateSession> MakeSession(const std::string &robot, const Keyring &kr, const char *policy_path,
                                                bool verify_cache, std::string *err) {
  SessionPolicy pol;
  if (!LoadSessionPolicy(policy_path, &pol, err)) return nullptr;
  SessionConfig cfg;
  cfg.robot_id = robot;
  cfg.permit_grace_n = 3;
  cfg.clock_skew_ms = 500;
  cfg.verify_cache = verify_cache;
  return std::unique_ptr<GateSession>(new GateSession(cfg, pol, kr));
}

// The command-path check of that session at an explicit time.
inline Verify SessionVerifyAt(GateSession &s, const ActiveTokenView &tv, int64_t now_ms) {
  Verify v;
  v.ok = s.VerifyForCommandAt(tv, now_ms, &v.info, &v.reason);
  return v;
}

inline Counters CountersOf(const GateSession &s) {
  const VerifyCacheStats st = s.verify_cache_stats();
  return Counters{st.hits, st.misses, st.keyring_gen};
}

// The reuse switch of a default-constructed SessionConfig.
inline bool DefaultCacheOn() { return SessionConfig{}.verify_cache; }

// Every field of the verified view, including the ones added by G61.
inline bool InfoEq(const VerifiedTokenInfo &a, const VerifiedTokenInfo &b) {
  if (a.guardrails.size() != b.guardrails.size()) return false;
  for (size_t i = 0; i < a.guardrails.size(); ++i) {
    const auto &x = a.guardrails[i], &y = b.guardrails[i];
    if (x.name != y.name || x.max != y.max || x.min != y.min || x.has_max != y.has_max || x.has_min != y.has_min)
      return false;
  }
  return a.target_object_id == b.target_object_id && a.action_type == b.action_type &&
         a.schema_version == b.schema_version && a.max_linear_speed_mps == b.max_linear_speed_mps &&
         a.max_angular_speed_rps == b.max_angular_speed_rps && a.max_duration_sec == b.max_duration_sec &&
         a.skill == b.skill && a.slot == b.slot && a.not_after_unix_ms == b.not_after_unix_ms &&
         a.not_before_unix_ms == b.not_before_unix_ms && a.subgraph_snapshot_hash == b.subgraph_snapshot_hash &&
         a.token_id == b.token_id && a.chain_id == b.chain_id && a.sequence_index == b.sequence_index &&
         a.consumption_key == b.consumption_key;
}

}  // namespace g61
