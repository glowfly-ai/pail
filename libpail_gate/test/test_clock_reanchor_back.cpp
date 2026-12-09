// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
// 0.2.8 list row 59, independent review M4 (deputy decision A, 2026-12-06): a re-anchor that moves the wall clock BACK
// is taken only up to clock_reanchor_max_back_ms (default 10000 ms, about 4.9 times the largest guest clock swing
// measured, 2.03 s). A larger backward move is not re-anchored and blocks until restart, with the reason in the
// detail; a forward move is not capped. B1..B4 as the decision lists them.
// Harness copied from test_step_clock_injection.cpp. Linux process-local clock interposition. Neither the host nor another process
// is adjusted. The real shared library, verifier and C ABI see the same clocks.
#include <sys/syscall.h>
#include <unistd.h>
#include <time.h>
#include <sodium.h>
#include <cerrno>
#include <cstdio>
#include <fstream>
#include <algorithm>
#include <limits>
#include "pail.pb.h"
#include "token_service.pb.h"
#include "pail_gate_abi.pb.h"
#include "pail_gate/gate_session.hpp"
#include "pail_gate/pail_gate.h"
using namespace pail_pep_gate;
namespace abi = pail::gate::abi::v1;
namespace {
bool inject = false, boot_fail = false;
int64_t wall = 1750000000000LL, mono = 1000000, boot = 1000000;
int failures = 0;
void check(const char *name, bool ok) {
  std::printf("%s %s\n", ok ? "PASS" : "FAIL", name);
  if (!ok) ++failures;
}
void reset() { wall = 1750000000000LL; mono = boot = 1000000; boot_fail = false; inject = true; }
void advance(int ms) { wall += ms; mono += ms; boot += ms; }
}
extern "C" int clock_gettime(clockid_t id, timespec *ts) noexcept {
  if (!inject || (id != CLOCK_REALTIME && id != CLOCK_MONOTONIC && id != CLOCK_BOOTTIME))
    return static_cast<int>(syscall(SYS_clock_gettime, id, ts));
  if (id == CLOCK_BOOTTIME && boot_fail) { errno = EIO; return -1; }
  const int64_t n = id == CLOCK_REALTIME ? wall : id == CLOCK_MONOTONIC ? mono : boot;
  ts->tv_sec = n / 1000; ts->tv_nsec = n % 1000 * 1000000;
  return 0;
}
namespace {
struct Key {
  unsigned char pk[crypto_sign_PUBLICKEYBYTES], sk[crypto_sign_SECRETKEYBYTES];
  Key() { crypto_sign_keypair(pk, sk); }
  Keyring keyring() const { Keyring k; k.pubkeys["clock-key"] = {pk, pk + sizeof pk}; return k; }
  std::string json() const {
    char b[128]; sodium_bin2base64(b,sizeof b,pk,sizeof pk,sodium_base64_VARIANT_ORIGINAL);
    return std::string("{\"keys\":[{\"key_id\":\"clock-key\",\"ed25519_public_key_base64\":\"") + b + "\"}]}";
  }
  pail::token::v1::GetActiveTokenResponse token(double duration=1., int ttl=60000, const char *chain="chain", const char *tok="tok") const {
    pail::v1::ActionToken t;
    t.set_token_id(tok); t.set_chain_id(chain); t.set_plan_id("plan");
    t.set_robot_id("robot-1"); t.set_sequence_index(1); t.set_step_id("s1");
    t.set_schema_version(4); t.set_action_type(static_cast<pail::v1::ActionType>(1));
    t.set_issued_at_unix_ms(wall); t.set_not_before_unix_ms(wall-1000); t.set_not_after_unix_ms(wall+ttl);
    t.set_subgraph_snapshot_hash(std::string(32,'w'));
    auto *c=t.mutable_constraints(); c->set_max_linear_speed_mps(.5); c->set_max_angular_speed_rps(1.);
    c->set_max_duration_sec(duration);
    const std::string bytes=t.SerializeAsString(); unsigned char sig[crypto_sign_BYTES];
    crypto_sign_detached(sig,nullptr,reinterpret_cast<const unsigned char*>(bytes.data()),bytes.size(),sk);
    pail::token::v1::GetActiveTokenResponse r;
    r.set_status(pail::token::v1::OK); r.set_chain_id(chain); r.set_expected_sequence_index(1);
    r.set_current_subgraph_hash(t.subgraph_snapshot_hash());
    auto *st=r.mutable_token(); st->set_action_token_bytes(bytes); st->set_key_id("clock-key");
    st->set_signature(std::string(reinterpret_cast<char*>(sig),sizeof sig));
    return r;
  }
};
SessionConfig config(int64_t quiet=30000) { SessionConfig c; c.robot_id="robot-1"; c.clock_reanchor_quiet_ms=quiet; return c; }
SessionPolicy policy() { SessionPolicy p; p.human_safety_enabled=false; return p; }
ActiveTokenView view(const pail::token::v1::GetActiveTokenResponse &r) {
  ActiveTokenView v; v.ok=true; v.status="OK"; v.token_id="tok"; v.chain_id="chain";
  v.expected_sequence_index=1; v.current_subgraph_hash=r.current_subgraph_hash();
  v.action_token_bytes=r.token().action_token_bytes(); v.signature_bytes=r.token().signature();
  v.key_id_bytes=r.token().key_id(); v.signed_token_bytes=r.token().SerializeAsString(); return v;
}
struct Rig {
  Key k; GateSession s;
  Rig(double duration=1., int ttl=60000, int64_t quiet=30000) : s(config(quiet),policy(),k.keyring()) { s.SetTokenView(view(k.token(duration,ttl))); }
  // a fresh token from the issuer (a new token id, issued now on the injected wall clock)
  void fresh(const char *tok) { auto r=k.token(10.,60000,"chain",tok); auto v=view(r); v.token_id=tok; s.SetTokenView(v); }
  SessionOutcome cmd(int64_t at=0) { CommandRequest c; c.linear_norm=.1; c.requested_class=kClassMove; return s.OnCommand(c,at); }
  void start() { check("signed_permit_control",cmd().decision.forward); }
  void offline() { ActiveTokenView v; v.status="UNREACHABLE"; s.SetTokenView(v); }
};
bool blocked(const SessionOutcome &o,const char *reason="ERR_CONSTRAINT") {
  return o.decision.state=="BLOCK" && o.decision.reason==reason && !o.decision.forward && !o.permit_active;
}
bool drift(const SessionOutcome &o) { return blocked(o,"ERR_CLOCK_DRIFT"); }
// advance both clocks in steps, asking the gate on each step (a running gate rechecks at its own rate)
void wait_asking(Rig &r, int ms, int step=1000) { for (int t=0; t<ms; t+=step) { advance(std::min(step, ms-t)); r.s.OnRecheck(); } }
}
int main() {
  if (sodium_init()<0) return 2;
  reset(); check("clock_interposition_active", WallNowMs()==wall && ElapsedNowMs()==boot);
  // B1: back by (cap - 1 s): re-anchored, a fresh token is permitted
  reset(); {
    Rig r(10.); r.start(); wall-=9000; r.cmd();
    wait_asking(r,31000); r.fresh("tok2");
    auto o=r.cmd();
    check("B1_back_9s_is_reanchored", o.decision.forward && o.decision.state=="PERMIT");
  }
  // B2: back by (cap + 1 s): not re-anchored, refused with the reason, still refused a minute later
  reset(); {
    Rig r(10.); r.start(); wall-=11000; r.cmd();
    wait_asking(r,31000); r.fresh("tok2");
    auto o=r.cmd();
    check("B2_back_11s_is_not_reanchored", drift(o) && o.decision.detail.find("reanchor_back_limit")!=std::string::npos);
    wait_asking(r,60000); r.fresh("tok3");
    check("B2_back_11s_stays_refused", drift(r.cmd()));
  }
  // B3: forward by 10 minutes: re-anchored (no cap forward)
  reset(); {
    Rig r(10.); r.start(); wall+=600000; r.cmd();
    wait_asking(r,31000); r.fresh("tok2");
    check("B3_forward_10min_is_reanchored", r.cmd().decision.forward);
  }
  // B4: a token that expired unused does not come back after a large backward move. Issued with a 5 s life at t0, it
  // expires; the clock then moves back 37 s, so 30 s later the wall clock reads t0+2 s, inside the token's life.
  reset(); {
    Rig r(10.); r.start();
    auto t=r.k.token(10.,5000,"chain","tokX"); auto v=view(t); v.token_id="tokX";
    wait_asking(r,8000);
    r.s.SetTokenView(v);
    wall-=37000; r.cmd();
    wait_asking(r,31000);
    r.s.SetTokenView(v);
    auto o=r.cmd();
    check("B4_expired_token_not_revived_by_a_large_backward_move", !o.decision.forward && !r.s.permit_active());
  }
  std::printf("%d failure(s)\n", failures);
  return failures ? 1 : 0;
}
