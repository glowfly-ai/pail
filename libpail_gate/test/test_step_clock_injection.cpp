// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
// Linux process-local clock interposition. Neither the host nor another process
// is adjusted. The real shared library, verifier and C ABI see the same clocks.
#include <sys/syscall.h>
#include <unistd.h>
#include <time.h>
#include <sodium.h>
#include <cerrno>
#include <cstdio>
#include <fstream>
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
SessionConfig config() { SessionConfig c; c.robot_id="robot-1"; return c; }
SessionPolicy policy() { SessionPolicy p; p.human_safety_enabled=false; return p; }
ActiveTokenView view(const pail::token::v1::GetActiveTokenResponse &r) {
  ActiveTokenView v; v.ok=true; v.status="OK"; v.token_id="tok"; v.chain_id="chain";
  v.expected_sequence_index=1; v.current_subgraph_hash=r.current_subgraph_hash();
  v.action_token_bytes=r.token().action_token_bytes(); v.signature_bytes=r.token().signature();
  v.key_id_bytes=r.token().key_id(); v.signed_token_bytes=r.token().SerializeAsString(); return v;
}
struct Rig {
  Key k; GateSession s{config(),policy(),k.keyring()};
  Rig(double duration=1., int ttl=60000) { s.SetTokenView(view(k.token(duration,ttl))); }
  SessionOutcome cmd(int64_t at=0) { CommandRequest c; c.linear_norm=.1; c.requested_class=kClassMove; return s.OnCommand(c,at); }
  void start() { check("signed_permit_control",cmd().decision.forward); }
  void offline() { ActiveTokenView v; v.status="UNREACHABLE"; s.SetTokenView(v); }
};
bool blocked(const SessionOutcome &o,const char *reason="ERR_CONSTRAINT") {
  return o.decision.state=="BLOCK" && o.decision.reason==reason && !o.decision.forward && !o.permit_active;
}
}
int main() {
  if (sodium_init()<0) return 2;
  reset(); check("clock_interposition_active", WallNowMs()==wall && ElapsedNowMs()==boot);
  {
    Rig r; r.start(); advance(700); wall+=400;
    check("forward_jump_no_early_command_refusal",r.cmd().decision.forward);
    check("forward_jump_no_early_timer",!r.s.OnStepTimer().fired);
    advance(300); check("forward_jump_exact_elapsed_timer",r.s.OnStepTimer().fired);
  }
  reset(); {
    Rig r; r.start(); const auto deadline=r.s.step_deadline_elapsed_ms();
    advance(600); wall-=400;
    check("rewind_inside_budget_permits",r.cmd().decision.forward);
    check("repeat_does_not_reset_budget",r.s.step_deadline_elapsed_ms()==deadline);
    advance(400);
    auto o=r.cmd(); check("rewind_command_at_boundary_blocks",blocked(o));
    check("detail_identifies_elapsed_clock",o.decision.detail.find("clock=elapsed")!=std::string::npos && o.decision.detail.find("overrun_ms=0")!=std::string::npos);
    check("rewind_timer_consumes",r.s.OnStepTimer().fired);
    check("timer_exactly_once",!r.s.OnStepTimer().fired && r.s.consumed_size()==1);
    check("replay_after_wall_rewind_refused",blocked(r.cmd(),"ERR_TOKEN_CONSUMED"));
  }
  reset(); {
    Rig r; r.start(); r.offline(); advance(999); wall-=400;
    check("offline_command_before_boundary_permits",r.cmd().decision.forward);
    advance(1); check("offline_command_at_boundary_blocks",blocked(r.cmd()));
  }
  reset(); {
    Rig r; r.start(); r.offline(); advance(1000); wall-=400;
    check("offline_recheck_never_extends_budget",blocked(r.s.OnRecheck()));
  }
  reset(); {
    Rig r; r.start(); advance(1000); wall-=400;
    check("reachable_recheck_checks_budget",blocked(r.s.OnRecheck()));
  }
  reset(); {
    Rig r(10.,100); r.start(); advance(601);
    check("absolute_expiry_still_blocks_recheck",blocked(r.s.OnRecheck(),"ERR_EXPIRED"));
    check("absolute_expiry_still_blocks_command",blocked(r.cmd(),"ERR_EXPIRED"));
  }
  // ---- a duration step and the expiry of its token (real signed token, injected clocks) ----
  reset(); {
    // The token (100 ms) expires long before the step's 1 s duration ends. In the gate node and in
    // the ABI tick the step timer runs before the recheck: the timer ends the step without a
    // completion and leaves the permit to the recheck, which reports the expiry once.
    Rig r(1.,100); r.start(); advance(601);
    const auto t=r.s.OnStepTimer();
    check("expired_step_timer_is_silent_and_keeps_permit_for_recheck",!t.fired && t.decision.state.empty() && !t.decision.report && !t.decision.step_complete && !t.step_active && t.permit_active);
    const auto o=r.s.OnRecheck();
    check("expiry_recheck_after_timer_reports_held_token",blocked(o,"ERR_EXPIRED") && o.decision.report && !o.decision.step_complete && o.decision.detail=="expiry:held_permit_recheck" && o.report_chain_id=="chain" && o.report_token_id=="tok");
    const auto again=r.s.OnRecheck();
    check("expiry_reported_once",again.decision.state.empty() && !again.decision.report);
    advance(500);  // past the step's own duration
    const auto late=r.s.OnStepTimer();
    check("expired_step_never_completes_at_its_duration",!late.fired && !late.decision.report && !late.decision.step_complete);
  }
  reset(); {
    // A step that ended is not permitted again in this session. The wall clock steps back inside the
    // allowance, the same token verifies again, and the answer is "consumed": no permit, no forward,
    // no fresh duration window.
    Rig r(1.,100); r.start(); advance(601);
    r.s.OnStepTimer(); r.s.OnRecheck();
    check("expired_step_key_is_consumed",r.s.consumed_size()==1);
    wall-=400;  // not_after + 101 ms: inside not_after + skew again
    const auto o=r.cmd();
    check("wall_rewind_after_expiry_does_not_reopen_the_step",blocked(o,"ERR_TOKEN_CONSUMED") && !o.step_active && !r.s.step_active());
  }
  // ---- the record of a stop that a recheck decides (real signed token) ----
  reset(); {
    // The issuer answers that it serves no token (the answer carries no ids). The report names the
    // permit that was held, with the cause; the next recheck holds nothing and says nothing.
    Rig r(10.,60000); r.start(); advance(100);
    ActiveTokenView none; none.status="NO_TOKEN"; r.s.SetTokenView(none);
    const auto o=r.s.OnRecheck();
    check("stop_record_no_token_names_the_held_permit",blocked(o,"ERR_NO_TOKEN") && o.decision.report && o.stop_record && !o.decision.fatal && o.decision.detail=="stop:issuer_answered_no_token" && o.report_chain_id=="chain" && o.report_token_id=="tok");
    const auto again=r.s.OnRecheck();
    check("stop_record_reported_once",again.decision.state.empty() && !again.decision.report);
  }
  reset(); {
    // The issuer now serves another plan's token. The stop is about the old permit, not the new token.
    Rig r(10.,60000); r.start(); advance(100);
    ActiveTokenView other; other.ok=true; other.status="OK"; other.chain_id="chain-next"; other.token_id="tok-next"; r.s.SetTokenView(other);
    const auto o=r.s.OnRecheck();
    check("stop_record_token_replaced_names_the_old_permit",blocked(o,"ERR_NO_TOKEN") && o.decision.report && o.decision.detail=="stop:token_replaced" && o.report_chain_id=="chain" && o.report_token_id=="tok");
  }
  reset(); {
    // A command sees the missing token before the recheck does: its refusal is the stop record (held ids,
    // cause). The recheck then holds nothing; the next refusals are ordinary ones with no ids and no marker.
    Rig r(10.,60000); r.start(); advance(100);
    ActiveTokenView none; none.status="NO_TOKEN"; r.s.SetTokenView(none);
    const auto o=r.cmd();
    check("stop_record_command_first_names_the_held_permit",blocked(o,"ERR_NO_TOKEN") && o.decision.report && o.stop_record && o.decision.detail=="stop:issuer_answered_no_token" && o.report_chain_id=="chain" && o.report_token_id=="tok");
    const auto rc=r.s.OnRecheck();
    const auto next=r.cmd();
    check("stop_record_command_first_is_the_only_one",rc.decision.state.empty() && !rc.decision.report && blocked(next,"ERR_NO_TOKEN") && next.decision.report && !next.stop_record && next.decision.detail.empty() && next.report_token_id.empty());
  }
  reset(); {
    // PAIL-CASE: command_under_the_next_plan_is_not_a_stop
    // A command arrives when the issuer already serves the next plan's token. Nothing stops: the gate goes
    // on under the new permit, so there is no stop record for the old one. The end of the old plan is the
    // issuer's own record (CHAIN_SUPERSEDED, written when it accepted the new plan).
    Rig r(10.,60000); r.start(); advance(100);
    ActiveTokenView v=view(r.k.token(10.,60000,"chain-next","tok-next")); v.chain_id="chain-next"; v.token_id="tok-next"; r.s.SetTokenView(v);
    const auto o=r.cmd();
    std::printf("INFO next_plan_command state=%s reason=%s report=%d stop_record=%d detail=%s ids=%s/%s forward=%d\n",o.decision.state.c_str(),o.decision.reason.c_str(),o.decision.report,o.stop_record,o.decision.detail.c_str(),o.report_chain_id.c_str(),o.report_token_id.c_str(),o.decision.forward);
    check("command_under_the_next_plan_is_not_a_stop",o.decision.forward && o.decision.state=="PERMIT" && o.permit_active && !o.stop_record && o.decision.detail.rfind("stop:",0)!=0);
    const auto rc=r.s.OnRecheck();
    check("recheck_after_the_next_plan_took_over_is_silent",rc.decision.state.empty() && !rc.decision.report && !rc.stop_record);
  }
  reset(); {
    // The wall clock jumps by 2 s while commands arrive: the command sees the fault before the step timer
    // and the recheck do. Its refusal is the stop record; what follows repeats the refusal unreported.
    Rig r(10.,60000); r.start(); advance(100); wall+=2000;
    const auto o=r.cmd();
    check("stop_record_clock_jump_found_by_a_command",blocked(o,"ERR_CLOCK_DRIFT") && o.decision.report && o.stop_record && o.report_chain_id=="chain" && o.report_token_id=="tok");
    const auto next=r.cmd(); const auto timer=r.s.OnStepTimer(); const auto rc=r.s.OnRecheck();
    check("stop_record_clock_jump_reported_once",blocked(next,"ERR_CLOCK_DRIFT") && !next.decision.report && !next.stop_record && !timer.decision.report && !rc.decision.report);
  }
  reset(); {
    // The link is down and the permit is held under grace; the step's duration runs out and the next command
    // is refused. That refusal ends the permit and is its stop record.
    Rig r; r.start(); r.offline(); advance(1000);
    const auto o=r.cmd();
    check("stop_record_grace_refusal_ends_the_held_permit",blocked(o) && o.decision.report && o.stop_record && o.report_chain_id=="chain" && o.report_token_id=="tok");
    const auto next=r.cmd();
    check("stop_record_grace_refusal_reported_once",!next.stop_record && !next.decision.forward);
  }
  reset(); {
    // Both paths decided on inputs taken while the permit was still held (a caller that prepares first and
    // applies later). Whichever is applied first is the stop record; the other one does not name the stop again.
    for (int order=0; order<2; ++order) {
      Rig r(10.,60000); r.start(); advance(100);
      ActiveTokenView none; none.status="NO_TOKEN"; r.s.SetTokenView(none);
      CommandRequest c; c.linear_norm=.1; c.requested_class=kClassMove;
      const auto in_cmd=r.s.PrepareInputs(GatePath::Command,&c);
      const auto in_rc=r.s.PrepareInputs(GatePath::Recheck,nullptr);
      const auto d_cmd=decide(in_cmd); const auto d_rc=decide(in_rc);
      const auto first=order==0 ? r.s.ApplyDecision(d_cmd,in_cmd) : r.s.ApplyDecision(d_rc,in_rc);
      const auto second=order==0 ? r.s.ApplyDecision(d_rc,in_rc) : r.s.ApplyDecision(d_cmd,in_cmd);
      const bool one=first.stop_record && first.decision.report && first.report_token_id=="tok" && !second.stop_record && second.report_token_id.empty() &&
                     (order==0 ? !second.decision.report : (second.decision.report && second.decision.detail.empty()));
      check(order==0 ? "stop_record_once_when_command_is_applied_first" : "stop_record_once_when_recheck_is_applied_first",one);
    }
  }
  reset(); {
    // A fatal stop latches the chain of the permit that was held, also when the answer's envelope
    // names another chain: the report and the latch speak about the held permit.
    Rig r(10.,60000); r.start(); advance(100);
    const auto honest=view(r.k.token(10.,60000));
    ActiveTokenView lying=honest; lying.chain_id="chain-other"; lying.current_subgraph_hash=std::string(32,'x'); r.s.SetTokenView(lying);
    const auto o=r.s.OnRecheck();
    check("stop_record_world_changed_names_the_held_chain",blocked(o,"ERR_WORLD_CHANGED") && o.decision.report && o.decision.fatal && o.report_chain_id=="chain" && o.report_token_id=="tok");
    check("fatal_latch_holds_the_held_chain",r.s.fatal_latched("chain","") && !r.s.fatal_latched("chain-other",""));
  }
  reset(); {
    // A clock fault found by the step timer stops the held permit: that one outcome is reported with
    // the held ids; the same fault on the next timer call is published again but not reported again.
    Rig r(10.,60000); r.start(); wall+=501;
    const auto o=r.s.OnStepTimer();
    check("stop_record_clock_fault_from_step_timer",blocked(o,"ERR_CLOCK_DRIFT") && o.decision.report && o.stop_record && !o.fired && !o.decision.step_complete && o.report_chain_id=="chain" && o.report_token_id=="tok");
    const auto again=r.s.OnStepTimer();
    check("stop_record_clock_fault_reported_once",again.decision.state=="BLOCK" && again.decision.reason=="ERR_CLOCK_DRIFT" && !again.decision.report);
  }
  reset(); {
    // A token with no duration: reaching its not_after is not a completion (wall = not_after here).
    Rig r(0.,1000); r.start(); advance(700); wall+=300;
    const auto at=r.s.OnStepTimer();
    check("zero_duration_step_is_not_completed_by_the_timer",!at.fired && !at.decision.report && !at.decision.step_complete && at.step_active);
    advance(501);  // not_after + skew + 1
    const auto gone=r.s.OnStepTimer();
    check("zero_duration_step_ends_at_expiry_without_completion",!gone.fired && !gone.decision.report && !gone.step_active && r.s.consumed_size()==1);
    check("zero_duration_expiry_is_reported_by_the_recheck",blocked(r.s.OnRecheck(),"ERR_EXPIRED"));
  }
  reset(); {
    Rig r; r.start(); wall+=501;
    check("large_jump_still_blocks",blocked(r.cmd(),"ERR_CLOCK_DRIFT"));
    auto o=r.s.OnStepTimer(); check("drift_timer_never_claims_completion",blocked(o,"ERR_CLOCK_DRIFT") && !o.fired && !o.decision.step_complete);
    check("timer_drift_has_numeric_cause",o.decision.detail.find("drift_ms=501")!=std::string::npos && o.decision.detail.find("cause=wall_drift")!=std::string::npos && o.decision.detail.find("path=step_timer")!=std::string::npos);
    wall-=501;check("wall_return_does_not_latch_elapsed_fault",r.cmd().decision.forward);
    check("wall_return_does_not_reset_budget",r.s.step_deadline_elapsed_ms()==1001000);
  }
  reset(); {
    Rig r; r.start(); boot_fail=true;
    auto o=r.s.OnStepTimer(); check("clock_read_failure_stops_without_completion",blocked(o,"ERR_CLOCK_DRIFT") && !o.fired);
    check("timer_read_fault_is_named",o.decision.detail.find("cause=elapsed_unavailable")!=std::string::npos);
    boot_fail=false; check("clock_fault_latched",blocked(r.cmd(),"ERR_CLOCK_DRIFT"));
  }
  reset(); {
    Rig r; r.start(); boot-=1;
    check("elapsed_clock_reversal_refused",blocked(r.cmd(),"ERR_CLOCK_DRIFT"));
    check("timer_reversal_is_named",r.s.OnStepTimer().decision.detail.find("cause=elapsed_reversed")!=std::string::npos);
    boot+=2; check("elapsed_reversal_cannot_reset_budget",blocked(r.cmd(),"ERR_CLOCK_DRIFT"));
  }
  reset(); {
    Rig r(.2); r.start(); boot+=250; wall+=250; // suspend: MONOTONIC does NOT advance
    check("suspend_time_consumes_budget",r.s.OnStepTimer().fired);
  }
  for (double bad : {-1., std::numeric_limits<double>::infinity(), std::numeric_limits<double>::quiet_NaN(), 1e100, .0001}) {
    reset(); Rig r(bad); check("invalid_or_unrepresentable_duration_refused",blocked(r.cmd()));
  }
  reset(); {
    Rig r; r.start(); advance(50); auto o=r.cmd(); check("normal_progress_permits",o.decision.forward);
    GateSession fresh(config(),policy(),r.k.keyring());
    check("new_session_restores_no_active_permit",!fresh.permit_active() && !fresh.step_active());
    check("new_session_without_view_refuses",blocked(fresh.OnCommand(CommandRequest{}),"ERR_NO_TOKEN"));
  }
  reset(); {
    Rig r; wall+=500; r.start(); advance(1000); wall-=1000;
    check("opposite_allowed_drift_extremes_do_not_extend",blocked(r.cmd()));
  }
  reset(); {
    Rig r; r.start(); CommandRequest cmd; cmd.linear_norm=.1; cmd.requested_class=kClassMove;
    auto in=r.s.PrepareInputs(GatePath::Command,&cmd);
    in.elapsed_now_ms=-1;
    check("unknown_elapsed_in_core_refuses",decide(in).reason=="ERR_CLOCK_DRIFT");
    in=r.s.PrepareInputs(GatePath::Command,&cmd); in.step_deadline_elapsed_ms=-1;
    check("unknown_elapsed_deadline_refuses",decide(in).reason=="ERR_CLOCK_DRIFT");
    in=r.s.PrepareInputs(GatePath::Command,&cmd); in.clock_drift_ms=std::numeric_limits<int64_t>::min();
    check("int64_min_drift_refuses_without_abs_overflow",decide(in).reason=="ERR_CLOCK_DRIFT");
    int64_t deadline=0;
    check("duration_addition_overflow_refused",!DurationDeadlineMs(std::numeric_limits<int64_t>::max()-5,1.,&deadline));
    check("duration_fraction_never_rounded_up",DurationDeadlineMs(1000,.0019,&deadline) && deadline==1001);
  }
  // Same process-local jump through the public C ABI, with real signature bytes.
  reset(); {
    setenv("PAIL_KEYRING_MODE", "unsigned-dev", 1);
    Key k; char path[]="/tmp/pail-clock-key-XXXXXX"; int fd=mkstemp(path);
    if(fd<0) return 2;
    close(fd); std::ofstream(path)<<k.json();
    abi::Config c; c.set_robot_id("robot-1"); c.set_policy_path(PAIL_CLOCK_POLICY); c.set_keyring_path(path);
    c.set_clock_skew_ms(500); c.set_permit_grace_n(3);
    char *err=nullptr; auto bytes=c.SerializeAsString();
    pail_gate_t *h=pail_gate_new(reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size(),&err);
    pail_gate_free_buf(err); unlink(path); check("abi_created",h!=nullptr);
    if(!h) return 1;
    abi::TokenInput u; u.set_reachable(true); *u.mutable_response()=k.token();
    bytes=u.SerializeAsString(); check("abi_signed_token_pushed",pail_gate_set_token(h,reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size())==0);
    abi::SafetyInput so; so.set_level("OK"); so.set_observed_ms(wall); bytes=so.SerializeAsString();
    uint8_t *out=nullptr; size_t out_len=0; pail_gate_observe_safety(h,reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size(),&out,&out_len); pail_gate_free_buf(out);
    abi::CommandInput cmd; cmd.set_linear_norm(.1); cmd.set_requested_class(kClassMove);
    auto command=[&]() { auto b=cmd.SerializeAsString(); uint8_t *out_command=nullptr; size_t command_len=0;
      int rc=pail_gate_command(h,reinterpret_cast<const uint8_t*>(b.data()),b.size(),&out_command,&command_len); abi::Outcome r;
      bool parsed=rc==0 && r.ParseFromArray(out_command,static_cast<int>(command_len)); pail_gate_free_buf(out_command); check("abi_command_parsed",parsed); std::printf("ABI verdict %s/%s %s\n",r.state().c_str(),r.reason().c_str(),r.detail().c_str()); return r; };
    check("abi_permit_control",command().forward());
    advance(1000); wall-=400;
    auto o=command(); check("abi_rewind_duration_refused",o.state()=="BLOCK" && o.reason()=="ERR_CONSTRAINT" && !o.forward());
    abi::TickInput tick; bytes=tick.SerializeAsString();
    check("abi_tick_call",pail_gate_tick(h,reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size(),&out,&out_len)==0);
    abi::TickOutcome to; bool parsed=to.ParseFromArray(out,static_cast<int>(out_len)); pail_gate_free_buf(out);
    check("abi_timer_consumes_same_deadline",parsed && to.step().fired() && to.step().step_complete() && !to.step().permit_active());
    pail_gate_free(h);
    // Ordinary idle completion must not create a spurious constraint refusal:
    // no command crosses the boundary; both paths share one adapter tick.
    reset();
    char path2[]="/tmp/pail-clock-key-XXXXXX"; fd=mkstemp(path2);
    if(fd<0) return 2;
    close(fd); std::ofstream(path2)<<k.json(); c.set_keyring_path(path2);
    bytes=c.SerializeAsString(); err=nullptr;
    h=pail_gate_new(reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size(),&err);
    pail_gate_free_buf(err); unlink(path2); if(!h) return 2;
    *u.mutable_response()=k.token(); bytes=u.SerializeAsString();
    pail_gate_set_token(h,reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size());
    so.set_observed_ms(wall); bytes=so.SerializeAsString();
    pail_gate_observe_safety(h,reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size(),&out,&out_len); pail_gate_free_buf(out);
    check("abi_idle_completion_permit_control",command().forward()); advance(1000);
    bytes=tick.SerializeAsString();
    pail_gate_tick(h,reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size(),&out,&out_len);
    parsed=to.ParseFromArray(out,static_cast<int>(out_len)); pail_gate_free_buf(out);
    check("abi_idle_completion_no_spurious_refusal",parsed && to.recheck().state().empty() && to.step().fired() && to.step().step_complete());
    pail_gate_free(h);
    // 0.2.6 (ADAPTER_CONTRACT section 2, "tick before a command"): the order an adapter keeps, and what happens when it
    // does not. A command that reaches the gate after the step's duration has elapsed and BEFORE the adapter's next
    // tick is answered as a step-duration refusal and marked for report, although that next tick completes the very
    // same step in the ordinary way. An adapter that ticks first gets the completion, and the command after it is
    // no duration refusal. (pail_gate_tick services the step timer before the recheck; pail_gate_command does not.)
    reset();
    char path5[]="/tmp/pail-clock-key-XXXXXX"; fd=mkstemp(path5);
    if(fd<0) return 2;
    close(fd); std::ofstream(path5)<<k.json(); c.set_keyring_path(path5);
    bytes=c.SerializeAsString(); err=nullptr;
    h=pail_gate_new(reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size(),&err);
    pail_gate_free_buf(err); unlink(path5); if(!h) return 2;
    *u.mutable_response()=k.token(); bytes=u.SerializeAsString();
    pail_gate_set_token(h,reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size());
    so.set_observed_ms(wall); bytes=so.SerializeAsString();
    pail_gate_observe_safety(h,reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size(),&out,&out_len); pail_gate_free_buf(out);
    check("abi_order_permit_control",command().forward()); advance(1000);
    { auto late=command();
      check("abi_command_before_tick_past_deadline_is_a_reported_duration_refusal",late.state()=="BLOCK" && late.reason()=="ERR_CONSTRAINT" &&
            late.report() && !late.forward() && late.detail().rfind("step.max_duration_s",0)==0); }
    bytes=tick.SerializeAsString();
    pail_gate_tick(h,reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size(),&out,&out_len);
    parsed=to.ParseFromArray(out,static_cast<int>(out_len)); pail_gate_free_buf(out);
    check("abi_the_refused_step_then_completes_on_the_tick",parsed && to.step().fired() && to.step().step_complete());
    pail_gate_free(h);
    reset();
    char path6[]="/tmp/pail-clock-key-XXXXXX"; fd=mkstemp(path6);
    if(fd<0) return 2;
    close(fd); std::ofstream(path6)<<k.json(); c.set_keyring_path(path6);
    bytes=c.SerializeAsString(); err=nullptr;
    h=pail_gate_new(reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size(),&err);
    pail_gate_free_buf(err); unlink(path6); if(!h) return 2;
    *u.mutable_response()=k.token(); bytes=u.SerializeAsString();
    pail_gate_set_token(h,reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size());
    so.set_observed_ms(wall); bytes=so.SerializeAsString();
    pail_gate_observe_safety(h,reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size(),&out,&out_len); pail_gate_free_buf(out);
    check("abi_order_permit_control_2",command().forward()); advance(1000);
    bytes=tick.SerializeAsString();
    pail_gate_tick(h,reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size(),&out,&out_len);
    parsed=to.ParseFromArray(out,static_cast<int>(out_len)); pail_gate_free_buf(out);
    { auto after=command();
      check("abi_tick_before_command_completes_first",parsed && to.step().fired() && to.step().step_complete() && to.recheck().state().empty() &&
            after.reason()!="ERR_CONSTRAINT" && after.detail().rfind("step.max_duration_s",0)!=0 && !after.forward()); }
    pail_gate_free(h);
    // 0.2.6 (ADAPTER_CONTRACT section 2, "tick before a command"): pail_gate_tick also runs the recheck, and a recheck
    // that finds the issuer unanswered counts once per CALL towards permit_grace_n (3 here), whatever time has passed.
    // An adapter that ticks at the rate of its commands while its lookup is unanswered uses the grace up in
    // permit_grace_n calls instead of permit_grace_n lookups. Control: on an answered lookup any number of ticks at
    // one instant says nothing and the permit stays.
    reset();
    char path7[]="/tmp/pail-clock-key-XXXXXX"; fd=mkstemp(path7);
    if(fd<0) return 2;
    close(fd); std::ofstream(path7)<<k.json(); c.set_keyring_path(path7);
    bytes=c.SerializeAsString(); err=nullptr;
    h=pail_gate_new(reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size(),&err);
    pail_gate_free_buf(err); unlink(path7); if(!h) return 2;
    *u.mutable_response()=k.token(); bytes=u.SerializeAsString();
    pail_gate_set_token(h,reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size());
    so.set_observed_ms(wall); bytes=so.SerializeAsString();
    pail_gate_observe_safety(h,reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size(),&out,&out_len); pail_gate_free_buf(out);
    check("abi_grace_permit_control",command().forward());
    { bool quiet=true; bytes=tick.SerializeAsString();
      for(int i=0;i<10;i++) {
        pail_gate_tick(h,reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size(),&out,&out_len);
        parsed=to.ParseFromArray(out,static_cast<int>(out_len)); pail_gate_free_buf(out);
        quiet=quiet && parsed && to.recheck().state().empty() && !to.step().fired();
      }
      check("abi_ticks_on_an_answered_lookup_say_nothing_however_many",quiet && command().forward()); }
    { abi::TokenInput unanswered; unanswered.set_reachable(false); bytes=unanswered.SerializeAsString();
      pail_gate_set_token(h,reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size());
      std::string seen; bytes=tick.SerializeAsString();
      for(int i=0;i<3;i++) {
        pail_gate_tick(h,reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size(),&out,&out_len);
        parsed=to.ParseFromArray(out,static_cast<int>(out_len)); pail_gate_free_buf(out);
        seen+=(parsed && to.recheck().state().empty()) ? "held" : to.recheck().reason(); seen+=";";
      }
      check("abi_ticks_on_an_unanswered_lookup_use_the_grace_up_per_call",seen=="held;held;ERR_ISSUER_UNREACHABLE;" && !command().forward()); }
    pail_gate_free(h);
    // The expiry of a duration step's token through one adapter tick: the step part is silent, the
    // recheck part carries the report the adapter must send; the next tick carries nothing.
    reset();
    char path3[]="/tmp/pail-clock-key-XXXXXX"; fd=mkstemp(path3);
    if(fd<0) return 2;
    close(fd); std::ofstream(path3)<<k.json(); c.set_keyring_path(path3);
    bytes=c.SerializeAsString(); err=nullptr;
    h=pail_gate_new(reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size(),&err);
    pail_gate_free_buf(err); unlink(path3); if(!h) return 2;
    *u.mutable_response()=k.token(1.,100); bytes=u.SerializeAsString();
    pail_gate_set_token(h,reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size());
    so.set_observed_ms(wall); bytes=so.SerializeAsString();
    pail_gate_observe_safety(h,reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size(),&out,&out_len); pail_gate_free_buf(out);
    check("abi_expiry_permit_control",command().forward()); advance(601);
    bytes=tick.SerializeAsString();
    pail_gate_tick(h,reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size(),&out,&out_len);
    abi::TickOutcome first; parsed=first.ParseFromArray(out,static_cast<int>(out_len)); pail_gate_free_buf(out);
    pail_gate_tick(h,reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size(),&out,&out_len);
    abi::TickOutcome second; const bool parsed2=second.ParseFromArray(out,static_cast<int>(out_len)); pail_gate_free_buf(out);
    {
      // The stop record through the ABI: the same held ids and marker on the tick's recheck outcome.
      reset();
      char path4[]="/tmp/pail-clock-key-XXXXXX"; fd=mkstemp(path4);
      if(fd<0) return 2;
      close(fd); std::ofstream(path4)<<k.json(); c.set_keyring_path(path4);
      auto b4=c.SerializeAsString(); char *err4=nullptr;
      pail_gate_t *h4=pail_gate_new(reinterpret_cast<const uint8_t*>(b4.data()),b4.size(),&err4);
      pail_gate_free_buf(err4); unlink(path4); if(!h4) return 2;
      abi::TokenInput u4; u4.set_reachable(true); *u4.mutable_response()=k.token(10.,60000); b4=u4.SerializeAsString();
      pail_gate_set_token(h4,reinterpret_cast<const uint8_t*>(b4.data()),b4.size());
      abi::SafetyInput so4; so4.set_level("OK"); so4.set_observed_ms(wall); b4=so4.SerializeAsString();
      uint8_t *o4=nullptr; size_t n4=0;
      pail_gate_observe_safety(h4,reinterpret_cast<const uint8_t*>(b4.data()),b4.size(),&o4,&n4); pail_gate_free_buf(o4);
      b4=cmd.SerializeAsString(); pail_gate_command(h4,reinterpret_cast<const uint8_t*>(b4.data()),b4.size(),&o4,&n4);
      abi::Outcome permit; const bool pc=permit.ParseFromArray(o4,static_cast<int>(n4)); pail_gate_free_buf(o4);
      advance(100);
      abi::TokenInput gone; gone.set_reachable(true); gone.mutable_response()->set_status(pail::token::v1::NO_TOKEN); b4=gone.SerializeAsString();
      pail_gate_set_token(h4,reinterpret_cast<const uint8_t*>(b4.data()),b4.size());
      b4=tick.SerializeAsString();
      pail_gate_tick(h4,reinterpret_cast<const uint8_t*>(b4.data()),b4.size(),&o4,&n4);
      abi::TickOutcome t1; const bool p1=t1.ParseFromArray(o4,static_cast<int>(n4)); pail_gate_free_buf(o4);
      pail_gate_tick(h4,reinterpret_cast<const uint8_t*>(b4.data()),b4.size(),&o4,&n4);
      abi::TickOutcome t2; const bool p2=t2.ParseFromArray(o4,static_cast<int>(n4)); pail_gate_free_buf(o4);
      check("abi_stop_record_no_token_tick",pc && permit.forward() && p1 && p2 && t1.recheck().state()=="BLOCK" && t1.recheck().reason()=="ERR_NO_TOKEN" && t1.recheck().report() &&
            t1.recheck().detail()=="stop:issuer_answered_no_token" && t1.recheck().report_chain_id()=="chain" && t1.recheck().report_token_id()=="tok" &&
            t2.recheck().state().empty() && !t2.recheck().report());
      pail_gate_free(h4);
    }
    check("abi_expired_step_tick_reports_once",parsed && parsed2 && !first.step().fired() && !first.step().step_complete() && !first.step().report() &&
          first.recheck().state()=="BLOCK" && first.recheck().reason()=="ERR_EXPIRED" && first.recheck().report() && !first.recheck().step_complete() &&
          first.recheck().detail()=="expiry:held_permit_recheck" && first.recheck().report_chain_id()=="chain" && first.recheck().report_token_id()=="tok" &&
          second.recheck().state().empty() && !second.recheck().report() && !second.step().fired());
    pail_gate_free(h);
  }
  inject=false;
  std::printf("step_clock_injection failures=%d\n",failures);
  return failures ? 1 : 0;
}
