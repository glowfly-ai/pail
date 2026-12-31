// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
// The real recheck callback of the gate node: a stop of the held permit leaves the node as one stop
// report (ReportStop: held ids, cause, decision time) through the stop-report worker — not as a
// synchronous report on the executor thread — and an expired step is not reported complete.
// Grant injection is the existing decision/state seam, not a signature test.
#define PAIL_PEP_GATE_UNDER_TEST 1
#include "../src/pep_gate_node.cpp"
#include "tb7_policy_fixture.hpp"
#include <atomic>
#include <mutex>
#include <thread>
struct WiringProvider : pail_pep_gate::ITokenProvider {
  std::string status="NO_TOKEN";
  std::atomic<int> sync_blocks{0}, completions{0};
  std::mutex mu; struct Stop{std::string chain,token,reason,detail,id;int64_t decided;}; std::vector<Stop> stops;
  pail_pep_gate::ActiveTokenView GetActiveToken(const std::string &) override {
    pail_pep_gate::ActiveTokenView v; v.ok=false; v.status=status; return v;
  }
  bool ReportDecision(const std::string&,const std::string&,const std::string&,const std::string &decision,
      const std::string&,bool done,bool,const std::string&) override {
    if(done) completions.fetch_add(1); else if(decision!="PERMIT") sync_blocks.fetch_add(1);
    return true;
  }
  bool ReportStop(const std::string&,const std::string &chain,const std::string &token,const std::string &reason,
      const std::string &detail,const std::string &id,int64_t decided) override {
    std::lock_guard<std::mutex> lock(mu); stops.push_back({chain,token,reason,detail,id,decided}); return true;
  }
  std::string Attest(const std::string&,const std::string&,const std::string&,const std::string&) override {return "OK";}
  size_t n(){std::lock_guard<std::mutex> lock(mu);return stops.size();}
};
struct Preview12Probe {
  static WiringProvider *fresh(PepGateNode &node, double duration, int64_t ttl_ms) {
    using namespace pail_pep_gate;
    SessionConfig c;SessionPolicy p;p.human_safety_enabled=false;
    node.stop_worker_.reset();  // bound to the provider it was built with
    node.step_worker_.reset();  // 0.2.7: so is the step report worker
    node.session_=std::make_unique<GateSession>(c,p,Keyring{});
    auto provider=std::make_unique<WiringProvider>();auto *observed=provider.get();
    node.token_provider_=std::move(provider);
    node.stop_worker_=std::make_unique<StopReportWorker>(*node.token_provider_,StopReportWorker::Hooks{});
    node.step_worker_=std::make_unique<StepReportWorker>(*node.token_provider_,StepReportWorker::Hooks{});
    auto in=node.session_->PrepareInputs(GatePath::Command,nullptr,WallNowMs());
    in.verify_ok=true;in.token_info.chain_id="wiring-chain";in.token_info.token_id="wiring-token";
    in.token_info.consumption_key="wiring-key";in.token_info.max_duration_sec=duration;
    in.token_info.not_after_unix_ms=WallNowMs()+ttl_ms;in.token_info.subgraph_snapshot_hash=std::string(32,'a');
    GateDecision d;d.state="PERMIT";d.reason="OK";d.enter_permit=true;d.begin_step=true;
    node.session_->ApplyDecision(d,in);
    return observed;
  }
  static bool settle(WiringProvider *p, size_t want) {
    for(int i=0;i<200 && p->n()<want;++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    std::this_thread::sleep_for(std::chrono::milliseconds(30));  // nothing more may arrive
    return p->n()==want;
  }
  static bool run(PepGateNode &node) {
    bool all=true;
    {
      // The issuer answers that it serves no token while a permit is held.
      const int64_t before=pail_pep_gate::WallNowMs();
      auto *p=fresh(node,10.0,60000);
      node.on_permit_recheck();
      node.on_permit_recheck();  // holds nothing now: no second report
      bool ok=settle(p,1) && p->sync_blocks==0 && p->completions==0 && !node.session_->permit_active();
      if(ok){const auto &s=p->stops[0]; ok=s.chain=="wiring-chain" && s.token=="wiring-token" && s.reason=="ERR_NO_TOKEN" &&
              s.detail=="stop:issuer_answered_no_token" && !s.id.empty() && s.decided>=before && s.decided<=pail_pep_gate::WallNowMs();}
      std::printf("%s recheck stop leaves as one stop report with the held ids; stops=%zu sync_blocks=%d\n",ok?"PASS":"FAIL",p->n(),p->sync_blocks.load());
      all=all&&ok;
    }
    {
      // A duration step whose token has expired: no completion, one expiry stop report.
      auto *p=fresh(node,10.0,-1000);  // not_after one second in the past: beyond the 500 ms skew
      node.on_permit_recheck();
      bool ok=settle(p,1) && p->completions==0 && p->sync_blocks==0 && !node.session_->step_active();
      if(ok){const auto &s=p->stops[0]; ok=s.reason=="ERR_EXPIRED" && s.detail=="expiry:held_permit_recheck" && s.token=="wiring-token";}
      std::printf("%s expired step: no completion, one expiry stop report; stops=%zu completions=%d\n",ok?"PASS":"FAIL",p->n(),p->completions.load());
      all=all&&ok;
    }
    {
      // The same stop decided by a command (commands arrive while the plan is cancelled): one stop report
      // through the worker with the held ids; the refusals after it are ordinary synchronous reports.
      // 0.2.11 (GT-R1): a command is judged only when somebody subscribes the gate's output, so this case has a
      // listener; without one the stop below would carry ERR_OUTPUT_UNHEARD and no lookup would be made.
      auto listener=std::make_shared<rclcpp::Node>("wiring_listener");
      auto safe_sub=listener->create_subscription<geometry_msgs::msg::Twist>("/safe_cmd_vel",rclcpp::QoS(10),[](geometry_msgs::msg::Twist::SharedPtr){});
      for(int i=0;i<1000 && safe_sub->get_publisher_count()<1;++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
      auto *p=fresh(node,10.0,60000);
      auto msg=std::make_shared<geometry_msgs::msg::Twist>(); msg->linear.x=0.05;
      node.on_cmd_vel(msg);
      node.on_permit_recheck();
      node.on_cmd_vel(msg);
      bool ok=settle(p,1) && p->sync_blocks==1 && !node.session_->permit_active();
      if(ok){const auto &s=p->stops[0]; ok=s.chain=="wiring-chain" && s.token=="wiring-token" && s.reason=="ERR_NO_TOKEN" && s.detail=="stop:issuer_answered_no_token";}
      std::printf("%s command-path stop leaves as one stop report; stops=%zu sync_blocks=%d\n",ok?"PASS":"FAIL",p->n(),p->sync_blocks.load());
      all=all&&ok;
    }
    return all;
  }
};
int main() {
  unsetenv("PAIL_CORE_COMM_CONTRACT");
  setenv("PAIL_PROFILE", "dev", 1);
  setenv("PAIL_SEAL_DEADLINE_MS", "50", 1);
  setenv("PAIL_GRPC_TLS", "off", 1);
  setenv("PAIL_GRPC_INSECURE_ACK", "i-accept-plaintext", 1);
  const char *args[]={"test_stop_report_wiring","--ros-args","-p","token_provider_mode:=notoken","-p",kTb7PolicyFileArg};
  rclcpp::init(sizeof(args)/sizeof(args[0]),args);
  bool ok=false;{PepGateNode node;ok=Preview12Probe::run(node);}
  rclcpp::shutdown();return ok?0:1;
}
