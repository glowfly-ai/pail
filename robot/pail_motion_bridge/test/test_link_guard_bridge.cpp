// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
// 0.2.11 (start-up and link robustness test LLD v1: T-LG-B1..B4). The bridge leaves to be started again when nobody subscribes its
// output /drive_cmd_vel (the robot's driver): with SROS 2 a handshake that did not finish is never tried again by the
// middleware. 90 s after its start while the link was never there in this boot, 45 s once it was, at most three times,
// never while it forwards, never when the count cannot be stored. Its link to the gate is the gate's to watch (LG-R7):
// two programs leaving for the same missing link would double the trouble.
// The link is real (a subscription made and removed in this process); time is handed in; expected seconds come from
// the rule (pail_deploy_guard/link_guard.hpp), not from a run.
#define PAIL_MOTION_BRIDGE_UNDER_TEST 1
#include "../src/motion_bridge_node.cpp"
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <string>
#include <thread>
struct BridgeClockTestPeer {
  static void permit(MotionBridgeNode &n, uint32_t seq) {
    auto p=std::make_shared<pail_msgs::msg::Permit>(); p->permit_seq=seq; n.on_permit(p);
  }
  static void watch(MotionBridgeNode &n) { n.on_watchdog(); }
  static bool active(MotionBridgeNode &n) { return n.forwarding_; }
  static size_t drivers(MotionBridgeNode &n) { return n.drive_pub_->get_subscription_count(); }
  static std::string field(MotionBridgeNode &n, const char *k) { auto f=n.status_snapshot(); return f.count(k)?f.at(k):"<missing>"; }
  // ---- SEAM: these two bodies were stubs until the seam was connected (2026-12-23) ----
  static void link_tick(MotionBridgeNode &n, int64_t now_s) { n.link_guard_tick(now_s); }
  static bool relink_requested(MotionBridgeNode &n) { return n.relink_requested(); }
};
namespace {
int failures=0;
void check(bool ok,const char *name){ std::printf("%s %s\n",ok?"PASS":"FAIL",name); if(!ok)++failures; }
std::string slurp(const std::string &p){ std::ifstream f(p); return std::string((std::istreambuf_iterator<char>(f)),std::istreambuf_iterator<char>()); }
std::string boot_id(){ std::ifstream f("/proc/sys/kernel/random/boot_id"); std::string id; f>>id; return id; }
template <typename P> bool wait_until(int ms,P p){ for(int i=0;i<ms/5 && !p();++i) std::this_thread::sleep_for(std::chrono::milliseconds(5)); return p(); }
bool ticks(MotionBridgeNode &n,int from,int to){ for(int t=from;t<=to;++t) BridgeClockTestPeer::link_tick(n,t); return BridgeClockTestPeer::relink_requested(n); }
void env(const std::string &state,const char *on=nullptr){
  if(on) setenv("PAIL_LINK_GUARD",on,1); else unsetenv("PAIL_LINK_GUARD");
  setenv("PAIL_LINK_GUARD_STATE",state.c_str(),1); unsetenv("RUNTIME_DIRECTORY");
}
// ---- to-do row 130 (T-MS-B): the built bridge program, started as it is on a robot (development profile) ----
// The observe (tap) arrangement has no bridge. One switch decides the mode for PAIL's programs: the policy file.
// A bridge that finds a policy that loads and says observe stands down with exit 0, before it joins the ROS network;
// with any other policy, or none it can read, it runs as before.
// run_bridge waits until the program has left, or until it has printed `up_line` and stayed for one more second, at
// most limit_ms. The limit is generous on purpose: on a busy build machine the bridge needs several seconds to join
// the ROS network, and a row must fail for what the bridge did, never for how long the machine took.
struct Child { bool exited; int code; std::string out; };
Child run_bridge(const std::string &policy,int limit_ms=60000,const std::string &up_line="motion bridge up"){
  int fds[2]; if(pipe(fds)!=0) return {true,-1,"pipe failed"};
  const pid_t pid=fork();
  if(pid==0){
    dup2(fds[1],1); dup2(fds[1],2); close(fds[0]); close(fds[1]);
    setenv("PAIL_PROFILE","dev",1); setenv("PAIL_POLICY_FILE",policy.c_str(),1);
    unsetenv("ROS_SECURITY_ENABLE"); unsetenv("ROS_SECURITY_STRATEGY"); unsetenv("ROS_SECURITY_KEYSTORE");
    unsetenv("PAIL_LINK_GUARD"); unsetenv("PAIL_LINK_GUARD_STATE"); unsetenv("RUNTIME_DIRECTORY");
    execl(PAIL_BRIDGE_NODE_BINARY,"motion_bridge_node",static_cast<char*>(nullptr)); _exit(127);
  }
  close(fds[1]); fcntl(fds[0],F_SETFL,fcntl(fds[0],F_GETFL)|O_NONBLOCK);
  Child c{false,0,""}; char buf[4096]; int status=0;
  int up_at=-1;
  for(int waited=0; waited<limit_ms && (up_at<0 || waited<up_at+1000); waited+=20){
    for(ssize_t n; (n=read(fds[0],buf,sizeof(buf)))>0; ) c.out.append(buf,static_cast<size_t>(n));
    if(waitpid(pid,&status,WNOHANG)==pid){ c.exited=true; break; }
    if(up_at<0 && c.out.find(up_line)!=std::string::npos) up_at=waited;
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  if(!c.exited){
    kill(pid,SIGTERM); bool reaped=false;
    for(int i=0;i<150 && !(reaped=(waitpid(pid,&status,WNOHANG)==pid));++i) std::this_thread::sleep_for(std::chrono::milliseconds(20));
    if(!reaped){ kill(pid,SIGKILL); waitpid(pid,&status,0); }   // never a signal to a pid that was already collected
  }
  for(ssize_t n; (n=read(fds[0],buf,sizeof(buf)))>0; ) c.out.append(buf,static_cast<size_t>(n));
  close(fds[0]);
  c.code = c.exited && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
  return c;
}
bool has(const std::string &text,const std::string &part){ return text.find(part)!=std::string::npos; }
void bridge_program_rows(){
  const std::string observe=PAIL_MS_POLICY_OBSERVE, enforce=PAIL_MS_POLICY_ENFORCE;
  const std::string garbage="/tmp/pail-test-bridge-policy-"+std::to_string(getpid())+".yaml";
  { std::ofstream f(garbage,std::ios::binary); f<<"\x01\x02 not: [yaml\n"; }
  // PAIL-CASE: ObservePolicyStandsTheBridgeDown
  const Child a=run_bridge(observe);
  check(a.exited && a.code==0 && has(a.out,"PAIL_BRIDGE_STAND_DOWN gate_mode=observe policy="+observe) && !has(a.out,"motion bridge up"),
        "ObservePolicyStandsTheBridgeDown: a policy that says observe ends the bridge with exit 0 and one line, before it comes up");
  if(!(a.exited && a.code==0)) std::printf("  (exited=%d code=%d) %s\n",a.exited,a.code,a.out.substr(0,600).c_str());
  // PAIL-CASE: EnforcePolicyKeepsTheBridgeRunning
  const Child b=run_bridge(enforce);
  check(!b.exited && has(b.out,"motion bridge up") && !has(b.out,"PAIL_BRIDGE_STAND_DOWN"),
        "EnforcePolicyKeepsTheBridgeRunning: with the enforce policy the bridge comes up and stays (as before)");
  if(b.exited || !has(b.out,"motion bridge up")) std::printf("  (exited=%d code=%d) %s\n",b.exited,b.code,b.out.substr(0,600).c_str());
  // PAIL-CASE: UnreadablePolicyKeepsTheBridgeRunning
  const Child c=run_bridge("/nonexistent/pail-policy.yaml"), d=run_bridge(garbage);
  check(!c.exited && has(c.out,"motion bridge up") && !has(c.out,"PAIL_BRIDGE_STAND_DOWN") &&
        !d.exited && has(d.out,"motion bridge up") && !has(d.out,"PAIL_BRIDGE_STAND_DOWN"),
        "UnreadablePolicyKeepsTheBridgeRunning: no policy file, or one that does not parse: the bridge runs (never stands down for what it could not read)");
  std::remove(garbage.c_str());
}
}  // namespace
int main(int argc,char **argv) {
  setvbuf(stdout,nullptr,_IONBF,0);
  using P=BridgeClockTestPeer;
  bridge_program_rows();
  const std::string boot=boot_id(), sp="/tmp/pail-test-bridge-links-"+std::to_string(getpid())+".state";
  check(!boot.empty(),"this machine names its boot");

  // T-LG-B1, B4: the driver subscribes; the gate is not there at all
  std::remove(sp.c_str()); env(sp); rclcpp::init(argc,argv);
  {
    int64_t elapsed=1000; MotionBridgeNode n([&](){return elapsed;});
    auto driver=std::make_shared<rclcpp::Node>("links_driver");
    auto sub=driver->create_subscription<geometry_msgs::msg::Twist>("/drive_cmd_vel",rclcpp::QoS(10),[](geometry_msgs::msg::Twist::SharedPtr){});
    check(wait_until(5000,[&]{return P::drivers(n)>=1;}),"the bridge sees a driver");
    const bool any=ticks(n,0,200);
    check(!any && P::field(n,"link_guard_state")=="ok" && P::field(n,"link_guard_missing").empty(),"B1: 200 s with a driver: no restart asked, state ok");
    check(!any && slurp(sp)=="v1 "+boot+" 0 1\n","B4: no gate anywhere and the bridge is complete — the link to the gate is not the bridge's to watch");
    // the driver goes away: 45 s after the loss (the link was there before)
    sub.reset();
    check(wait_until(5000,[&]{return P::drivers(n)==0;}),"the bridge sees the driver gone");
    const bool early=ticks(n,201,245);
    check(!early && P::field(n,"link_guard_state")=="waiting" && P::field(n,"link_guard_missing")=="driver","44 s after the loss: waiting, missing=driver");
    check(ticks(n,246,246) && slurp(sp)=="v1 "+boot+" 1 1\n" && !rclcpp::ok(),"45 s after the loss: a restart is asked, counted first, and the context is shut down");
  }
  rclcpp::shutdown();

  // T-LG-B2: nobody at boot
  std::remove(sp.c_str()); env(sp); rclcpp::init(argc,argv);
  {
    int64_t elapsed=1000; MotionBridgeNode n([&](){return elapsed;});
    const bool early=ticks(n,0,89);
    check(!early && ticks(n,90,90) && slurp(sp)=="v1 "+boot+" 1 0\n" && !rclcpp::ok(),"B2: alone at boot: nothing for 89 s, a restart asked at 90 s");
  }
  rclcpp::shutdown();

  // T-LG-B3: never while it forwards
  std::remove(sp.c_str()); env(sp); rclcpp::init(argc,argv);
  {
    int64_t elapsed=1000; MotionBridgeNode n([&](){return elapsed;});
    P::permit(n,1);
    check(P::active(n),"the bridge forwards");
    const bool during=ticks(n,0,300);
    check(!during && P::active(n) && rclcpp::ok(),"B3: 300 s without a driver while forwarding: no restart asked");
    elapsed=5000; P::watch(n);  // permit silence: HOLD
    check(!P::active(n) && ticks(n,301,301),"B3: the first tick after it stopped forwarding asks for the restart");
  }
  rclcpp::shutdown();

  // the switch, a wrong value, a count that cannot be stored
  std::remove(sp.c_str()); env(sp,"off"); rclcpp::init(argc,argv);
  {
    int64_t elapsed=1000; MotionBridgeNode n([&](){return elapsed;});
    check(!ticks(n,0,600) && rclcpp::ok() && P::field(n,"link_guard_state")=="off","PAIL_LINK_GUARD=off: never asks");
  }
  rclcpp::shutdown();
  env(sp,"maybe"); rclcpp::init(argc,argv);
  {
    bool refused=false;
    try { int64_t elapsed=1000; MotionBridgeNode n([&](){return elapsed;}); }
    catch(const pail_deploy_guard::ConfigRefused &e){ refused=std::string(e.what()).find("PAIL_LINK_GUARD")!=std::string::npos; }
    check(refused,"a switch that is not understood refuses the start");
  }
  rclcpp::shutdown();
  env("/no-such-directory-pail-links/b.state"); rclcpp::init(argc,argv);
  {
    int64_t elapsed=1000; MotionBridgeNode n([&](){return elapsed;});
    check(!ticks(n,0,600) && rclcpp::ok() && P::field(n,"link_guard_state")=="off","the count cannot be stored: never asks");
  }
  rclcpp::shutdown();
  std::printf("%s: %d failure(s)\n",failures?"FAIL":"PASS",failures);
  return failures?1:0;
}
