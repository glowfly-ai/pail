// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

#define FIXTURE_ONLY
#include "test_ag1.cpp"
#include "pail_gate/gate_session.hpp"
#include "pail_gate/keyring_bundle.hpp"
#include "pail.pb.h"
#include <fstream>
#include <unistd.h>
using namespace pail_pep_gate;
using std::to_string;
bool failSync=false;
extern "C" int __real_fsync(int);
extern "C" int __wrap_fsync(int fd){return failSync?-1:__real_fsync(fd);}
string b64(string s){string r(4*((s.size()+2)/3)+1,0); r.resize(EVP_EncodeBlock((U*)r.data(),(const U*)s.data(),s.size()));return r;}
int main(){
  char dir[]="/tmp/tgXXXXXX";assert(mkdtemp(dir)&&!chdir(dir));
  auto root=EVP_PKEY_Q_keygen(nullptr,nullptr,"ED25519");
  auto ed=EVP_PKEY_Q_keygen(nullptr,nullptr,"ED25519");
  auto pq=EVP_PKEY_Q_keygen(nullptr,nullptr,"ML-DSA-65");
  auto ml=EVP_PKEY_Q_keygen(nullptr,nullptr,"ML-DSA-65");
  auto next=EVP_PKEY_Q_keygen(nullptr,nullptr,"ML-DSA-65");
  string r=der(root).substr(12),why;
  auto place=[&](int v,int g,EVP_PKEY *k,bool bad=false){
    string p="{\"bundle_version\":"+to_string(v)+",\"issued_at_unix\":"+to_string(time(nullptr))+",\"expires_at_unix\":"+to_string(time(nullptr)+3600)+",\"keys\":[{\"role\":\"issuer\",\"key_id\":\"e\",\"ed25519_public_key_base64\":\""+b64(der(ed).substr(12))+"\"";
    if(g)p+=",\"ed_generation\":8,\"ml_key_id\":\"m\",\"ml_generation\":9,\"mldsa65_spki_base64\":\""+b64(der(k))+"\"";
    p+="}],\"revoked_keys\":[]";if(g)p+=",\"policy_generation\":"+to_string(g);p+="}";
    string s=signBytes(pq,"pail-keyring-bundle:v2:"+p);if(bad)s[0]^=1;
    std::ofstream f("bundle");f<<"{\"schema_version\":"<<(g?2:1)<<",\"payload_b64\":\""<<b64(p)<<"\",\"root_key_id\":\"r\",\"root_sig_b64\":\""<<b64(signBytes(root,p))<<"\"";
    if(g)f<<",\"root_pq_key_id\":\"q\",\"root_pq_sig_b64\":\""<<b64(s)<<"\"";f<<"}";
  };
  auto load=[&](){return LoadKeyringBundle("bundle",{r.begin(),r.end()},"state",&why);};
  pail::v1::ActionToken t;t.set_schema_version(2);t.set_robot_id("r");t.set_token_id("t");t.set_plan_id("p");t.set_chain_id("c");t.set_action_type(static_cast<pail::v1::ActionType>(1));t.set_not_before_unix_ms(100);t.set_not_after_unix_ms(300);
  t.mutable_constraints()->set_max_linear_speed_mps(1);t.mutable_constraints()->set_max_angular_speed_rps(1);
  ActiveTokenView tv;tv.key_id_bytes="e";tv.action_token_bytes=t.SerializeAsString();
  auto token=[&](EVP_PKEY *k,int g,int gen){
    string m=string("PAIL-SIG\1\0\1",11)+be(g,8)+be(2,1)+be(1,2)+be(gen,8)+be(1,1)+"e"+be(2,2)+be(9,8)+be(1,1)+"m"+be(tv.action_token_bytes.size(),4)+tv.action_token_bytes;
    return m+be(64,2)+signBytes(ed,m)+be(3309,2)+signBytes(k,m);
  };
  auto check=[&](const Keyring& k,string sig,string expected){tv.signature_bytes=sig;why.clear();bool ok=StrictVerifyActiveTokenViewAt(tv,"r",k,0,200,nullptr,&why);std::cerr<<"strict "<<why<<" ok="<<ok<<std::endl;assert(expected.empty()?ok:(!ok&&why==expected));};
  place(1,7,ml);setenv("PAIL_ROOT_PQ_PUBKEY_FILE","pq",1);
#if PAIL_GATE_DUAL
  assert(load().pubkeys.empty());std::cerr<<why<<std::endl;assert(why=="ERR_BUNDLE_PQ_ROOT");
  std::ofstream("pq")<<der(pq)<<"!";assert(load().pubkeys.empty()&&why=="ERR_BUNDLE_PQ_ROOT");
  std::ofstream("pq")<<der(pq);place(1,7,ml,true);assert(load().pubkeys.empty()&&why=="ERR_BUNDLE_PQ_SIG");
  place(1,7,ml);auto k=load();assert(k.pubkeys.size()==1);
  check(k,token(ml,7,8),"");check(k,token(ml,6,8),"ERR_TAMPERED");check(k,token(ml,7,7),"ERR_TAMPERED");check(k,signBytes(ed,tv.action_token_bytes),"ERR_TAMPERED");
  GateSession session({}, {}, k);place(2,8,next);assert(session.PollTrust().outcome==TrustApply::Applied);
  check(session.keyring(),token(next,8,8),"");check(session.keyring(),token(ml,8,8),"ERR_TAMPERED");
  assert(PersistWallFloor("state",123));place(3,7,ml);assert(session.PollTrust().reason=="ERR_BUNDLE_ROLLBACK");assert(load().pubkeys.empty()&&why=="ERR_BUNDLE_ROLLBACK");
  place(3,0,ml);assert(load().pubkeys.empty()&&why=="ERR_BUNDLE_ROLLBACK");
  place(3,9,ml);failSync=true;assert(load().pubkeys.empty()&&why=="ERR_BUNDLE_STATE");failSync=false;
  place(2,8,next);assert(load().pubkeys.size()==1);
  std::cerr<<"TG-1..10,15 OK\n";
#else
  assert(load().pubkeys.empty()&&why=="ERR_BUNDLE_SCHEMA");place(1,0,ml);auto k=load();check(k,token(ml,7,8),"ERR_BAD_SIGNATURE_SIZE");std::cerr<<"TG-14 OK\n";
#endif
  for(auto key:{root,ed,pq,ml,next})EVP_PKEY_free(key);
}
