// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
// Standalone Mac harness. Generate synthetic keys in memory, never persist private material.
#include "pail_gate/gate_session.hpp"
#include "pail_gate/keyring_bundle.hpp"
#include "pail.pb.h"
#include <openssl/x509.h>
#include <openssl/sha.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <cassert>
using namespace pail_pep_gate;
using std::string;
namespace fs = std::filesystem;
using Byte = unsigned char;
string be(uint64_t v, int n) {
  string s(n,0);
  while (n) { s[--n]=char(v); v>>=8; }
  return s;
}
string b64(const string &s) {
  string r(4*((s.size()+2)/3)+1,0);
  r.resize(EVP_EncodeBlock((Byte*)r.data(),(const Byte*)s.data(),s.size()));
  return r;
}
struct Key {
  std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> k;
  string der;
  Key(const char *name):k(EVP_PKEY_Q_keygen(nullptr,nullptr,name),EVP_PKEY_free) {
    assert(k);
    der.resize(i2d_PUBKEY(k.get(),nullptr));
    auto p=(Byte*)der.data();
    assert(i2d_PUBKEY(k.get(),&p)==int(der.size()));
  }
  string sign(const string &msg) const {
    auto c=EVP_MD_CTX_new();
    assert(EVP_DigestSignInit(c,nullptr,nullptr,nullptr,k.get())==1);
    size_t n=EVP_PKEY_get_size(k.get());
    string s(n,0);
    assert(EVP_DigestSign(c,(Byte*)s.data(),&n,(const Byte*)msg.data(),msg.size())==1);
    EVP_MD_CTX_free(c);
    return s.substr(0,n);
  }
};
void put(const string &file,const string &data) {
  std::ofstream f(file,std::ios::binary); f<<data; f.close(); assert(f);
}
int main() {
#ifdef PAIL_TEST_AG1
  constexpr bool trial=true;
#else
  constexpr bool trial=false;
#endif
  std::cout<<std::unitbuf;
  char dir[]="run.XXXXXX"; assert(mkdtemp(dir)); fs::current_path(dir);
  fs::create_directory("external");
  Key root("ED25519"), authority("ED25519"), ed("ED25519"), pqRoot("ML-DSA-65");
  Key keys[]={"ML-DSA-65","ML-DSA-44","ML-DSA-87"};
  put("root",b64(root.der.substr(12))); put("authority",b64(authority.der.substr(12)));
  put("pqroot",pqRoot.der);
  for (auto name:{"ROOT_PUBKEY_FILE=root","ROOT_PQ_PUBKEY_FILE=pqroot","AG1_PUBKEY_FILE=authority",
      "AG1_POLICY=p1","AG1_STATE=prior","AG1_SCOPE=robot-1","PROFILE=dev","KEYRING_MODE=bundle",
      "KEYRING_BUNDLE=km","KEYRING_STATE=state"}) {
    string pair=string("PAIL_")+name; auto i=pair.find('=');
    setenv(pair.substr(0,i).c_str(),pair.substr(i+1).c_str(),1);
  }
  setenv("PAIL_AG1_FLOOR_FILE",fs::absolute("external/floor").c_str(),1);
  pail::v1::ActionToken tok;
  tok.set_schema_version(2); tok.set_token_id("token-1"); tok.set_chain_id("chain-1");
  tok.set_robot_id("robot-1"); tok.set_plan_id("plan-1"); tok.set_action_type(pail::v1::ActionType(1));
  tok.set_not_before_unix_ms(1000); tok.set_not_after_unix_ms(9000);
  tok.mutable_constraints()->set_max_linear_speed_mps(1);
  tok.mutable_constraints()->set_max_angular_speed_rps(1);
  string body=tok.SerializeAsString(),why,mode;
  auto place=[&](int gen,int suite,int key,bool seed=false) {
    string g=std::to_string(gen);
    string payload="{\"bundle_version\":"+g+",\"policy_generation\":"+g+",\"expires_at_unix\":"+
      std::to_string(time(nullptr)+3600)+",\"keys\":[{\"role\":\"issuer\",\"key_id\":\"ed-a\",\"ed25519_public_key_base64\":\""+
      b64(ed.der.substr(12))+"\",\"ed_generation\":1,\"ml_generation\":1,\"ml_key_id\":\"pq-a\",\"mldsa65_spki_base64\":\""+
      b64(keys[key-1].der)+"\"}]}";
    put("next","{\"schema_version\":2,\"payload_b64\":\""+b64(payload)+"\",\"root_key_id\":\"root\",\"root_pq_key_id\":\"pqroot\",\"root_sig_b64\":\""+
        b64(root.sign(payload))+"\",\"root_pq_sig_b64\":\""+b64(pqRoot.sign("pail-keyring-bundle:v2:"+payload))+"\"}");
    fs::rename("next","km");
    string hash(32,0); SHA256((const Byte*)payload.data(),payload.size(),(Byte*)hash.data());
    string p="PAIL-AG1-P1:"+hash+be(gen,8)+be(suite,2)+be(8192,4)+"robot-1";
    p+=authority.sign(p); put("p1",p);
    if (seed) { put("prior",p); put("external/floor",p); }
  };
  auto load=[&](){ auto k=LoadTrustedKeyring("unused",&mode,&why); std::cout<<"load="<<why<<'\n'; return k; };
  place(7,1,1,true); auto k=load(); assert(why.empty() && !k.pubkeys.empty());
  SessionConfig cfg; cfg.robot_id="robot-1"; cfg.verify_cache=true;
  GateSession session(cfg,{},k,{});
  auto verify=[&](const ActiveTokenView &v){ VerifiedTokenInfo info;
    bool ok=session.VerifyForCommandAt(v,2000,&info,&why); std::cout<<"verify="<<ok<<":"<<why<<'\n'; return ok; };
  ActiveTokenView old;
  for (int i=1;i<=3;++i) {
    std::cout<<"suite="<<i<<" trial="<<trial<<'\n';
    if (i>1) {
      place(i+6,i,i);
      auto r=session.PollTrust(); std::cout<<"refresh="<<r.reason<<'\n';
      if (!trial) { assert(r.outcome==TrustApply::Refused && load().pubkeys.empty()); continue; }
      assert(r.outcome==TrustApply::Applied && r.version==uint64_t(i+6));
      auto before=session.verify_cache_stats();
      assert(!verify(old) && why=="ERR_TAMPERED" && session.verify_cache_stats().misses==before.misses+1);
      assert(!load().pubkeys.empty());
    }
    string input="PAIL-AG1"+be(1,2)+be(7,2)+"robot-1"+be(i+6,8)+be(i,2)+be(2,1)+
      be(1,2)+be(1,8)+be(4,1)+"ed-a"+be(i+1,2)+be(1,8)+be(4,1)+"pq-a"+be(body.size(),4)+body;
    string pq=keys[i-1].sign(input);
    ActiveTokenView v; v.key_id_bytes="ed-a"; v.action_token_bytes=body;
    v.signature_bytes=input+be(64,4)+ed.sign(input);
    assert(!verify(v)); v.signature_bytes+=be(pq.size(),4)+pq;
    auto bad=v; bad.signature_bytes.back()^=1; assert(!verify(bad));
    bad=v; bad.signature_bytes[input.size()+4]^=1; assert(!verify(bad));
    bad=v; bad.signature_bytes[28]=4; assert(!verify(bad));
    assert(verify(v)); auto stats=session.verify_cache_stats();
    assert(verify(v) && session.verify_cache_stats().hits==stats.hits+1);
    std::cout<<"cache hit generation="<<stats.keyring_gen<<'\n'; old=v;
  }
  for (auto pair:{std::pair{4,1},{2,1},{1,2},{3,2}}) {
    place(10,pair.first,pair.second); assert(load().pubkeys.empty());
    assert(session.PollTrust().outcome==TrustApply::Refused);
  }
  if (trial) {
    place(7,1,1); assert(session.PollTrust().outcome==TrustApply::Refused);
    assert(load().pubkeys.empty());
    unsetenv("PAIL_AG1_POLICY"); unsetenv("PAIL_AG1_STATE"); unsetenv("PAIL_AG1_SCOPE");
    unsetenv("PAIL_AG1_FLOOR_FILE"); unsetenv("PAIL_AG1_PUBKEY_FILE");
    place(11,2,2); assert(load().pubkeys.empty());
  }
  std::cout<<"PASS\n";
}
