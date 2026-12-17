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
  auto get=[](string f){std::ifstream in(f,std::ios::binary); assert(in); return string(std::istreambuf_iterator<char>(in),{});};
  auto digest=[](string s){ Byte h[32]; SHA256((Byte*)s.data(),s.size(),h); string r;
    for(Byte b:h){ const char *d="0123456789abcdef"; r+=d[b>>4]; r+=d[b&15]; } return r; };
  const char *env="PAIL_AG1_CUTOVER_FILE";
  unsetenv(env); place(7,1,1,true); assert(!load().pubkeys.empty());
  string a=get("p1"),ka=get("km"),state=get("state"),x=digest(a);
  place(8,1,1); string b=get("p1"),kb=get("km"),y=digest(b);
  string path=fs::absolute("cut"),op="OPEN "+x+"\n",dr="DRAIN "+x+" "+y+"\n",sw="SWITCH "+x+" "+y+"\n",after="OPEN "+y+"\n";
  auto reset=[&](bool old,string line){ put("km",old?ka:kb); put("p1",old?a:b); put("state",state); put("external/floor",a); put("prior",a); put("cut",line); setenv(env,path.c_str(),1); };
  int fails=0;
  auto check=[&](string id,bool ok){std::cout<<id<<(ok?" PASS":" FAIL")<<'\n'; fails+=!ok;};
  auto unchanged=[&](){return get("external/floor")==a && get("prior")==a && get("state")==state;};
  auto deny=[&](string id){auto k=load(); bool same=unchanged(); std::cout<<"unchanged="<<same<<'\n'; check(id,k.pubkeys.empty() && why=="ERR_DUAL_CONFIG" && same);};
  setenv("PAIL_PROFILE","production",1); setenv("PAIL_KEYRING_MAX_LIFETIME_SEC","7200",1);
  fs::permissions(".",fs::perms::owner_all);
  auto secure=[](string f){fs::permissions(f,fs::perms::owner_read|fs::perms::owner_write);};
  reset(false,after); secure("cut"); deny("missing-lock"); check("not-created",!fs::exists("cut.lock"));
  put("cut.lock",""); secure("cut.lock"); reset(false,after); fs::rename("cut","saved"); deny("missing-file"); fs::rename("saved","cut");
  reset(false,after); fs::permissions("cut.lock",fs::perms::group_read,fs::perm_options::add); deny("lock-mode"); secure("cut.lock");
  reset(false,after); fs::permissions("cut",fs::perms::group_read,fs::perm_options::add); deny("file-mode"); secure("cut");
  for(auto val:{"","cut"}){reset(false,after);setenv(env,val,1);deny(string("path-")+val);}
  for(string line:{string(),after+"\n",after.substr(0,69),"DRAIN "+y+" "+y+"\n","SWITCH "+string(64,'A')+" "+y+"\n"}){reset(false,line);deny("malformed");}
  reset(false,op);deny("early-open"); reset(false,dr);deny("early-drain");
  reset(true,sw);deny("stale-switch");reset(true,after);deny("stale-open");
  reset(false,"SWITCH "+x+" "+string(64,'0')+"\n");deny("wrong-target");
  reset(false,after); string bad=b;bad.back()^=1;put("p1",bad);put("cut","OPEN "+digest(bad)+"\n");deny("bad-signature");
  reset(true,dr);auto k=load();check("old-drain",!k.pubkeys.empty() && why.empty());
  reset(true,sw);check("same-version-stale",ApplyPlacedBundle(&k).outcome==TrustApply::Refused && unchanged());
  reset(false,dr);unsetenv(env);auto r=ApplyPlacedBundle(&k);check("pinned-refresh",r.outcome==TrustApply::Refused && k.bundle_version==7 && unchanged());
  reset(true,op);k=load();check("old-open",!k.pubkeys.empty());
  reset(false,sw);check("target-refresh",ApplyPlacedBundle(&k).outcome==TrustApply::Applied && get("prior")==b && get("external/floor")==b);
  check("target-switch",load().bundle_version==8);put("cut",after);check("target-open",load().bundle_version==8);
  reset(true,op);for(auto n:{"POLICY","STATE","SCOPE","FLOOR_FILE","PUBKEY_FILE"})unsetenv((string("PAIL_AG1_")+n).c_str());deny("cut-only");
  std::cout<<"failures="<<fails<<'\n';return fails!=0;
}
