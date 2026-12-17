// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

#include <openssl/x509.h>
#include <cassert>
#include <iostream>
#include <string>
using std::string;
using U = unsigned char;
string be(uint64_t x,int n) {
  string s(n,0); while(n){s[--n]=char(x); x>>=8;} return s;
}
string signBytes(EVP_PKEY *k,const string &s) {
  auto c=EVP_MD_CTX_new(); size_t n=EVP_PKEY_get_size(k); string out(n,0);
  assert(EVP_DigestSignInit(c,nullptr,nullptr,nullptr,k)==1);
  assert(EVP_DigestSign(c,(U*)out.data(),&n,(const U*)s.data(),s.size())==1);
  EVP_MD_CTX_free(c); out.resize(n); return out;
}
string der(EVP_PKEY *k) {
  string s(i2d_PUBKEY(k,nullptr),0); auto p=(U*)s.data(); assert(i2d_PUBKEY(k,&p)>0); return s;
}
#ifndef FIXTURE_ONLY
#include "../src/ag1.hpp"
int main(){
  std::cout<<OpenSSL_version(OPENSSL_VERSION)<<std::endl;
  auto ed=EVP_PKEY_Q_keygen(nullptr,nullptr,"ED25519"); assert(ed);
  const char *names[]={"ML-DSA-65","ML-DSA-44","ML-DSA-87"};
  for(int i=1;i<=3;++i){
    auto ml=EVP_PKEY_Q_keygen(nullptr,nullptr,names[i-1]); assert(ml);
    for(bool detached:{false,true}) for(int n:{0,1,64,65}){
      string id(n,'k'),msg("m\0x",3);
      string h="PAIL-AG1"+be(1,2)+be(1,2)+"s"+be(7,8)+be(i,2)+be(2,1)+be(1,2)+be(8,8)+be(n,1)+id+be(i+1,2)+be(9,8)+be(1,1)+"p"+be(3,4);
      string a=signBytes(ed,h+msg),b=signBytes(ml,h+msg);
      string w=h+(detached?"":msg)+be(a.size(),4)+a+be(b.size(),4)+b;
      ag1::Policy p{"s",7,unsigned(i),8,id,der(ed),9,"p",der(ml),detached,8192};
      assert(ag1::verify(p,w,msg)==(n==1||n==64));
      if(n!=1)continue;
      assert(!ag1::verify(p,w,"m")&&!ag1::verify(p,w,"abc")&&!ag1::verify(p,w+"!",msg));
      for(size_t j=0;j<w.size();++j)assert(!ag1::verify(p,w.substr(0,j),msg));
      for(size_t j=0;j<=h.size()+4;++j){w[j]^=1;assert(!ag1::verify(p,w,msg));w[j]^=1;}
      w.back()^=1;assert(!ag1::verify(p,w,msg));w.back()^=1;
      ++p.epoch;assert(!ag1::verify(p,w,msg));--p.epoch;
      p.pq=der(ed);assert(!ag1::verify(p,w,msg));
    }
    EVP_PKEY_free(ml);std::cout<<"suite "<<i<<" OK"<<std::endl;
  } EVP_PKEY_free(ed);
}
#endif
