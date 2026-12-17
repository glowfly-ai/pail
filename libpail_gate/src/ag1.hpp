// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

#pragma once
#include <openssl/x509.h>
#include <memory>
#include <string>
#include <string_view>
#include <cstdint>

namespace ag1 {
using Bytes = std::string_view;
using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
inline Key publicKey(Bytes der, const char *type) {
  Key key(nullptr, EVP_PKEY_free);
  if (der.empty() || der.size()>4096) return key;
  auto start = reinterpret_cast<const unsigned char *>(der.data());
  auto pos = start;
  key.reset(d2i_PUBKEY(nullptr, &pos, der.size()));
  std::string canonical(der.size(),0);
  auto dst = reinterpret_cast<unsigned char *>(canonical.data());
  if (!key || pos != start+der.size() || EVP_PKEY_is_a(key.get(),type)!=1 ||
      i2d_PUBKEY(key.get(),nullptr)!=int(der.size()) ||
      i2d_PUBKEY(key.get(),&dst)!=int(der.size()) || canonical!=der) key.reset();
  return key;
}
inline bool check(EVP_PKEY *key, Bytes input, Bytes sig) {
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
  return key && ctx && EVP_DigestVerifyInit(ctx.get(),nullptr,nullptr,nullptr,key)==1 &&
    EVP_DigestVerify(ctx.get(),reinterpret_cast<const unsigned char *>(sig.data()),sig.size(),
                     reinterpret_cast<const unsigned char *>(input.data()),input.size())==1;
}
inline bool validId(Bytes id) {
  return !id.empty() && id.size()<=64 && id.find_first_not_of(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")==Bytes::npos;
}
struct Selection {
  unsigned suite;
  std::string scope;
  size_t limit;
};
struct Policy {
  std::string scope;
  uint64_t epoch;
  unsigned suite;
  uint64_t edGeneration;
  std::string edId, ed;
  uint64_t pqGeneration;
  std::string pqId, pq;
  bool detached;
  size_t limit;
};
inline bool verify(const Policy &p, Bytes wire, Bytes original) {
#ifndef PAIL_TEST_AG1
  if (p.suite != 1) return false;
#endif
  constexpr const char *names[]={"ML-DSA-65","ML-DSA-44","ML-DSA-87"};
  constexpr size_t lengths[]={3309,2420,4627};
  if (p.suite<1 || p.suite>3 || !p.epoch || !p.edGeneration || !p.pqGeneration ||
      !validId(p.edId) || !validId(p.pqId) || p.edId==p.pqId ||
      p.scope.empty() || p.scope.size()>65535 || wire.size()>p.limit ||
      original.size()>UINT32_MAX || (p.detached && original.size()>p.limit-wire.size())) return false;
  Bytes rest=wire;
  auto match=[&](Bytes expected){
    if (rest.substr(0,expected.size())!=expected) return false;
    rest.remove_prefix(expected.size()); return true;
  };
  auto number=[&](uint64_t expected,size_t n){
    if (rest.size()<n) return false;
    uint64_t v=0;
    for(size_t i=0;i<n;++i) v=(v<<8)|static_cast<unsigned char>(rest[i]);
    rest.remove_prefix(n); return v==expected;
  };
  auto ref=[&](unsigned alg,uint64_t gen,Bytes id){
    return number(alg,2) && number(gen,8) && number(id.size(),1) && match(id);
  };
  if (!match("PAIL-AG1") || !number(1,2) || !number(p.scope.size(),2) || !match(p.scope) ||
      !number(p.epoch,8) || !number(p.suite,2) || !number(2,1) ||
      !ref(1,p.edGeneration,p.edId) || !ref(p.suite+1,p.pqGeneration,p.pqId) ||
      !number(original.size(),4) || (!p.detached && !match(original))) return false;
  auto prefix=wire.substr(0,wire.size()-rest.size());
  if (!number(64,4) || rest.size()<64) return false;
  auto edSig=rest.substr(0,64); rest.remove_prefix(64);
  auto length=lengths[p.suite-1];
  if (!number(length,4) || rest.size()!=length) return false;
  std::string input(prefix);
  if (p.detached) input.append(original);
  return check(publicKey(p.ed,"ED25519").get(),input,edSig) &&
         check(publicKey(p.pq,names[p.suite-1]).get(),input,rest);
}
} // namespace ag1

#if PAIL_ENABLE_GRPC == 1 && PAIL_GATE_DUAL
#include "pail_gate/strict_verify.hpp"
namespace pail_pep_gate {
// A trusted caller opts in; the existing entry point never auto-detects AG1.
bool StrictVerifyActiveTokenViewAt(const ActiveTokenView &, const std::string &,
    const Keyring &, int64_t, int64_t, VerifiedTokenInfo *, std::string *, const ag1::Selection &);
}
#endif
