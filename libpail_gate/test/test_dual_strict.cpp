// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
#include "pail_gate/strict_verify.hpp"
#include <openssl/evp.h>
#include <cassert>
#include <fstream>
#include <iostream>
using namespace pail_pep_gate;
std::string load(std::string name) {
  std::ifstream f(std::string(PAIL_DUAL_STRICT_FIXTURE_DIR) + "/" + name, std::ios::binary);
  assert(f);
  return {std::istreambuf_iterator<char>(f), {}};
}
int main() {
  ActiveTokenView v;
  v.key_id_bytes = "ed-a";
  v.action_token_bytes = load("original.bin");
  v.signature_bytes = load("valid.bin");
  Keyring k;
  auto ed = load("ed.der");
  k.pubkeys["ed-a"] = {ed.end()-32, ed.end()};
  auto check = [&](const char *name, const char *expected, int64_t now=1797048220800LL) {
    std::string why;
    bool ok = StrictVerifyActiveTokenViewAt(v,"robot-1",k,0,now,nullptr,&why);
    std::cerr << name << ' ' << why << '\n';
    assert(why == expected && ok == (why == "OK"));
  };
  check("default-envelope","ERR_BAD_SIGNATURE_SIZE");
  Keyring original = k;
  auto key = EVP_PKEY_Q_keygen(nullptr,nullptr,"ED25519");
  auto ctx = EVP_MD_CTX_new();
  size_t n=32;
  assert(key && ctx && EVP_PKEY_get_raw_public_key(key,k.pubkeys["ed-a"].data(),&n)==1);
  assert(EVP_DigestSignInit(ctx,nullptr,nullptr,nullptr,key)==1);
  v.signature_bytes.resize(n=64);
  assert(EVP_DigestSign(ctx,(unsigned char*)v.signature_bytes.data(),&n,
      (const unsigned char*)v.action_token_bytes.data(),v.action_token_bytes.size())==1);
  EVP_MD_CTX_free(ctx);
  EVP_PKEY_free(key);
  check("default-single","OK");
  DualTrust trust{7,3,4,"ed-a","pq-b",load("ml.der")};
  k.source.dual = trust;
#if PAIL_GATE_DUAL
  check("no-fallback","ERR_TAMPERED");
#else
  check("no-fallback","ERR_DUAL_UNAVAILABLE");
#endif
  k = original;
  k.source.dual = trust;
  v.signature_bytes = load("valid.bin");
#if PAIL_GATE_DUAL
  check("valid","OK");
  check("expired","ERR_EXPIRED",1797048250798LL);
  for (auto file : {"ed.bin","ml.bin","body.bin"}) {
    v.signature_bytes = load(file);
    check(file,"ERR_TAMPERED");
  }
  v.signature_bytes = load("valid.bin") + "x";
  check("trailing","ERR_TAMPERED");
  v.signature_bytes.pop_back();
  v.action_token_bytes[0]^=1;
  check("outer-body","ERR_TAMPERED");
  v.action_token_bytes[0]^=1;
  k.pubkeys["alias"] = k.pubkeys.at("ed-a");
  v.key_id_bytes="alias";
  check("outer-id","ERR_TAMPERED");
  v.key_id_bytes="ed-a";
  auto &d=*k.source.dual;
  d.policy++; check("policy","ERR_TAMPERED"); d=trust;
  d.ed_generation++; check("ed-gen","ERR_TAMPERED"); d=trust;
  d.ml_generation++; check("ml-gen","ERR_TAMPERED"); d=trust;
  d.ml_id="pq-c"; check("ml-id","ERR_TAMPERED"); d=trust;
  d.ml_der.back()^=1; check("ml-key","ERR_TAMPERED"); d=trust;
  k.pubkeys["ed-a"][0]^=1; check("ed-key","ERR_TAMPERED");
  k.revoked=original.pubkeys;
  k.pubkeys.clear();
  check("revoked","ERR_REVOKED_KEY_ID");
#else
  check("unsupported","ERR_DUAL_UNAVAILABLE");
#endif
}
