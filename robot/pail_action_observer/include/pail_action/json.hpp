// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
//
// Compact JSON, written in one pass. Text is cut to 64 bytes on a character boundary; < > & and everything outside
// printable ASCII are written as \u escapes, so an encoder that escapes them later changes no byte.
#pragma once
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace pail_action {

constexpr size_t kMaxText = 64;

inline std::string json_text(const std::string & in, size_t most = kMaxText) {
  std::string out = "\"";
  size_t used = 0;
  char b[16];
  for (size_t i = 0; i < in.size();) {
    const unsigned char c = in[i];
    uint32_t cp = c; size_t n = 1;
    if (c >= 0xC2 && c <= 0xF4) {
      n = c < 0xE0 ? 2 : c < 0xF0 ? 3 : 4;
      cp = c & (n == 2 ? 0x1F : n == 3 ? 0x0F : 0x07);
      for (size_t k = 1; k < n; ++k) {
        if (i + k >= in.size() || (static_cast<unsigned char>(in[i + k]) & 0xC0) != 0x80) { cp = 0xFFFD; n = k; break; }
        cp = (cp << 6) | (in[i + k] & 0x3F);
      }
      if ((cp >= 0xD800 && cp < 0xE000) || cp > 0x10FFFF) { cp = 0xFFFD; }
    } else if (c >= 0x80) {
      cp = 0xFFFD;
    }
    if (++used > most) { break; }  // counted in characters, as the reader counts them
    i += n;
    if (cp == '"' || cp == '\\') { out += '\\'; out += char(cp); }
    else if (cp < 0x20 || cp == '<' || cp == '>' || cp == '&' || (cp >= 0x7F && cp < 0x10000)) { snprintf(b, sizeof b, "\\u%04x", unsigned(cp)); out += b; }
    else if (cp >= 0x10000) { cp -= 0x10000; snprintf(b, sizeof b, "\\u%04x\\u%04x", unsigned(0xD800 + (cp >> 10)), unsigned(0xDC00 + (cp & 0x3FF))); out += b; }
    else { out += char(cp); }
  }
  return out + "\"";
}

// Six decimals at most, no trailing zeros, no "-0". The caller keeps values that are not finite away.
inline std::string json_num(double v) {
  char b[64];
  snprintf(b, sizeof b, "%.6f", v);
  std::string s = b;
  while (s.back() == '0') { s.pop_back(); }
  if (s.back() == '.') { s.pop_back(); }
  return s == "-0" ? "0" : s;
}

class Json {
 public:
  Json & open() { sep(); s_ += '{'; first_ = true; return *this; }
  Json & close() { s_ += '}'; first_ = false; return *this; }
  Json & list() { sep(); s_ += '['; first_ = true; return *this; }
  Json & end() { s_ += ']'; first_ = false; return *this; }
  Json & key(const char * k) { sep(); s_ += '"'; s_ += k; s_ += "\":"; first_ = true; return *this; }
  Json & text(const std::string & v, size_t most = kMaxText) { sep(); s_ += json_text(v, most); return *this; }
  Json & num(double v) { sep(); s_ += json_num(v); return *this; }
  Json & num(int64_t v) { sep(); s_ += std::to_string(v); return *this; }
  Json & boolean(bool v) { sep(); s_ += v ? "true" : "false"; return *this; }
  Json & kv(const char * k, const std::string & v) { return key(k).text(v); }
  Json & kv(const char * k, const char * v) { return key(k).text(v); }
  Json & kv(const char * k, double v) { return key(k).num(v); }
  Json & kv(const char * k, int64_t v) { return key(k).num(v); }
  Json & kv(const char * k, bool v) { return key(k).boolean(v); }
  const std::string & str() const { return s_; }
 private:
  void sep() { if (!first_) { s_ += ','; } first_ = false; }
  std::string s_;
  bool first_ = true;
};

}  // namespace pail_action
