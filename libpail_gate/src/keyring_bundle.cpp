// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

#include "pail_gate/keyring_bundle.hpp"

#if PAIL_ENABLE_GRPC == 1

#include <sodium.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <fcntl.h>
#include "bundle_crypto.hpp"

#include <charconv>
#include <cstdint>
#include <cerrno>
#include <limits>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <sstream>

namespace pail_pep_gate {

namespace {

std::string trustHash(const unsigned char *data, size_t size) {
  unsigned char digest[crypto_hash_sha256_BYTES];
  crypto_hash_sha256(digest,data,size);
  char hex[crypto_hash_sha256_BYTES*2+1];
  sodium_bin2hex(hex,sizeof hex,digest,sizeof digest);
  return hex;
}

bool readFile(const std::string &path, std::string *out) {
  std::ifstream f(path);
  if (!f.good()) return false;
  std::stringstream ss;
  ss << f.rdbuf();
  *out = ss.str();
  return true;
}

// Minimal JSON field extraction (same approach as LoadKeyringJSON below):
// the formats are fixed and produced by our own signing CLI, so this is a
// deliberate no-dependency parser, not a general one.
bool extractString(const std::string &s, size_t start, size_t end,
                   const std::string &field, std::string *out) {
  const std::string needle = "\"" + field + "\"";
  size_t p = s.find(needle, start);
  if (p == std::string::npos || p >= end) return false;
  p = s.find(':', p + needle.size());
  if (p == std::string::npos || p >= end) return false;
  p = s.find('"', p);
  if (p == std::string::npos || p >= end) return false;
  size_t q = s.find('"', p + 1);
  if (q == std::string::npos || q > end) return false;
  *out = s.substr(p + 1, q - (p + 1));
  return true;
}

bool extractInt(const std::string &s, size_t start, size_t end,
                const std::string &field, long long *out) {
  const std::string needle = "\"" + field + "\"";
  size_t p = s.find(needle, start);
  if (p == std::string::npos || p >= end) return false;
  p = s.find(':', p + needle.size());
  if (p == std::string::npos || p >= end) return false;
  ++p;
  while (p < end && (s[p] == ' ' || s[p] == '\t' || s[p] == '\n' || s[p] == '\r')) ++p;
  size_t q = p;
  if (q < end && s[q] == '-') ++q;
  size_t digits_start = q;
  while (q < end && s[q] >= '0' && s[q] <= '9') ++q;
  if (q == digits_start) return false;
  errno = 0;
  const long long v = std::strtoll(s.substr(p, q - p).c_str(), nullptr, 10);
  if (errno != 0) return false;
  *out = v;
  return true;
}

// Strict base64 decode (standard alphabet, no ignored characters — parity
// with Go's base64.StdEncoding).
bool b64Decode(const std::string &b64, std::vector<unsigned char> *out) {
  out->assign(b64.size() + 1, 0);
  size_t bin_len = 0;
  if (sodium_base642bin(out->data(), out->size(), b64.c_str(), b64.size(),
                        nullptr, &bin_len, nullptr,
                        sodium_base64_VARIANT_ORIGINAL) != 0) {
    return false;
  }
  out->resize(bin_len);
  return true;
}

bool syncParent(const std::string &path) {
  auto dir = std::filesystem::path(path).parent_path();
  int fd = open(dir.empty() ? "." : dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (fd < 0) return false;
  bool ok = fsync(fd) == 0;
  return close(fd) == 0 && ok;
}

bool writeFileAtomic(const std::string &path, const std::string &content) {
  std::error_code ec;
  const auto dir = std::filesystem::path(path).parent_path();
  if (!dir.empty()) {
    std::filesystem::create_directories(dir, ec);
    if (ec) return false;
  }
  std::string tmp = path + ".tmp.XXXXXX";
  int fd = mkstemp(tmp.data());
  if (fd < 0) return false;
  bool ok = write(fd, content.data(), content.size()) == static_cast<ssize_t>(content.size()) && fsync(fd) == 0;
  if (close(fd) != 0) ok = false;
  if (!ok || rename(tmp.c_str(), path.c_str()) != 0) {
    unlink(tmp.c_str());
    return false;
  }
  return syncParent(path);
}

// Reads the persisted version floor. Missing file = first load (floor 0).
// An unreadable/garbled state file is an error, not a floor reset — resetting
// would silently re-open the rollback window (fail-closed, parity with Go).
bool readBundleState(const std::string &state_path, uint64_t *last) {
  *last = 0;
  std::error_code ec;
  if (!std::filesystem::exists(state_path, ec)) return true;
  std::string s;
  if (!readFile(state_path, &s)) return false;
  long long v = 0;
  if (!extractInt(s, 0, s.size(), "last_version", &v) || v < 0) return false;
  *last = static_cast<uint64_t>(v);
  return true;
}

// The environment and the state file's keys are read the one way the wall floor
// reads them (src/wall_floor.cpp): extractInt alone returns false both for "key
// not in the file" and for "key present but unreadable", and treating garble as
// absence would let a corrupted floor read as "no floor" (H-B2).
using wall_floor_detail::KeyRead;
const char *envOr(const char *name, const char *fallback) { return wall_floor_detail::EnvOr(name, fallback); }
KeyRead readStateKey(const std::string &s, const char *key, long long *out) {
  return wall_floor_detail::ReadStateKey(s, key, out);
}

// DC-10: the state file has TWO writers now — the version bump below and the
// node's wall floor. Each used to write its own literal object, which means
// either write erases the other's key, and an erased floor is
// indistinguishable from a first boot. Both writers go through this merged
// write: read what is there, overlay the one value being set, refuse to
// clobber anything that is present but unreadable.
bool writeStateMerged(const std::string &state_path,
                      const uint64_t *version, const int64_t *wall_ms0, long long policy = 0) {
  long long cur_version = -1;  // -1 = not present
  long long cur_wall = -1;
  std::error_code ec;
  if (std::filesystem::exists(state_path, ec)) {
    std::string s;
    if (!readFile(state_path, &s)) return false;
    long long v = 0;
    switch (readStateKey(s, "policy_floor", &v)) {
      case KeyRead::Ok:
        if (v < 1 || (version && policy < v)) return false;
        if (!version) policy = v;
        break;
      case KeyRead::Absent: break;
      case KeyRead::Error: return false;
    }
    switch (readStateKey(s, "last_version", &v)) {
      case KeyRead::Ok: cur_version = v; break;
      case KeyRead::Absent: break;
      case KeyRead::Error: return false;
    }
    switch (readStateKey(s, "wall_ms0", &v)) {
      case KeyRead::Ok: cur_wall = v; break;
      case KeyRead::Absent: break;
      case KeyRead::Error: return false;
    }
  }
  if (version != nullptr) cur_version = static_cast<long long>(*version);
  if (wall_ms0 != nullptr) cur_wall = *wall_ms0;
  std::ostringstream st;
  st << "{";
  bool first = true;
  if (cur_version >= 0) {
    st << "\n  \"last_version\": " << cur_version;
    first = false;
  }
  if (policy > 0) {
    st << (first ? "" : ",") << "\n  \"policy_floor\": " << policy;
    first = false;
  }
  if (cur_wall >= 0) {
    st << (first ? "" : ",") << "\n  \"wall_ms0\": " << cur_wall;
  }
  st << "\n}\n";
  return writeFileAtomic(state_path, st.str());
}

// `C16-C1` : 키 항목 배열 하나를 훑는다. `keys` 와
// `revoked_keys` 가 **같은 코드**로 읽히도록 뽑아냈다 — 두 벌로 두면 한쪽만
// 엄격해지는 날이 오고, 느슨해지는 쪽은 언제나 덜 쓰이는 쪽(폐기 목록)이다.
struct RawKeyEntry {
  std::string key_id;
  std::vector<unsigned char> pub;
  std::string role;
  bool role_present = false;
  DualTrust pin{};
  unsigned issuer_suite{1};
};

// Same length-prefixed material digest as Go crypto.TrustMaterialDigest.
std::string trustMaterialDigest(const std::vector<RawKeyEntry> &active,
                                const std::vector<RawKeyEntry> &revoked) {
  const char domain[]="pail.trust-material/v1";
  std::string raw(domain,sizeof domain); // includes exactly one NUL
  auto count=[&raw](uint64_t n){for(int shift=56;shift>=0;shift-=8)raw.push_back(static_cast<char>((n>>shift)&255));};
  auto text=[&](const std::string &s){count(s.size());raw.append(s);};
  for(const auto *group:{&active,&revoked}) {
    count(group->size());
    for(const auto &entry:*group) {
      text(entry.key_id);text(entry.role);count(entry.pub.size());
      raw.append(reinterpret_cast<const char*>(entry.pub.data()),entry.pub.size());
    }
  }
  return trustHash(reinterpret_cast<const unsigned char*>(raw.data()),raw.size());
}

// 원인별 계수(B6-2). "4개 중 3개를 읽었다"와 "3개를 다 읽었다"가 같은 결과를
// 내면 안 된다(`H-B2`).
struct EntryFaults {
  int key_id = 0, key_id_empty = 0, pubkey = 0, b64 = 0, pubkey_len = 0;
  int total() const { return key_id + key_id_empty + pubkey + b64 + pubkey_len; }
};

enum class ArrayScan { Ok, Absent, Malformed };

// 스캔은 배열 자신의 대괄호를 벗어나지 않는다(B6-2). 이름은 따옴표째 찾으므로
// `"keys"` 는 `"revoked_keys"` 안에서 걸리지 않는다 — `keys"` 앞이 '_' 라서.
// 이 성질은 우연이 아니라 요구사항이고, `C16-C7` 이 배열 순서를 뒤집어 잰다.
ArrayScan scanKeyArray(const std::string &s, const std::string &name,
                       std::vector<RawKeyEntry> *out, EntryFaults *faults) {
  const std::string needle = "\"" + name + "\"";
  const size_t name_pos = s.find(needle);
  if (name_pos == std::string::npos) return ArrayScan::Absent;
  // 이름 바로 뒤가 배열이어야 한다. `find('[', name_pos)` 만 쓰면 `"name": null`
  // 이 **다음 배열**을 자기 것으로 삼는다 — 이름을 실은 채 값이 배열이 아닌
  // 형태를 조용히 통과시키는 것이고, 그 통과의 결과는 남의 항목을 자기 목록에
  // 싣는 것이다. Go 쪽이 nil 슬라이스를 `null` 로 내보내면 실제로 일어난다.
  size_t p = s.find(':', name_pos + needle.size());
  if (p == std::string::npos) return ArrayScan::Malformed;
  ++p;
  while (p < s.size() && (s[p] == ' ' || s[p] == '\t' || s[p] == '\n' || s[p] == '\r')) ++p;
  if (p >= s.size() || s[p] != '[') return ArrayScan::Malformed;
  const size_t arr_start = p;
  const size_t arr_end = s.find(']', arr_start);
  if (arr_end == std::string::npos) return ArrayScan::Malformed;

  size_t pos = arr_start;
  while (true) {
    const size_t obj_start = s.find('{', pos);
    if (obj_start == std::string::npos || obj_start > arr_end) break;
    const size_t obj_end = s.find('}', obj_start);
    if (obj_end == std::string::npos || obj_end > arr_end) return ArrayScan::Malformed;
    pos = obj_end + 1;

    // 필드 읽기는 role 검사보다 먼저다: 잘못된 항목은 어떤 role 을 주장하든
    // 파일을 잘못된 것으로 만들고, 잘 읽히는지도 모르는 role 은 아무것도
    // 면제할 수 없다.
    RawKeyEntry e;
    std::string pub_b64;
    if (!extractString(s, obj_start, obj_end, "key_id", &e.key_id)) {
      ++faults->key_id;
      continue;
    }
    if (e.key_id.empty()) {
      ++faults->key_id_empty;
      continue;
    }
    if (!extractString(s, obj_start, obj_end, "ed25519_public_key_base64", &pub_b64)) {
      ++faults->pubkey;
      continue;
    }
    if (!b64Decode(pub_b64, &e.pub)) {
      ++faults->b64;
      continue;
    }
    if (e.pub.size() != crypto_sign_PUBLICKEYBYTES) {
      ++faults->pubkey_len;
      continue;
    }
    e.role_present = extractString(s, obj_start, obj_end, "role", &e.role);
    out->push_back(std::move(e));
  }
  return ArrayScan::Ok;
}

// `C16-C4`: 두 배열의 key_id 는 서로소여야 한다. 검사는 **role 여과 전, 날것의
// key_id 위에서** 한다 — 여과 뒤에 재면 `keys` 에 operator 로, `revoked_keys` 에
// issuer 로 같은 id 를 적는 형태가 조용히 통과한다.
//
// 겹침을 여기서 한 번 거부하기 때문에 검증기(`strict_verify.cpp`)는 순서만
// 정하면 된다. 양쪽에서 판정하면 같은 규칙이 두 자리에 살고, 한쪽만 고쳐지는
// 날이 온다.
bool keyIdsDisjoint(const std::vector<RawKeyEntry> &a, const std::vector<RawKeyEntry> &b) {
  for (const auto &x : a) {
    for (const auto &y : b) {
      if (x.key_id == y.key_id) return false;
    }
  }
  return true;
}

// ---------------------------------------------------------------------------------------
// SEC-H02 — reading the bundle by shape.
//
// The text search above finds a field wherever its name occurs; it cannot say that a
// member is one the format does not define, that a name occurs twice, or that an entry
// lacks a member. The bundle path needs all three (parity with the Go loader, which
// decodes strictly), so it walks the JSON instead: one object at a time, member names
// and the extent of each value. Still no general JSON library — just enough grammar
// to know where every value begins and ends.
// ---------------------------------------------------------------------------------------
struct JMember {
  std::string name;
  size_t begin = 0, end = 0;   // [begin, end) of the value
  char kind = '?';             // s string, n number, o object, a array, l literal
};

void jSkipWs(const std::string &s, size_t *p) {
  while (*p < s.size() && (s[*p] == ' ' || s[*p] == '\t' || s[*p] == '\n' || s[*p] == '\r')) ++*p;
}

// *p at the opening quote; leaves *p after the closing quote. Escapes are decoded so
// that a name or an identifier written with an escape is the same string as one
// written plainly. Surrogate pairs are not needed by this format and are refused.
bool jString(const std::string &s, size_t *p, std::string *out) {
  if (*p >= s.size() || s[*p] != '"') return false;
  ++*p;
  if (out) out->clear();
  while (*p < s.size()) {
    const unsigned char c = static_cast<unsigned char>(s[*p]);
    if (c == '"') { ++*p; return true; }
    if (c < 0x20) return false;
    if (c != '\\') { if (out) out->push_back(static_cast<char>(c)); ++*p; continue; }
    if (*p + 1 >= s.size()) return false;
    const char e = s[*p + 1];
    *p += 2;
    char plain = 0;
    switch (e) {
      case '"': plain = '"'; break;
      case '\\': plain = '\\'; break;
      case '/': plain = '/'; break;
      case 'b': plain = '\b'; break;
      case 'f': plain = '\f'; break;
      case 'n': plain = '\n'; break;
      case 'r': plain = '\r'; break;
      case 't': plain = '\t'; break;
      case 'u': {
        if (*p + 4 > s.size()) return false;
        unsigned v = 0;
        for (int i = 0; i < 4; ++i) {
          const char h = s[*p + i];
          v <<= 4;
          if (h >= '0' && h <= '9') v |= static_cast<unsigned>(h - '0');
          else if (h >= 'a' && h <= 'f') v |= static_cast<unsigned>(h - 'a' + 10);
          else if (h >= 'A' && h <= 'F') v |= static_cast<unsigned>(h - 'A' + 10);
          else return false;
        }
        *p += 4;
        if (v >= 0xD800 && v <= 0xDFFF) return false;
        if (out) {
          if (v < 0x80) out->push_back(static_cast<char>(v));
          else if (v < 0x800) { out->push_back(static_cast<char>(0xC0 | (v >> 6))); out->push_back(static_cast<char>(0x80 | (v & 0x3F))); }
          else { out->push_back(static_cast<char>(0xE0 | (v >> 12))); out->push_back(static_cast<char>(0x80 | ((v >> 6) & 0x3F))); out->push_back(static_cast<char>(0x80 | (v & 0x3F))); }
        }
        continue;
      }
      default: return false;
    }
    if (out) out->push_back(plain);
  }
  return false;
}

bool jValue(const std::string &s, size_t *p, char *kind, int depth);

bool jObject(const std::string &s, size_t *p, std::vector<JMember> *out, int depth) {
  if (depth > 8 || *p >= s.size() || s[*p] != '{') return false;
  ++*p;
  jSkipWs(s, p);
  if (*p < s.size() && s[*p] == '}') { ++*p; return true; }
  while (true) {
    jSkipWs(s, p);
    JMember m;
    if (!jString(s, p, &m.name)) return false;
    jSkipWs(s, p);
    if (*p >= s.size() || s[*p] != ':') return false;
    ++*p;
    jSkipWs(s, p);
    m.begin = *p;
    if (!jValue(s, p, &m.kind, depth + 1)) return false;
    m.end = *p;
    if (out) out->push_back(std::move(m));
    jSkipWs(s, p);
    if (*p >= s.size()) return false;
    if (s[*p] == ',') { ++*p; continue; }
    if (s[*p] == '}') { ++*p; return true; }
    return false;
  }
}

// Elements of an array as (begin, end, kind).
struct JElem { size_t begin = 0, end = 0; char kind = '?'; };

bool jArray(const std::string &s, size_t *p, std::vector<JElem> *out, int depth) {
  if (depth > 8 || *p >= s.size() || s[*p] != '[') return false;
  ++*p;
  jSkipWs(s, p);
  if (*p < s.size() && s[*p] == ']') { ++*p; return true; }
  while (true) {
    jSkipWs(s, p);
    JElem e;
    e.begin = *p;
    if (!jValue(s, p, &e.kind, depth + 1)) return false;
    e.end = *p;
    if (out) out->push_back(e);
    jSkipWs(s, p);
    if (*p >= s.size()) return false;
    if (s[*p] == ',') { ++*p; continue; }
    if (s[*p] == ']') { ++*p; return true; }
    return false;
  }
}

bool jValue(const std::string &s, size_t *p, char *kind, int depth) {
  if (*p >= s.size()) return false;
  const char c = s[*p];
  if (c == '"') { *kind = 's'; return jString(s, p, nullptr); }
  if (c == '{') { *kind = 'o'; return jObject(s, p, nullptr, depth); }
  if (c == '[') { *kind = 'a'; return jArray(s, p, nullptr, depth); }
  if (c == '-' || (c >= '0' && c <= '9')) {
    *kind = 'n';
    size_t q = *p;
    if (s[q] == '-') ++q;
    const size_t digits = q;
    while (q < s.size() && ((s[q] >= '0' && s[q] <= '9') || s[q] == '.' || s[q] == 'e' || s[q] == 'E' || s[q] == '+' || s[q] == '-')) ++q;
    if (q == digits) return false;
    *p = q;
    return true;
  }
  for (const char *lit : {"true", "false", "null"}) {
    const size_t n = std::strlen(lit);
    if (s.compare(*p, n, lit) == 0) { *kind = 'l'; *p += n; return true; }
  }
  return false;
}

// One whole document that is exactly one object: nothing but whitespace after it.
bool jDocument(const std::string &s, std::vector<JMember> *members) {
  size_t p = 0;
  jSkipWs(s, &p);
  if (!jObject(s, &p, members, 0)) return false;
  jSkipWs(s, &p);
  return p == s.size();
}

// Every member is one of `allowed` and no name occurs twice.
bool jOnly(const std::vector<JMember> &members, std::initializer_list<const char *> allowed) {
  for (size_t i = 0; i < members.size(); ++i) {
    bool known = false;
    for (const char *a : allowed) known = known || members[i].name == a;
    if (!known) return false;
    for (size_t j = 0; j < i; ++j) {
      if (members[j].name == members[i].name) return false;
    }
  }
  return true;
}

const JMember *jFind(const std::vector<JMember> &members, const char *name) {
  for (const auto &m : members) {
    if (m.name == name) return &m;
  }
  return nullptr;
}

bool jMemberString(const std::string &s, const JMember *m, std::string *out) {
  if (m == nullptr || m->kind != 's') return false;
  size_t p = m->begin;
  return jString(s, &p, out) && p == m->end;
}

// A plain integer (no fraction, no exponent), within long long.
bool jMemberInt(const std::string &s, const JMember *m, long long *out) {
  if (m == nullptr || m->kind != 'n') return false;
  const std::string text = s.substr(m->begin, m->end - m->begin);
  size_t i = (text[0] == '-') ? 1 : 0;
  if (i == text.size()) return false;
  for (; i < text.size(); ++i) {
    if (text[i] < '0' || text[i] > '9') return false;
  }
  errno = 0;
  const long long v = std::strtoll(text.c_str(), nullptr, 10);
  if (errno != 0) return false;
  *out = v;
  return true;
}

// Entry faults of the bundle path: the five read faults of the unsigned path plus the
// three the shape reading can tell (SEC-H02).
struct BundleEntryFaults {
  int pq = 0;
  EntryFaults read;
  int role = 0, duplicate = 0, field = 0;
  int total() const { return read.total() + role + duplicate + field; }
  std::string reason() const {
    return "ERR_KEYRING_ENTRY:key_id=" + std::to_string(read.key_id) +
           ",key_id_empty=" + std::to_string(read.key_id_empty) +
           ",pubkey=" + std::to_string(read.pubkey) +
           ",b64=" + std::to_string(read.b64) +
           ",pubkey_len=" + std::to_string(read.pubkey_len) +
           ",role=" + std::to_string(role) +
           ",duplicate=" + std::to_string(duplicate) +
           ",field=" + std::to_string(field);
  }
};

// One key list of a payload, by shape. Returns false when the member is not an array of
// objects at all (a payload fault); entry faults are counted, not returned.
bool validPQId(const std::string &id) {
  return !id.empty() && id.size()<=64 && id.find_first_not_of(
      "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")==std::string::npos;
}

bool bundleKeyList(const std::string &p, const JMember *list, std::vector<RawKeyEntry> *out,
                   BundleEntryFaults *faults, long long policy) {
  if (list == nullptr || list->kind != 'a') return false;
  std::vector<JElem> elems;
  size_t pos = list->begin;
  if (!jArray(p, &pos, &elems, 1)) return false;
  for (const auto &el : elems) {
    if (el.kind != 'o') return false;
    std::vector<JMember> m;
    size_t q = el.begin;
    if (!jObject(p, &q, &m, 2)) return false;
    if (!(policy ? jOnly(m, {"key_id", "ed25519_public_key_base64", "role", "ed_generation",
                            "ml_generation", "ml_key_id", "mldsa65_spki_base64"})
                 : jOnly(m, {"key_id", "ed25519_public_key_base64", "role"}))) { ++faults->field; continue; }
    RawKeyEntry e;
    std::string pub_b64;
    if (!jMemberString(p, jFind(m, "key_id"), &e.key_id)) { ++faults->read.key_id; continue; }
    if (e.key_id.empty()) { ++faults->read.key_id_empty; continue; }
    if (!jMemberString(p, jFind(m, "ed25519_public_key_base64"), &pub_b64)) { ++faults->read.pubkey; continue; }
    if (!b64Decode(pub_b64, &e.pub)) { ++faults->read.b64; continue; }
    if (e.pub.size() != crypto_sign_PUBLICKEYBYTES) { ++faults->read.pubkey_len; continue; }
    e.role_present = jMemberString(p, jFind(m, "role"), &e.role);
    // An entry without a role used to become an issuer key. In a root-signed bundle that
    // default carries the root's authority, so the absence is a fault of the bundle.
    if (!e.role_present || e.role.empty()) { ++faults->role; continue; }
    if (policy && (e.role == "issuer" || jFind(m,"ed_generation") || jFind(m,"ml_generation") ||
                   jFind(m,"ml_key_id") || jFind(m,"mldsa65_spki_base64"))) {
      long long ed=0, ml=0;
      std::string id, encoded;
      std::vector<unsigned char> der;
      auto decodeIssuer = [&]() {
        size_t size = 1974;
#ifdef PAIL_TEST_AG1
        // RFC 9881 SPKI sizes select a parser, never a policy.
        if (encoded.size() == 1780) { size = 1334; e.issuer_suite = 2; }
        if (encoded.size() == 3488) { size = 2614; e.issuer_suite = 3; }
#endif
        if (encoded.size() != 4*((size+2)/3) || !b64Decode(encoded,&der) || der.size()!=size) return false;
        std::string_view key(reinterpret_cast<const char *>(der.data()),der.size());
#ifdef PAIL_TEST_AG1
        if (e.issuer_suite != 1) return trialIssuerKey && trialIssuerKey(key, e.issuer_suite);
#endif
        return bundlePQCheck(key,{},{});
      };
      if (!jMemberInt(p,jFind(m,"ed_generation"),&ed) || ed<1 ||
          !jMemberInt(p,jFind(m,"ml_generation"),&ml) || ml<1 ||
          !jMemberString(p,jFind(m,"ml_key_id"),&id) || !validPQId(id) || !validPQId(e.key_id) ||
          !jMemberString(p,jFind(m,"mldsa65_spki_base64"),&encoded) || !decodeIssuer()) {
        ++faults->pq; continue;
      }
      e.pin = {uint64_t(policy),uint64_t(ed),uint64_t(ml),e.key_id,id,std::string(der.begin(),der.end())};
    }
    bool dup = false;
    for (const auto &seen : *out) dup = dup || seen.key_id == e.key_id;
    if (dup) { ++faults->duplicate; continue; }
    out->push_back(std::move(e));
  }
  return true;
}

// What a bundle says, once its root signature and its shape are accepted.
struct ParsedBundle {
  std::string payload_hash;
  long long policy = 0;
  std::string raw;                       // the bundle file bytes
  uint64_t version = 0;
  long long expires = 0;
  std::vector<RawKeyEntry> active, revoked;
};

// Root signature over the exact payload bytes, then the shape. Empty return = accepted.
std::string parseBundle(const std::string &s, const std::vector<unsigned char> &root_pub, ParsedBundle *out, const std::string &pqRoot) {
  // The version is probed leniently BEFORE the strict reading: a bundle of another
  // schema version must be refused as that, or "move to the next version" turns into
  // "unknown member" and the reason no longer says which rule refused.
  long long schema = 0;
  if (!extractInt(s, 0, s.size(), "schema_version", &schema) || (schema != 1 && !(schema == 2 && bundlePQCheck))) return "ERR_BUNDLE_SCHEMA";

  // The envelope is the part transport can touch: a member outside the signature must
  // not ride along, and nothing may follow the object.
  std::vector<JMember> env;
  if (!jDocument(s, &env) || !(schema == 2 ? env.size()==6 && jOnly(env, {"schema_version", "payload_b64", "root_key_id", "root_sig_b64", "root_pq_key_id", "root_pq_sig_b64"}) : jOnly(env, {"schema_version", "payload_b64", "root_key_id", "root_sig_b64"}))) return "ERR_BUNDLE_PARSE";
  std::string payload_b64, sig_b64;
  if (!jMemberString(s, jFind(env, "payload_b64"), &payload_b64) ||
      !jMemberString(s, jFind(env, "root_sig_b64"), &sig_b64)) return "ERR_BUNDLE_PARSE";
  std::vector<unsigned char> payload, sig;
  if (!b64Decode(payload_b64, &payload) || !b64Decode(sig_b64, &sig)) return "ERR_BUNDLE_PARSE";
  if (sig.size() != crypto_sign_BYTES) return "ERR_BUNDLE_SIG";

  // 1) Root signature over the exact payload bytes (no re-serialization).
  if (crypto_sign_ed25519_verify_detached(sig.data(), payload.data(), payload.size(), root_pub.data()) != 0) return "ERR_BUNDLE_SIG";

  // Payload (only trusted after the signature check above).
  const std::string p(payload.begin(), payload.end());
  out->payload_hash = trustHash(payload.data(),payload.size());
  if (schema == 2) {
    std::string id, encoded;
    long long exact=0;
    if (!jMemberInt(s,jFind(env,"schema_version"),&exact) || exact!=2 ||
        !jMemberString(s,jFind(env,"root_key_id"),&id) || !validPQId(id) ||
        !jMemberString(s,jFind(env,"root_pq_key_id"),&id) || !validPQId(id)) return "ERR_BUNDLE_PARSE";
    if (pqRoot.size()!=1974 || !bundlePQCheck(pqRoot,{},{})) return "ERR_BUNDLE_PQ_ROOT";
    std::vector<unsigned char> signature;
    if (!jMemberString(s,jFind(env,"root_pq_sig_b64"),&encoded) || encoded.size()!=4412 ||
        !b64Decode(encoded,&signature) || signature.size()!=3309 ||
        !bundlePQCheck(pqRoot,"pail-keyring-bundle:v2:"+p,
                       std::string_view(reinterpret_cast<const char *>(signature.data()),signature.size())))
      return "ERR_BUNDLE_PQ_SIG";
  }
  std::vector<JMember> pm;
  if (!jDocument(p, &pm)) return "ERR_BUNDLE_PAYLOAD";
  if (schema == 2) {
    if (!jOnly(pm,{"bundle_version","issued_at_unix","expires_at_unix","keys","revoked_keys","policy_generation"})) return "ERR_BUNDLE_PAYLOAD";
    if (!jMemberInt(p,jFind(pm,"policy_generation"),&out->policy) || out->policy<1) return "ERR_BUNDLE_POLICY_GENERATION";
  } else if (!jOnly(pm, {"bundle_version", "issued_at_unix", "expires_at_unix", "keys", "revoked_keys"})) return "ERR_BUNDLE_PAYLOAD";
  long long version_ll = 0, expires = 0;
  if (!jMemberInt(p, jFind(pm, "bundle_version"), &version_ll) || version_ll < 1) return "ERR_BUNDLE_PAYLOAD";
  if (!jMemberInt(p, jFind(pm, "expires_at_unix"), &expires) || expires <= 0) return "ERR_BUNDLE_PAYLOAD";

  // `C16-C2`: 폐기 목록은 **서명된 payload 안에서** 실린다. 서명 밖에 두면 폐기를 지우는
  // 것이 서명을 깨지 않고, 공격자가 붙일 수 없는 것이 아니라 뗄 수 있는 것이 된다.
  BundleEntryFaults faults;
  std::vector<RawKeyEntry> active, revoked;
  if (!bundleKeyList(p, jFind(pm, "keys"), &active, &faults, out->policy)) return "ERR_BUNDLE_PAYLOAD";
  if (const JMember *rv = jFind(pm, "revoked_keys")) {
    // `"revoked_keys": null` is what a Go writer emits for a nil slice; it means "none".
    if (!(rv->kind == 'l' && p.compare(rv->begin, rv->end - rv->begin, "null") == 0) &&
        !bundleKeyList(p, rv, &revoked, &faults, out->policy)) return "ERR_BUNDLE_PAYLOAD";
  }
  if (faults.pq) return "ERR_KEYRING_ENTRY:pq=" + std::to_string(faults.pq);
  if (faults.total() > 0) return faults.reason();
  if (active.empty()) return "ERR_BUNDLE_PAYLOAD";
  if (!keyIdsDisjoint(active, revoked)) return "ERR_KEYRING_REVOKED_OVERLAP";

  out->raw = s;
  out->version = static_cast<uint64_t>(version_ll);
  out->expires = expires;
  out->active = std::move(active);
  out->revoked = std::move(revoked);
  return "";
}

// The validity ceiling in seconds. `declared` < 0 reads the environment (once per
// keyring: the caller records the result). Returns false with *reason on a refusal.
bool resolveCeiling(long long declared, bool require_declared, long long *out, std::string *reason) {
  if (declared > 0) { *out = declared; return true; }
  const char *raw = std::getenv("PAIL_KEYRING_MAX_LIFETIME_SEC");
  if (raw == nullptr || raw[0] == '\0') {
    if (raw == nullptr && !require_declared) { *out = 86400; return true; }  // C++ compatibility default (dev, direct callers)
    if (raw == nullptr) { *reason = "ERR_BUNDLE_POLICY"; return false; }     // production: an undeclared ceiling is not a ceiling
  }
  bool digits = *raw != '\0';
  for (const char *c = raw; *c; ++c) digits = digits && *c >= '0' && *c <= '9';
  char *end = nullptr; errno = 0;
  const long long value = std::strtoll(raw, &end, 10);
  // Keep the value representable by the Go duration used by the peer loader.
  if (!digits || errno == ERANGE || end == raw || *end || value <= 0 ||
      value > std::numeric_limits<int64_t>::max() / 1000000000LL) {
    *reason = "ERR_BUNDLE_POLICY";
    return false;
  }
  *out = value;
  return true;
}

// P1: domain, KM2 payload SHA256, generation, suite, ceiling, scope, Ed25519 signature.
struct PolicyLock {
  int fd = -1;
  ~PolicyLock() { if (fd >= 0) close(fd); }
};

// Lock the stable sidecar, never the atomically replaced state inode. The caller
// keeps this lock outside the policy-floor lock until persistence is complete.
bool cutoverTarget(const std::string &path, PolicyLock &lock, std::string &target) {
  const std::filesystem::path file(path);
  if (!file.is_absolute() || file.filename().empty()) return false;
  PolicyLock dir, state;
  dir.fd = open(file.parent_path().c_str(), O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
  struct stat st{};
  if (dir.fd < 0 || fstat(dir.fd, &st) || (st.st_mode & 0022)) return false;
  auto openPrivate = [&](const std::string &name, PolicyLock &handle) {
    handle.fd = openat(dir.fd, name.c_str(), O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    return handle.fd >= 0 && !fstat(handle.fd, &st) && S_ISREG(st.st_mode) &&
           st.st_nlink == 1 && (st.st_mode & 07777) == 0600;
  };
  const auto name = file.filename().string();
  if (!openPrivate(name + ".lock", lock) || flock(lock.fd, LOCK_SH) ||
      !openPrivate(name, state) || st.st_size < 1 || st.st_size > 137) return false;
  char buf[138];
  const auto n = read(state.fd, buf, sizeof buf);
  if (n != st.st_size || buf[n-1] != '\n') return false;
  const std::string line(buf, n-1);
  auto digest = [](const std::string &s) {
    return s.size() == 64 && s.find_first_not_of("0123456789abcdef") == std::string::npos;
  };
  if (line.compare(0,5,"OPEN ") == 0) {
    target = line.substr(5);
    return digest(target);
  }
  const bool switching = line.compare(0,7,"SWITCH ") == 0;
  if (!switching && line.compare(0,6,"DRAIN ") != 0) return false;
  const size_t start = switching ? 7 : 6;
  if (line.size() != start + 129 || line[start+64] != ' ') return false;
  const auto old = line.substr(start,64), next = line.substr(start+65);
  if (!digest(old) || !digest(next) || old == next) return false;
  target = switching ? next : old;
  return true;
}

bool checkAuthorization(const TrustSource &src, const ParsedBundle &b,
                        PolicyLock &guard, PolicyLock &lock, std::string &update, std::string &advance, unsigned &limit, unsigned &suite) {
  std::string target;
  if (!src.ag1_cutover.empty() && !cutoverTarget(src.ag1_cutover, guard, target)) return false;
  if (src.ag1_path.empty()) return target.empty();
  if (b.policy < 1 || src.ag1_authority.size() != 32 || src.ag1_authority == src.root_pub) return false;
  for (auto list : {&b.active, &b.revoked})
    for (const auto &entry : *list) if (entry.pub == src.ag1_authority) return false;
  const bool external = !src.ag1_floor.empty();
  if (external) {
    namespace fs = std::filesystem;
    fs::path file(src.ag1_floor);
    struct stat dir{}, st{};
    if (!file.is_absolute() || stat(file.parent_path().c_str(), &dir) ||
        (dir.st_mode & 0022) || lstat(file.c_str(), &st) || !S_ISREG(st.st_mode) ||
        st.st_nlink != 1 || (st.st_mode & 0022)) return false;
    for (const auto *local : {&src.ag1_state, &src.state_path, &src.ag1_path}) {
      auto parent = fs::path(*local).parent_path();
      std::error_code ec;
      if (fs::equivalent(file.parent_path(), parent.empty() ? "." : parent, ec) || ec) return false;
    }
  } else if (src.require_state) return false;
  const auto &anchor = external ? src.ag1_floor : src.ag1_state;
  if (!target.empty()) {
    // Do not take an exclusive lock on our own shared sidecar, even via an alias.
    struct stat held{}, other{};
    if (fstat(guard.fd, &held) ||
        (!stat((anchor + ".lock").c_str(), &other) && held.st_dev == other.st_dev && held.st_ino == other.st_ino)) return false;
  }
  lock.fd = open((anchor + ".lock").c_str(), O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC, 0600);
  if (lock.fd < 0 || flock(lock.fd, LOCK_EX)) return false;
  const std::string domain = "PAIL-AG1-P1:";
  const size_t offset = domain.size() + 32;
  const size_t n = offset + 14 + src.ag1_scope.size();
  auto verify = [&](const std::string &path, std::string &record, uint64_t &generation) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(std::filesystem::symlink_status(path,ec)) || ec) return false;
    std::ifstream in(path,std::ios::binary);
    record.resize(n + 65);
    in.read(record.data(),record.size());
    if (!in.eof() || in.bad() || size_t(in.gcount()) != n+64) return false;
    record.resize(n+64);
    auto data = reinterpret_cast<const unsigned char *>(record.data());
    if (record.compare(0,domain.size(),domain) || record.compare(offset+14,src.ag1_scope.size(),src.ag1_scope) ||
        crypto_sign_ed25519_verify_detached(data+n,data,n,src.ag1_authority.data())) return false;
    auto number = [&](size_t start,size_t count) {
      uint64_t v=0;
      for (size_t i=0;i<count;++i) v=(v<<8)|data[offset+start+i];
      return v;
    };
    generation = number(0,8);
    limit = number(10,4);
    suite = number(8,2);
#ifdef PAIL_TEST_AG1
    if (suite < 1 || suite > 3) return false;
#else
    if (suite != 1) return false;
#endif
    return generation && limit && limit<=8192;
  };
  std::string prior, candidate, committed;
  uint64_t floor, generation, highest = 0;
  if (external && !verify(src.ag1_floor,committed,highest)) return false;
  if (!verify(src.ag1_state,prior,floor) || !verify(src.ag1_path,candidate,generation) ||
      generation != uint64_t(b.policy) || generation < floor) return false;
  char hex[65];
  sodium_bin2hex(hex,sizeof hex,reinterpret_cast<const unsigned char *>(candidate.data()+domain.size()),32);
  if (b.payload_hash != hex) return false;
  if (!target.empty() && trustHash(reinterpret_cast<const unsigned char *>(candidate.data()),
                                   candidate.size()) != target) return false;
  if (generation == floor && prior != candidate) return false;
  if (external) {
    if (highest < floor || generation < highest || (generation == highest && candidate != committed) ||
        (floor == highest && prior != committed)) return false;
    if (generation > highest) advance = candidate;
  }
  if (generation > floor) update = candidate;
  return true;
}

// Floor, expiry, ceiling, persistence — everything after the bundle's own content is
// accepted — and the keyring built from it. Empty *reason = accepted (ERR_KEYRING_EMPTY
// is the one reason that comes WITH an accepted keyring: signed, in force, no issuer key).
Keyring acceptBundle(const ParsedBundle &b, const std::vector<unsigned char> &root_pub, const TrustSource &src,
                     std::string *reason) {
  Keyring kr;
  *reason = "";

  PolicyLock guard, lock;
  std::string update, advance;
  if (!checkAuthorization(src,b,guard,lock,update,advance,kr.ag1_limit,kr.ag1_suite)) {
    *reason = "ERR_DUAL_CONFIG";
    return {};
  }
  // Without P1 the default stays A, even in trial builds. Check before advancing either floor.
  for (const auto *list : {&b.active, &b.revoked}) {
    for (const auto &entry : *list) {
      if (!entry.pin.ml_der.empty() && entry.issuer_suite != kr.ag1_suite) {
        *reason = "ERR_DUAL_CONFIG";
        return {};
      }
    }
  }
  // 2) Monotonic version (rollback defense). Strictly-smaller versions are rejected; the
  // SAME version must load — a plain restart re-reads the unchanged bundle (equal-version
  // reload is not a rollback; content is fixed by the root signature).
  std::error_code ec;
  if (src.require_state && !std::filesystem::exists(src.state_path, ec)) {
    // SEC-H02: in production a missing state file is not a first load. Reading it as one
    // lets a lost state directory bring back a bundle from before a revocation; a first
    // install writes the floor explicitly (pail-keyring-sign init-floor). Nothing is
    // created here — a refusal that leaves a state file behind would pass the next start.
    *reason = "ERR_BUNDLE_STATE:missing";
    return kr;
  }
  uint64_t last = 0;
  if (!readBundleState(src.state_path, &last)) { *reason = "ERR_BUNDLE_STATE"; return kr; }
  long long floor = 0;
  if (last || std::filesystem::exists(src.state_path, ec)) {
    std::string state;
    if (!readFile(src.state_path, &state)) { *reason = "ERR_BUNDLE_STATE"; return kr; }
    long long wall = 0;
    if (!src.ag1_path.empty() && readStateKey(state,"wall_ms0",&wall) == KeyRead::Error) {
      *reason = "ERR_BUNDLE_STATE"; return {};
    }
    const auto status = readStateKey(state,"policy_floor",&floor);
    if (status == KeyRead::Error || (status == KeyRead::Ok && floor < 1)) {
      *reason = "ERR_BUNDLE_STATE"; return kr;
    }
  }
  if (b.policy < floor || b.version < last) { *reason = "ERR_BUNDLE_ROLLBACK"; return kr; }

  // 3) Expiry and the declared remaining-validity ceiling. Like Go's BundlePolicy, this
  // measures expires-now at LOAD time, not bundle age.
  const auto now = static_cast<long long>(std::time(nullptr));
  if (now < 0) { *reason = "ERR_BUNDLE_CLOCK"; return kr; }
  if (now >= b.expires) { *reason = "ERR_BUNDLE_EXPIRED"; return kr; }
  long long max_remaining = 0;
  if (!resolveCeiling(src.max_remaining_sec, src.require_declared_ceiling, &max_remaining, reason)) return kr;
  if (b.expires - now > max_remaining) { *reason = "ERR_BUNDLE_LIFETIME"; return kr; }

  // The signed floor is the commit point. Re-sync even on equal retries:
  // the previous rename may have succeeded while directory sync failed.
  if ((!advance.empty() && !writeFileAtomic(src.ag1_floor,advance)) ||
      (advance.empty() && !src.ag1_floor.empty() && !syncParent(src.ag1_floor)) ||
      (!update.empty() && !writeFileAtomic(src.ag1_state,update))) {
    *reason = "ERR_DUAL_CONFIG";
    return {};
  }
  // Rebuild only lagging projections, preserving the independent wall floor.
  if (b.version > last || b.policy > floor) {
    uint64_t v = b.version;
    if (!writeStateMerged(src.state_path, &v, nullptr, b.policy)) { *reason = "ERR_BUNDLE_STATE"; return {}; }
  }

  // A token trust anchor is an entry whose role is exactly "issuer". Every other role —
  // operator, burst, the reserved journal/anchor, one this reader does not know — is
  // part of the signed material and trusted for nothing here.
  for (const auto &e : b.active) {
    if (e.role == "issuer") kr.pubkeys[e.key_id] = e.pub;
  }
  for (const auto &e : b.revoked) {
    if (e.role == "issuer") kr.revoked[e.key_id] = e.pub;
  }
  kr.bundle_schema = b.policy ? 2 : 1;
  kr.policy_generation = b.policy;
  if (b.policy) {
    for (auto list : {&b.active, &b.revoked})
      for (const auto &e : *list)
        if (e.role == "issuer") kr.dual_pins.emplace(e.key_id,e.pin);
  }
  kr.bundle_version = b.version;
  kr.expires_at_unix = b.expires;
  kr.source = src;
  kr.source.max_remaining_sec = max_remaining;

  if (kr.pubkeys.size() + kr.revoked.size() <= 128 && !kr.pubkeys.empty()) {
    std::ostringstream metadata;
    metadata << "{\"schema_version\":1,\"loaded_mode\":\"bundle\",\"load_verdict\":\"LOADED\","
             << "\"bundle_sha256\":\"" << trustHash(reinterpret_cast<const unsigned char*>(b.raw.data()),b.raw.size())
             << "\",\"root_fingerprint_sha256\":\"" << trustHash(root_pub.data(),root_pub.size())
             << "\",\"material_digest_sha256\":\"" << trustMaterialDigest(b.active,b.revoked)
             << "\",\"max_bundle_version_decimal\":\"" << std::numeric_limits<long long>::max()
             << "\",\"bundle_version\":" << b.version << ",\"expires_at_unix\":" << b.expires
             << ",\"loaded_at_unix\":" << now << ",\"max_remaining_seconds\":" << max_remaining
             << ",\"role_fingerprints\":[";
    bool first=true;
    for(const auto &entry:kr.pubkeys){
      if(!first)metadata << ',';
      first=false;
      metadata << "{\"role\":\"issuer\",\"fingerprint_sha256\":\""
               << trustHash(entry.second.data(),entry.second.size()) << "\"}";
    }
    metadata << "]}";
    kr.loaded_trust_json=metadata.str();
  }

  if (kr.pubkeys.empty()) {
    // Signed + accepted but carries no issuer keys — the gate has no trust anchor and
    // will fail closed at token verification.
    *reason = "ERR_KEYRING_EMPTY";
  }
  return kr;
}

// The whole load from a path: read, parse, accept.
Keyring loadBundleFrom(TrustSource src, std::string *reason) {
  if (bundlePQCheck) {
    if (const char *file = std::getenv("PAIL_ROOT_PQ_PUBKEY_FILE")) {
      std::ifstream in(file,std::ios::binary);
      char bytes[2635];
      in.read(bytes,sizeof(bytes));
      if (in.eof() && !in.bad()) {
        std::string key(bytes,in.gcount());
        if (key.size()==1974) src.pq_root = key;
        else {
          if (!key.empty() && key.back()=='\n') key.pop_back();
          if (!key.empty() && key.back()=='\r') key.pop_back();
          std::vector<unsigned char> decoded;
          if (key.size()==2632 && b64Decode(key,&decoded) && decoded.size()==1974)
            src.pq_root.assign(decoded.begin(),decoded.end());
        }
      }
    }
  }
  std::string local;
  if (reason == nullptr) reason = &local;
  *reason = "";
  if (sodium_init() < 0) { *reason = "ERR_CRYPTO_INIT"; return Keyring{}; }
  if (src.root_pub.size() != crypto_sign_PUBLICKEYBYTES) { *reason = "ERR_ROOT_PUBKEY"; return Keyring{}; }
  std::string s;
  if (!readFile(src.bundle_path, &s)) { *reason = "ERR_BUNDLE_READ"; return Keyring{}; }
  ParsedBundle parsed;
  *reason = parseBundle(s, src.root_pub, &parsed, src.pq_root);
  if (!reason->empty()) return Keyring{};
  return acceptBundle(parsed, src.root_pub, src, reason);
}

}  // namespace

Keyring LoadKeyringJSON(const std::string &path, std::string *reason) {
  Keyring kr;
  if (reason) *reason = "";

  std::string s;
  if (!readFile(path, &s)) {
    if (reason) *reason = "ERR_KEYRING_READ";
    return kr;
  }

  // Minimal JSON extraction without a full JSON parser.
  // Expected fixed format (M9 adds optional "role"):
  // {"keys":[{"key_id":"...","ed25519_public_key_base64":"...","role":"issuer"|"operator"}, ...]}
  // Entries are flat objects; we parse each {...} block independently.
  // SECURITY (LLD-v2 §7.2): only role=="issuer" (or absent, backward compat)
  // may become a token trust anchor — an operator key in the keyring must NOT
  // be able to sign tokens.
  // B6-2 : bound the scan to the "keys" array, the same way
  // the bundle parser below does. Without the bound, any object elsewhere in
  // the file is read as an entry — harmless while bad entries were skipped,
  // but once they reject it would turn a valid keyring into a refusal, and a
  // gate that cannot be satisfied is a wall.
  //
  // B6-2: read failures are counted by cause and reject the whole file.
  // "3 of 4 entries were read" and "all 3 entries were read" must not produce
  // the same result (H-B2). A non-issuer entry is NOT a read failure: it is a
  // well-formed entry that is not a token trust anchor, and counting it would
  // make this refuse the shipped 4-entry keyring on every boot.
  EntryFaults faults;
  std::vector<RawKeyEntry> active, revoked;
  if (scanKeyArray(s, "keys", &active, &faults) != ArrayScan::Ok) {
    if (reason) *reason = "ERR_KEYRING_PAYLOAD";
    return kr;
  }
  // `C16-C1`: `revoked_keys` 는 없어도 된다 — 폐기가 하나도 없는 배치가 정상이고,
  // 부재를 오류로 읽으면 오늘 배포된 keyring.json 이 부팅마다 거부된다.
  if (scanKeyArray(s, "revoked_keys", &revoked, &faults) == ArrayScan::Malformed) {
    if (reason) *reason = "ERR_KEYRING_PAYLOAD";
    return kr;
  }

  if (faults.total() > 0) {
    // Per-cause counts, not a single tally: the operator has to be able to see
    // which entry is wrong to fix it, and a bare "rejected" sends them reading
    // the whole file.
    kr.pubkeys.clear();
    if (reason) {
      *reason = "ERR_KEYRING_ENTRY:key_id=" + std::to_string(faults.key_id) +
                ",key_id_empty=" + std::to_string(faults.key_id_empty) +
                ",pubkey=" + std::to_string(faults.pubkey) +
                ",b64=" + std::to_string(faults.b64) +
                ",pubkey_len=" + std::to_string(faults.pubkey_len);
    }
    return kr;
  }

  if (!keyIdsDisjoint(active, revoked)) {
    kr.pubkeys.clear();
    if (reason) *reason = "ERR_KEYRING_REVOKED_OVERLAP";
    return kr;
  }

  // 두 목록 모두 issuer(또는 role 부재)만 담는다. 게이트의 키맵은 토큰 신뢰
  // 앵커의 거울이므로, operator 키의 폐기가 여기 실리면 토큰 검증이 자기와
  // 무관한 이름을 알게 된다 — 활성 operator 키가 여기 없는 것과 같은 이유다.
  for (const auto &e : active) {
    if (e.role_present && e.role != "issuer") continue;
    kr.pubkeys[e.key_id] = e.pub;
  }
  for (const auto &e : revoked) {
    if (e.role_present && e.role != "issuer") continue;
    kr.revoked[e.key_id] = e.pub;
  }

  if (kr.pubkeys.empty()) {
    if (reason) *reason = "ERR_KEYRING_EMPTY";
  }
  return kr;
}

bool ReadRootPubFile(const std::string &path,
                     std::vector<unsigned char> *out,
                     std::string *reason) {
  if (reason) *reason = "";
  std::string s;
  if (!readFile(path, &s)) {
    if (reason) *reason = "ERR_ROOT_PUBKEY";
    return false;
  }
  // Tolerate surrounding whitespace/newline (parity with Go decodeRootPub).
  size_t b = 0, e = s.size();
  while (b < e && (s[b] == ' ' || s[b] == '\t' || s[b] == '\n' || s[b] == '\r')) ++b;
  while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\n' || s[e - 1] == '\r')) --e;
  if (!b64Decode(s.substr(b, e - b), out) || out->size() != crypto_sign_PUBLICKEYBYTES) {
    if (reason) *reason = "ERR_ROOT_PUBKEY";
    return false;
  }
  return true;
}

Keyring LoadKeyringBundle(const std::string &bundle_path,
                          const std::vector<unsigned char> &root_pub,
                          const std::string &state_path,
                          std::string *reason) {
  // The path-taking door: the caller names the files, and the two production rules of
  // the environment selector (LoadTrustedKeyring) are not applied.
  TrustSource src;
  src.bundle_path = bundle_path;
  src.state_path = state_path;
  src.root_pub = root_pub;
  return loadBundleFrom(src, reason);
}

TrustApplyResult ApplyPlacedBundle(Keyring *current) {
  TrustApplyResult r;
  if (current == nullptr) return r;
  r.version = current->bundle_version;
  r.expires_at_unix = current->expires_at_unix;
  const TrustSource src = current->source;
  if (src.bundle_path.empty()) return r;   // not bundle trust: nothing is ever placed for it

  auto refused = [&r](const std::string &why) {
    r.outcome = TrustApply::Refused;
    r.reason = why;
    return r;
  };
  if (sodium_init() < 0) return refused("ERR_CRYPTO_INIT");
  std::string s;
  if (!readFile(src.bundle_path, &s)) return refused("ERR_BUNDLE_READ");
  ParsedBundle parsed;
  const std::string parse_reason = parseBundle(s, src.root_pub, &parsed, src.pq_root);
  if (!parse_reason.empty()) return refused(parse_reason);

  // The same version is the version in force, whatever its content: a restart on an
  // unchanged bundle is a no-op, and so is this. (Two different bundles under one
  // version are the root signer's mistake; the one that was loaded first stays.)
  if (static_cast<uint64_t>(parsed.policy) < current->policy_generation) return refused("ERR_BUNDLE_ROLLBACK");
  if (parsed.version == current->bundle_version) {
    if (!src.ag1_cutover.empty()) {
      PolicyLock guard, lock;
      std::string update, advance;
      unsigned limit = 0, suite = 0;
      if (!checkAuthorization(src, parsed, guard, lock, update, advance, limit, suite) ||
          !update.empty() || !advance.empty()) return refused("ERR_DUAL_CONFIG");
    }
    return r;
  }
  // Below the version in force. The floor in the state file says the same; this line
  // keeps the answer right when that file is not the only thing that moved.
  if (parsed.version < current->bundle_version) return refused("ERR_BUNDLE_ROLLBACK");

  std::string reason;
  Keyring next = acceptBundle(parsed, src.root_pub, src, &reason);
  // ERR_KEYRING_EMPTY comes with an accepted keyring: a signed, higher-version bundle
  // that names no issuer key. Applying it is the point — revoking the last issuer key
  // means "refuse every token", and keeping the old keys would mean the opposite.
  if (!reason.empty() && reason != "ERR_KEYRING_EMPTY") return refused(reason);
  *current = std::move(next);
  r.outcome = TrustApply::Applied;
  r.reason = reason;
  r.version = current->bundle_version;
  r.expires_at_unix = current->expires_at_unix;
  return r;
}

// KeyringStatePathFromEnv, CheckWallFloor and WallFloorRewoundAtStart: src/wall_floor.cpp.

bool PersistWallFloor(const std::string &state_path, int64_t wall_ms) {
  if (wall_ms < 0) return false;
  return writeStateMerged(state_path, nullptr, &wall_ms);
}

// A single bounded record. An explicitly empty path never means opt-out.
static bool readDualTrust(const char *path, DualTrust *d) {
  if (!*path) return false;
  std::ifstream f(path, std::ios::binary);
  char buf[4097];
  f.read(buf, sizeof buf);
  if (!f.eof() || f.bad() || !f.gcount()) return false;
  std::string line(buf, f.gcount());
  if (line.back() == '\n') line.pop_back();
  std::istringstream in(line);
  auto number = [&](uint64_t &value) {
    std::string field;
    if (!std::getline(in, field, ':')) return false;
    const auto end = field.data() + field.size();
    const auto r = std::from_chars(field.data(), end, value);
    return r.ec == std::errc{} && r.ptr == end && value != 0;
  };
  auto id = [&](std::string &s) {
    return std::getline(in, s, ':') && !s.empty() && s.size() <= 64 &&
      s.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") == std::string::npos;
  };
  std::string encoded;
  std::vector<unsigned char> der;
  if (!number(d->policy) || !number(d->ed_generation) || !number(d->ml_generation) ||
      !id(d->ed_id) || !id(d->ml_id) || !std::getline(in, encoded, ':') || !in.eof() ||
      !b64Decode(encoded, &der)) return false;
  // RFC 9881: canonical ML-DSA-65 SPKI, absent parameters, 1952 key bytes.
  // Validate the same local format even on builds without OpenSSL.
  constexpr unsigned char prefix[] = {0x30,0x82,0x07,0xb2,0x30,0x0b,0x06,0x09,0x60,0x86,0x48,
                                      0x01,0x65,0x03,0x04,0x03,0x12,0x03,0x82,0x07,0xa1,0x00};
  if (der.size() != sizeof prefix + 1952 || std::memcmp(der.data(), prefix, sizeof prefix)) return false;
  d->ml_der.assign(der.begin(), der.end());
  return true;
}

bool DualBundleEnabled() { return bundlePQCheck != nullptr; }

static Keyring loadConfiguredKeyring(const std::string &legacy_path,
                                     std::string *mode,
                                     std::string *reason) {
  const std::string m = envOr("PAIL_KEYRING_MODE", "");
  if (reason) *reason = "";

  std::optional<DualTrust> dual;
  if (const char *path = std::getenv("PAIL_DUAL_TRUST_FILE")) {
    if (std::string(envOr("PAIL_PROFILE", "")) != "dev" || !readDualTrust(path, &dual.emplace())) {
      if (mode) *mode = m.empty() ? "bundle" : m;
      if (reason) *reason = "ERR_DUAL_CONFIG";
      return {};
    }
  }
  TrustSource policy;
  const char *file = std::getenv("PAIL_AG1_PUBKEY_FILE");
  const char *external = std::getenv("PAIL_AG1_FLOOR_FILE");
  const char *cutover = std::getenv("PAIL_AG1_CUTOVER_FILE");
  if (cutover) policy.ag1_cutover = cutover;
  if (cutover || external || file || std::getenv("PAIL_AG1_POLICY") || std::getenv("PAIL_AG1_STATE") || std::getenv("PAIL_AG1_SCOPE")) {
    policy.ag1_path = envOr("PAIL_AG1_POLICY", "");
    policy.ag1_state = envOr("PAIL_AG1_STATE", "");
    policy.ag1_scope = envOr("PAIL_AG1_SCOPE", "");
    if (external) policy.ag1_floor = external;
    if ((cutover && (!*cutover || !external)) || (external && !*external) || !file || dual || m == "unsigned-dev" || policy.ag1_path.empty() || policy.ag1_state.empty() ||
        policy.ag1_path == policy.ag1_state || policy.ag1_scope.empty() || policy.ag1_scope.size()>64 ||
        policy.ag1_scope.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != std::string::npos ||
        !ReadRootPubFile(file,&policy.ag1_authority,reason)) {
      if (reason) *reason="ERR_DUAL_CONFIG";
      return {};
    }
  }
  if (m == "unsigned-dev") {
    if (mode) *mode = "unsigned-dev";
    auto kr = LoadKeyringJSON(legacy_path, reason);
    kr.source.dual = dual;
    if (!kr.pubkeys.empty() && (!reason || reason->empty()))
      kr.loaded_trust_json=R"({"schema_version":1,"loaded_mode":"unsigned-dev","load_verdict":"UNSIGNED_DEVELOPMENT","expiry_applicability":"NOT_APPLICABLE"})";
    return kr;
  }
  if (mode) *mode = "bundle";
  if (!m.empty() && m != "bundle") {
    if (mode) *mode = m;
    if (reason) *reason = "ERR_KEYRING_MODE";
    return Keyring{};
  }

  const std::filesystem::path legacy(legacy_path);
  const std::string bundle_path =
      envOr("PAIL_KEYRING_BUNDLE", (legacy.parent_path() / "keyring_bundle.json").c_str());

  const char *root_pub_file = std::getenv("PAIL_ROOT_PUBKEY_FILE");
  if (root_pub_file == nullptr || root_pub_file[0] == '\0') {
    // Fail-closed default: without a root trust anchor there is no keyring.
    // PAIL_KEYRING_MODE=unsigned-dev must be set explicitly for dev stacks.
    if (reason) *reason = "ERR_ROOT_PUBKEY";
    return Keyring{};
  }
  std::vector<unsigned char> root_pub;
  if (!ReadRootPubFile(root_pub_file, &root_pub, reason)) {
    return Keyring{};
  }

  // SEC-H02: the profile decides two rules here and nowhere else. Anything but an
  // explicit "dev" is production (the same reading as the node's deploy guard).
  TrustSource src = std::move(policy);
  src.bundle_path = bundle_path;
  src.dual = dual;
  src.state_path = KeyringStatePathFromEnv(legacy_path);
  src.root_pub = root_pub;
  const bool production = std::string(envOr("PAIL_PROFILE", "")) != "dev";
  src.require_state = production;
  src.require_declared_ceiling = production;
  return loadBundleFrom(src, reason);
}

Keyring LoadTrustedKeyring(const std::string &legacy_path,
                           std::string *mode,
                           std::string *reason) {
  std::string local;
  if (!reason) reason = &local;
  Keyring kr = loadConfiguredKeyring(legacy_path, mode, reason);
  if (!reason->empty() && *reason != "ERR_KEYRING_EMPTY") kr.load_refusal = *reason;
  return kr;
}

}  // namespace pail_pep_gate

#else  // PAIL_ENABLE_GRPC == 0 stubs

namespace pail_pep_gate {

Keyring LoadKeyringJSON(const std::string &, std::string *reason) {
  if (reason) *reason = "ERR_GRPC_DISABLED";
  return Keyring{};
}

bool ReadRootPubFile(const std::string &, std::vector<unsigned char> *, std::string *reason) {
  if (reason) *reason = "ERR_GRPC_DISABLED";
  return false;
}

Keyring LoadKeyringBundle(const std::string &, const std::vector<unsigned char> &,
                          const std::string &, std::string *reason) {
  if (reason) *reason = "ERR_GRPC_DISABLED";
  return Keyring{};
}

Keyring LoadTrustedKeyring(const std::string &, std::string *mode, std::string *reason) {
  if (mode) *mode = "disabled";
  if (reason) *reason = "ERR_GRPC_DISABLED";
  return Keyring{};
}

TrustApplyResult ApplyPlacedBundle(Keyring *) { return TrustApplyResult{}; }

// The floor's reader and judgment are not stubbed: src/wall_floor.cpp needs neither
// protobuf nor libsodium and gives every flavour the same definitions.

bool PersistWallFloor(const std::string &, int64_t) { return false; }

}  // namespace pail_pep_gate

#endif
