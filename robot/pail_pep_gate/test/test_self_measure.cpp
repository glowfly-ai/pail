// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
//
// Tests T-SM-U: the SHA-256 of a file read in pieces (pail_pep_gate/self_measure.hpp), which the gate uses to measure
// its own program file. No ROS, no node.
//
// What is expected and where the value comes from:
//  - the value is the SHA-256 of the file's bytes: libsodium's one-call hash over the same bytes, and the example
//    values of FIPS 180-4 ("abc", one million times "a");
//  - a file that cannot be opened or gives no bytes yields an empty measurement (the issuer answers that with ERROR);
//  - a read that fails on the way ends the file there: every byte read until then is hashed, as the code before
//    did (T-SM-U9 makes the read() call itself fail, by standing in for it in this program);
//  - the file is closed again on every way out (T-SM-U10 counts the open descriptors of this program);
//  - the memory taken does not grow with the file: one piece. The first two tests hash a
//    32 MiB file and bound the growth of the process's peak resident memory (first of all, while that peak is still
//    low) and the memory held through operator new.
#include <sys/resource.h>
#ifdef __linux__
#include <sys/syscall.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <new>
#include <string>
#include <utility>
#include <vector>

#include <sodium.h>

#include "pail_pep_gate/self_measure.hpp"

using pail_pep_gate::FileDigest;
using pail_pep_gate::FileDigestStatus;
using pail_pep_gate::kSelfMeasureChunk;
using pail_pep_gate::Sha256OfFile;

// ---- memory held through operator new (the plain and the array form; the over-aligned forms are not counted,
// the code under test does not use them, and T-SM-U8 bounds the process as a whole) ----
static std::atomic<long long> g_live{0}, g_peak{0};
static const std::size_t kHead = 16;  // keeps the alignment of malloc on the platforms this runs on
static void * counted_new(std::size_t n) {
  void * raw = std::malloc(n + kHead);
  if (!raw) { throw std::bad_alloc(); }
  std::memcpy(raw, &n, sizeof(n));
  const long long live = g_live.fetch_add(static_cast<long long>(n)) + static_cast<long long>(n);
  long long peak = g_peak.load();
  while (live > peak && !g_peak.compare_exchange_weak(peak, live)) {}
  return static_cast<char *>(raw) + kHead;
}
static void counted_delete(void * p) noexcept {
  if (!p) { return; }
  void * raw = static_cast<char *>(p) - kHead;
  std::size_t n;
  std::memcpy(&n, raw, sizeof(n));
  g_live.fetch_sub(static_cast<long long>(n));
  std::free(raw);
}
void * operator new(std::size_t n) { return counted_new(n); }
void * operator new[](std::size_t n) { return counted_new(n); }
void operator delete(void * p) noexcept { counted_delete(p); }
void operator delete[](void * p) noexcept { counted_delete(p); }
void operator delete(void * p, std::size_t) noexcept { counted_delete(p); }
void operator delete[](void * p, std::size_t) noexcept { counted_delete(p); }

#ifdef __linux__
// ---- a read() that can be made to fail: this definition stands in for the C library's in this program, also for
// the calls the C++ library makes. Unarmed it is the plain system call. ----
static bool g_armed = false;
static bool g_interrupt_next = false;     // the next call fails once with EINTR (the caller has to try again)
static long long g_fail_at = -1;          // the call that would pass this many bytes fails with EIO; -1: never
static long long g_passed = 0;            // bytes handed out while armed
static std::size_t g_largest_asked = 0;   // the largest piece asked for while armed
extern "C" ssize_t read(int fd, void * buf, size_t n) {
  if (g_armed) {
    g_largest_asked = std::max(g_largest_asked, static_cast<std::size_t>(n));
    if (g_interrupt_next) { g_interrupt_next = false; errno = EINTR; return -1; }
    if (g_fail_at >= 0) {
      if (g_passed >= g_fail_at) { errno = EIO; return -1; }
      n = std::min(n, static_cast<size_t>(g_fail_at - g_passed));  // a short read up to the place of the fault
    }
  }
  const ssize_t got = static_cast<ssize_t>(syscall(SYS_read, fd, buf, n));
  if (g_armed && got > 0) { g_passed += got; }
  return got;
}
static void arm(long long fail_at, bool interrupt_first) {
  g_fail_at = fail_at; g_interrupt_next = interrupt_first; g_passed = 0; g_largest_asked = 0; g_armed = true;
}
static void disarm() { g_armed = false; }
static std::size_t open_descriptors() {
  std::size_t n = 0;
  for (const auto & entry : std::filesystem::directory_iterator("/proc/self/fd")) { (void)entry; ++n; }
  return n;  // one of them is the folder being listed, every time
}
#endif

static int failures = 0, checks = 0;
static std::string current;
#define CHECK(c) do { ++checks; if (!(c)) { ++failures; printf("FAIL %s line %d: %s\n", current.c_str(), __LINE__, #c); } } while (0)

static long long peak_rss_kb() {
  struct rusage u;
  getrusage(RUSAGE_SELF, &u);
#ifdef __APPLE__
  return static_cast<long long>(u.ru_maxrss) / 1024;  // bytes there
#else
  return static_cast<long long>(u.ru_maxrss);  // kilobytes on Linux
#endif
}

// byte i of the test pattern; no period that divides the piece size
static unsigned char pattern(std::size_t i) { return static_cast<unsigned char>((i * 131u + (i >> 7) * 17u + 3u) & 0xFFu); }

// writes the file in small pieces, so that making it holds no copy of it either
static void write_pattern(const std::string & path, std::size_t size) {
  std::ofstream f(path, std::ios::binary | std::ios::trunc);
  unsigned char buf[4096];
  std::size_t done = 0;
  while (done < size) {
    const std::size_t n = std::min(sizeof(buf), size - done);
    for (std::size_t k = 0; k < n; ++k) { buf[k] = pattern(done + k); }
    f.write(reinterpret_cast<const char *>(buf), static_cast<std::streamsize>(n));
    done += n;
  }
}
static void write_bytes(const std::string & path, const std::string & bytes) {
  std::ofstream f(path, std::ios::binary | std::ios::trunc);
  f.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
}
static std::string pattern_bytes(std::size_t size) {
  std::string s(size, '\0');
  for (std::size_t i = 0; i < size; ++i) { s[i] = static_cast<char>(pattern(i)); }
  return s;
}
// the reference: one call over all the bytes
static std::string one_call(const std::string & bytes) {
  unsigned char out[crypto_hash_sha256_BYTES];
  crypto_hash_sha256(out, reinterpret_cast<const unsigned char *>(bytes.data()), bytes.size());
  return std::string(reinterpret_cast<const char *>(out), sizeof(out));
}
static std::string hex(const std::string & raw) {
  static const char * k = "0123456789abcdef";
  std::string h;
  for (unsigned char c : raw) { h.push_back(k[c >> 4]); h.push_back(k[c & 0xF]); }
  return h;
}

int main(int argc, char ** argv) {
  setvbuf(stdout, nullptr, _IONBF, 0);
  if (sodium_init() < 0) { printf("FAIL: sodium_init\n"); return 1; }
  namespace fs = std::filesystem;
  char tmpl[4096];
  snprintf(tmpl, sizeof(tmpl), "%s/pail_sm_XXXXXX", argc > 1 ? argv[1] : fs::temp_directory_path().string().c_str());
  if (!mkdtemp(tmpl)) { printf("FAIL: no temporary folder under %s\n", tmpl); return 1; }
  const std::string dir = tmpl;
  const std::size_t C = kSelfMeasureChunk;

  // ---- memory first: nothing large has been allocated in this process yet ----
  const std::size_t big_size = 32u * 1024u * 1024u;
  const std::string big = dir + "/big";
  write_pattern(big, big_size);
  std::string big_digest;

  current = "T-SM-U8 hashing a 32 MiB file raises the process's peak resident memory by at most 4 MiB";
  {
    const long long before = peak_rss_kb();
    const FileDigest d = Sha256OfFile(big);
    const long long grew = peak_rss_kb() - before;
    printf("  T-SM-U8: peak resident memory %lld kB -> +%lld kB during the call (limit 4096)\n", before, grew);
    CHECK(d.status == FileDigestStatus::kOk);
    CHECK(d.sha256.size() == crypto_hash_sha256_BYTES);
    CHECK(grew <= 4096);
    big_digest = d.sha256;
  }

  current = "T-SM-U7 a 32 MiB file is hashed with at most two pieces of memory from operator new";
  {
    CHECK(C == 64u * 1024u);
    const long long live0 = g_live.load();
    g_peak.store(live0);
    const FileDigest d = Sha256OfFile(big);
    const long long held = g_peak.load() - live0;
    printf("  T-SM-U7: operator new held at most %lld bytes during the call (limit %zu)\n", held, 2 * C);
    CHECK(d.status == FileDigestStatus::kOk);
    CHECK(d.sha256 == big_digest);
    CHECK(held <= static_cast<long long>(2 * C));
  }

  // ---- the value ----
  current = "T-SM-U1 the hash in pieces equals the hash in one call";
  for (std::size_t size : {std::size_t{1}, C - 1, C, C + 1, 2 * C, 3 * C + 7}) {
    const std::string p = dir + "/f" + std::to_string(size);
    write_pattern(p, size);
    const FileDigest d = Sha256OfFile(p);
    const std::string want = one_call(pattern_bytes(size));
    CHECK(d.status == FileDigestStatus::kOk);
    CHECK(d.sha256 == want);
    if (d.sha256 != want) { printf("  size %zu: got %s want %s\n", size, hex(d.sha256).c_str(), hex(want).c_str()); }
  }
  // the 32 MiB file of the memory tests: 512 whole pieces (now the reference may hold the whole file)
  CHECK(big_digest == one_call(pattern_bytes(big_size)));

  current = "T-SM-U2 FIPS 180-4 example values";
  {
    write_bytes(dir + "/abc", "abc");
    const FileDigest abc = Sha256OfFile(dir + "/abc");
    CHECK(abc.status == FileDigestStatus::kOk);
    CHECK(hex(abc.sha256) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    write_bytes(dir + "/million_a", std::string(1000000, 'a'));
    const FileDigest ma = Sha256OfFile(dir + "/million_a");
    CHECK(ma.status == FileDigestStatus::kOk);
    CHECK(hex(ma.sha256) == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
  }

  current = "T-SM-U3 the value does not depend on the size of the pieces";
  for (std::size_t size : {std::size_t{1}, std::size_t{4095}, std::size_t{4096}, std::size_t{4097}, std::size_t{20000}}) {
    const std::string p = dir + "/g" + std::to_string(size);
    write_pattern(p, size);
    const std::string want = one_call(pattern_bytes(size));
    for (std::size_t piece : {std::size_t{1}, std::size_t{7}, std::size_t{4096}, std::size_t{0}}) {  // 0: the default
      const FileDigest d = Sha256OfFile(p, piece);
      CHECK(d.status == FileDigestStatus::kOk);
      CHECK(d.sha256 == want);
    }
  }

#ifdef __linux__
  current = "T-SM-U3 a piece size of 0 means the default piece: that is what the file is asked for";
  {
    const std::string p = dir + "/asked";
    write_pattern(p, 3 * C + 7);
    for (const auto & row : {std::pair<std::size_t, std::size_t>{0, C}, {C, C}, {7, 7}, {4096, 4096}}) {
      arm(-1, false);
      const FileDigest d = Sha256OfFile(p, row.first);
      disarm();
      CHECK(d.status == FileDigestStatus::kOk);
      CHECK(g_largest_asked == row.second);
      if (g_largest_asked != row.second) { printf("  piece %zu: asked for %zu at once\n", row.first, g_largest_asked); }
    }
  }

  current = "T-SM-U9 a read that fails on the way: every byte read until then is hashed";
  {
    const std::size_t size = 200000;
    const std::string p = dir + "/faulty";
    write_pattern(p, size);
    const std::string all = pattern_bytes(size);
    for (long long at : {1LL, 8191LL, 40000LL, 65536LL, 100000LL, 199999LL}) {
      arm(at, false);
      const FileDigest d = Sha256OfFile(p);
      disarm();
      const std::string want = one_call(all.substr(0, static_cast<std::size_t>(at)));
      CHECK(d.status == FileDigestStatus::kOk);
      CHECK(d.sha256 == want);
      if (d.sha256 != want) { printf("  read fails at byte %lld: got %s want %s\n", at, d.sha256.empty() ? "(empty)" : hex(d.sha256).c_str(), hex(want).c_str()); }
    }
    // the very first read fails: no bytes, an empty measurement (the file itself could be opened)
    arm(0, false);
    const FileDigest none = Sha256OfFile(p);
    disarm();
    CHECK(none.status == FileDigestStatus::kNoBytes);
    CHECK(none.sha256.empty());
    // an interrupted read is tried again: the whole file is hashed
    arm(-1, true);
    const FileDigest again = Sha256OfFile(p);
    disarm();
    CHECK(again.status == FileDigestStatus::kOk);
    CHECK(again.sha256 == one_call(all));
    // the stand-in itself: unarmed, the file reads as it is
    CHECK(Sha256OfFile(p).sha256 == one_call(all));
  }

  current = "T-SM-U10 the file is closed again on every way out";
  {
    const std::string p = dir + "/faulty";
    const std::size_t before = open_descriptors();
    for (int round = 0; round < 20; ++round) {
      (void)Sha256OfFile(p);                 // read to the end
      (void)Sha256OfFile(dir + "/f1");       // one byte
      (void)Sha256OfFile(dir + "/not_there");
      (void)Sha256OfFile(dir);               // a folder: opens, gives no bytes
      arm(40000, false); (void)Sha256OfFile(p); disarm();  // a read fault on the way
      arm(0, false); (void)Sha256OfFile(p); disarm();      // a read fault at once
      bool threw = false;
      try { (void)Sha256OfFile(p, static_cast<std::size_t>(-1) / 2 + 1); } catch (const std::exception &) { threw = true; }  // a piece no memory can hold
      CHECK(threw);
    }
    const std::size_t after = open_descriptors();
    CHECK(after == before);
    if (after != before) { printf("  open descriptors: %zu before, %zu after 140 calls\n", before, after); }
  }
#else
  printf("  T-SM-U3 (piece asked for), T-SM-U9 (read fault), T-SM-U10 (descriptors): not run on this platform\n");
#endif

  current = "T-SM-U4 an empty file gives an empty measurement, not the hash of no bytes";
  {
    write_bytes(dir + "/empty", "");
    CHECK(fs::exists(dir + "/empty") && fs::file_size(dir + "/empty") == 0);
    const FileDigest d = Sha256OfFile(dir + "/empty");
    CHECK(d.status == FileDigestStatus::kNoBytes);
    CHECK(d.sha256.empty());
  }

  current = "T-SM-U5 a file that cannot be opened gives an empty measurement and says so";
  {
    const FileDigest d = Sha256OfFile(dir + "/not_there");
    CHECK(d.status == FileDigestStatus::kCannotOpen);
    CHECK(d.sha256.empty());
  }

  current = "T-SM-U6 a folder gives an empty measurement";
  {
    const FileDigest d = Sha256OfFile(dir);
    CHECK(d.status != FileDigestStatus::kOk);
    CHECK(d.sha256.empty());
  }

  std::error_code ec;
  fs::remove_all(dir, ec);
  printf("%s: %d checks, %d failures\n", failures ? "FAIL" : "PASS", checks, failures);
  return failures ? 1 : 0;
}
