// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
//
// The SHA-256 of a file, read and hashed in pieces. The gate measures its own program file with it for attestation.
//
// The file is never in memory whole: one buffer of one piece is filled and hashed again and again. The gate used to
// read its program file (13.8 MB) into a stream, copy that into a string and hash the copy; on a TurtleBot3 its
// resident memory stayed about 30 MiB higher from the first periodic attestation on (measured 2026-12-23). The value
// is the same: the SHA-256 of the file's bytes.
//
// The file is read with read() itself, not through a C++ stream: when a read fails on the way, a stream drops what
// that call had already got, and the measurement would cover fewer bytes than the code before this one hashed.
#pragma once
#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <string>
#include <vector>

#include <sodium.h>

namespace pail_pep_gate {

// How much of the file is read and hashed at a time.
inline constexpr std::size_t kSelfMeasureChunk = 64 * 1024;

enum class FileDigestStatus {
  kOk,          // sha256 holds the 32 bytes
  kCannotOpen,  // the file could not be opened
  kNoBytes,     // the file was opened and gave no bytes (an empty file, a folder, a first read that failed)
};

struct FileDigest {
  FileDigestStatus status;
  std::string sha256;  // 32 raw bytes when status is kOk, empty otherwise
};

// A read that fails on the way ends the file there: every byte read until then is hashed, as before. Such a
// measurement matches no program file, so the issuer does not accept it. An interrupted read is tried again.
// A piece size of 0 means kSelfMeasureChunk.
inline FileDigest Sha256OfFile(const std::string & path, std::size_t chunk = kSelfMeasureChunk) {
  std::vector<unsigned char> piece(chunk == 0 ? kSelfMeasureChunk : chunk);  // before the file is opened: nothing
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);                 // below throws, so the file is closed
  if (fd < 0) { return {FileDigestStatus::kCannotOpen, {}}; }                // again on every way out
  crypto_hash_sha256_state state;
  crypto_hash_sha256_init(&state);
  bool any = false;
  for (;;) {
    const ssize_t got = ::read(fd, piece.data(), piece.size());
    if (got < 0 && errno == EINTR) { continue; }
    if (got <= 0) { break; }  // the end of the file, or a read that failed
    crypto_hash_sha256_update(&state, piece.data(), static_cast<unsigned long long>(got));
    any = true;
  }
  ::close(fd);
  if (!any) { return {FileDigestStatus::kNoBytes, {}}; }
  unsigned char out[crypto_hash_sha256_BYTES];
  crypto_hash_sha256_final(&state, out);
  return {FileDigestStatus::kOk, std::string(reinterpret_cast<const char *>(out), sizeof(out))};
}

}  // namespace pail_pep_gate
