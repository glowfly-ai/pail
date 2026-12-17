// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
//
// Registered as a test that must fail. The batteries of this directory judge with assert();
// a build that defines NDEBUG for them would turn every one of them into a program that
// checks nothing and exits 0. This program would then exit 0 too, and its test would fail.
//
// A failed assert() ends the process with SIGABRT, which the test runner reports as a crash
// whatever the test expects; the handler turns it into the plain exit code 1.
#include <cassert>
#include <csignal>
#include <cstdlib>

int main() {
  std::signal(SIGABRT, [](int) { std::_Exit(1); });
  assert(false);
  return 0;
}
