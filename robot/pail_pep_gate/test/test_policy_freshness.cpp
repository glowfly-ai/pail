// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
//
// The two freshness values a gate start reads from the policy file
// (preconditions[id=safety_feed].freshness_ms, preconditions[id=evidence_claim].freshness_ms),
// read two ways and held to the vector file:
//   1. by the node's own reader: the build cuts the reading code out of src/pep_gate_node.cpp
//      (test/node_policy_reader.cmake) and this file compiles it as it stands;
//   2. by the tool `policy_freshness`, which the start-up check runs before the node.
// A policy the start-up check accepts must never be one the node reads differently, so both must
// give the expected result of every vector.
//
// usage: test_policy_freshness <vectors file> <policy_freshness tool>

#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "yaml-cpp/yaml.h"

namespace node_reader {
// PolicyKeyWalk and PolicyKey, the node's definitions
#include "node_policy_key.inc"

struct Refused : std::runtime_error {
  using std::runtime_error::runtime_error;
};

// The node's loop assigns to three members and refuses through `refuse`, which does not return.
std::string Read(const YAML::Node &root) {
  bool safety_exempt_in_progress_step_ = false;
  int safety_stale_ms_ = 0;
  int evidence_window_ms_ = 0;
  auto refuse = [](const char *what) { throw Refused(what); };
  try {
#include "node_policy_loop.inc"
  } catch (const Refused &e) {
    return std::string("fail (") + e.what() + ")";
  }
  (void)safety_exempt_in_progress_step_;
  return "ok " + std::to_string(safety_stale_ms_) + " " + std::to_string(evidence_window_ms_);
}
}  // namespace node_reader

namespace {

struct Vector {
  std::string name;
  std::string expect;  // "ok <safety_feed> <evidence_claim>" or "fail"
  std::string document;
};

int g_rows = 0;
int g_failed = 0;

void Row(bool ok, const std::string &what) {
  ++g_rows;
  if (ok) return;
  ++g_failed;
  std::printf("FAIL %s\n", what.c_str());
}

bool StartsWith(const std::string &s, const char *prefix) { return s.rfind(prefix, 0) == 0; }

std::vector<Vector> LoadVectors(const char *path) {
  std::ifstream in(path);
  if (!in) {
    std::printf("FAIL cannot open the vector file %s\n", path);
    std::exit(1);
  }
  std::vector<Vector> out;
  std::string line;
  while (std::getline(in, line)) {
    if (StartsWith(line, "== ")) {
      out.push_back(Vector{line.substr(3), "", ""});
    } else if (out.empty()) {
      continue;  // the header comment
    } else if (StartsWith(line, "expect: ")) {
      out.back().expect = line.substr(8);
    } else if (line == "|") {
      out.back().document += "\n";
    } else if (StartsWith(line, "| ")) {
      out.back().document += line.substr(2) + "\n";
    }
  }
  return out;
}

// "fail (reason)" -> "fail"; "ok a b" stays
std::string Verdict(const std::string &result) { return StartsWith(result, "fail") ? "fail" : result; }

struct ToolRun {
  int status = -1;  // exit status, -1 when the tool did not end by itself
  std::string out;
};

ToolRun RunTool(const std::string &tool, const std::string &arguments) {
  ToolRun run;
  const std::string command = "'" + tool + "' " + arguments + " 2>/dev/null";
  FILE *pipe = popen(command.c_str(), "r");
  if (pipe == nullptr) return run;
  char buffer[256];
  while (std::fgets(buffer, sizeof buffer, pipe) != nullptr) run.out += buffer;
  const int status = pclose(pipe);
  if (status != -1 && WIFEXITED(status)) run.status = WEXITSTATUS(status);
  return run;
}

std::string Describe(const ToolRun &run) {
  return "exit " + std::to_string(run.status) + ", output '" + run.out + "'";
}

std::string WriteTemp(const std::string &text) {
  char path[] = "/tmp/policy_freshness_XXXXXX";
  const int fd = mkstemp(path);
  if (fd < 0) {
    std::printf("FAIL cannot make a temporary file\n");
    std::exit(1);
  }
  const ssize_t written = write(fd, text.data(), text.size());
  close(fd);
  if (written != static_cast<ssize_t>(text.size())) {
    std::printf("FAIL cannot write a temporary file\n");
    std::exit(1);
  }
  return path;
}

// The tool's promise: the two integers on one line and exit 0, or nothing on stdout and exit 1.
void ToolRow(const std::string &tool, const std::string &name, const std::string &expect,
             const std::string &arguments) {
  const ToolRun run = RunTool(tool, arguments);
  if (StartsWith(expect, "ok ")) {
    Row(run.status == 0 && run.out == expect.substr(3) + "\n",
        "tool " + name + ": want exit 0 and '" + expect.substr(3) + "', got " + Describe(run));
  } else {
    Row(run.status == 1 && run.out.empty(),
        "tool " + name + ": want exit 1 and no output, got " + Describe(run));
  }
}

}  // namespace

int main(int argc, char **argv) {
  if (argc != 3) {
    std::printf("FAIL usage: test_policy_freshness <vectors file> <policy_freshness tool>\n");
    return 1;
  }
  const std::string tool = argv[2];
  const std::vector<Vector> vectors = LoadVectors(argv[1]);

  int accepted = 0;
  int refused = 0;
  for (const Vector &v : vectors) {
    Row(v.expect == "fail" || StartsWith(v.expect, "ok "), "vector " + v.name + ": no expect line");
    Row(!v.document.empty(), "vector " + v.name + ": no document");
    (v.expect == "fail" ? refused : accepted) += 1;

    // 1. the node's reader
    std::string node;
    try {
      node = node_reader::Read(YAML::Load(v.document));
    } catch (const std::exception &e) {
      node = std::string("fail (yaml: ") + e.what() + ")";
    }
    std::printf("%s %s\n", v.name.c_str(), node.c_str());
    Row(Verdict(node) == v.expect, "node " + v.name + ": want '" + v.expect + "', got '" + node + "'");

    // 2. the tool
    const std::string file = WriteTemp(v.document);
    ToolRow(tool, v.name, v.expect, "'" + file + "'");
    unlink(file.c_str());
  }
  // a vector file that lost its vectors is not a pass
  Row(accepted >= 1 && refused >= 1,
      "the vector file holds " + std::to_string(accepted) + " accepted and " + std::to_string(refused) +
          " refused vectors, want at least one of each");

  // what no vector can say: a file that is not YAML, no file, no argument, more than one argument
  const std::string broken = WriteTemp("preconditions: [\n  - id: safety_feed\n");
  ToolRow(tool, "broken_yaml", "fail", "'" + broken + "'");
  unlink(broken.c_str());
  const std::string empty = WriteTemp("");
  ToolRow(tool, "empty_file", "fail", "'" + empty + "'");
  unlink(empty.c_str());
  ToolRow(tool, "missing_file", "fail", "/tmp/policy_freshness_no_such_file.yaml");
  ToolRow(tool, "directory", "fail", "/tmp");
  ToolRow(tool, "no_argument", "fail", "");
  const std::string good = WriteTemp(
      "preconditions:\n  - id: safety_feed\n    freshness_ms: 1\n  - id: evidence_claim\n    freshness_ms: 2\n");
  ToolRow(tool, "one_good_file", "ok 1 2", "'" + good + "'");
  ToolRow(tool, "two_arguments", "fail", "'" + good + "' '" + good + "'");
  unlink(good.c_str());

  if (g_failed != 0) {
    std::printf("FAILED %d of %d rows\n", g_failed, g_rows);
    return 1;
  }
  std::printf("PASS %d rows (%zu vectors: the node's reader and the tool agree with the vector file)\n", g_rows,
              vectors.size());
  return 0;
}
