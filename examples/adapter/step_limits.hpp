// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
// Example: read the current step's speed limits from a verified token. Advisory only;
// the gate still judges every command. Python consumer: disposition.PlannerReaderSession.
#pragma once
#include <cstdint>
#include <string>
#include <variant>
#include "pail.pb.h"
#include "pail_gate/strict_verify.hpp"

namespace pail_example {
struct Step { std::string robot_id, plan_id, step_id; };
struct Known { double linear_mps, angular_rps; std::string token_ref; std::int64_t not_after_unix_ms; };
// "KNOWN <linear> <angular> <token_ref> <not_after_unix_ms>", locale-independent.
std::string deferred_report(const Known&);
struct Unknown { std::string reason; };
// Advisory only. Supply the current step's pre-issued envelope (nullptr if absent)
// and current trusted public verification keys. Never cache across lifecycle events.
std::variant<Known, Unknown> read_limits(const Step&, const pail::v1::SignedToken*,
                                         const pail_pep_gate::Keyring&);
}  // namespace pail_example
