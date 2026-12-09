// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
#include "step_limits.hpp"
#include <cmath>
#include <optional>
#include <sstream>
#include <locale>
#include <iomanip>
#include <limits>

namespace pail_example {
std::variant<Known, Unknown> read_limits(const Step& step, const pail::v1::SignedToken* token,
                                         const pail_pep_gate::Keyring& keys) {
  if (!token) return Unknown{"NO_TOKEN"};
  if (step.robot_id.empty() || step.plan_id.empty() || step.step_id.empty())
    return Unknown{"INCOMPLETE_CONTEXT"};

  pail_pep_gate::ActiveTokenView view;
  view.action_token_bytes = token->action_token_bytes();
  view.signature_bytes = token->signature();
  view.key_id_bytes = token->key_id();
  pail_pep_gate::VerifiedTokenInfo info;
  std::string reason;
  if (!pail_pep_gate::StrictVerifyActiveTokenView(view, step.robot_id, keys, 0, &info, &reason))
    return Unknown{reason};
  if (info.schema_version != 5) return Unknown{"UNSUPPORTED_SCHEMA"};

  // The verifier exposes the bounds but not the plan/step. Read those two
  // from the same verified byte snapshot, never from SignedToken.token.
  pail::v1::ActionToken signed_step;
  if (!signed_step.ParseFromString(view.action_token_bytes) || signed_step.plan_id() != step.plan_id ||
      signed_step.step_id() != step.step_id) return Unknown{"STEP_CONTEXT_MISMATCH"};
  if (info.token_id.empty()) return Unknown{"MISSING_TOKEN_REF"};

  std::optional<double> linear, angular;
  for (const auto& g : info.guardrails) {
    if (!g.has_max || !std::isfinite(g.max) || g.max <= 0) continue;
    if (g.name == pail_pep_gate::kGuardrailLinear) linear = g.max;
    if (g.name == pail_pep_gate::kGuardrailAngular) angular = g.max;
  }
  if (!linear || !angular) return Unknown{"MISSING_SPEED_MAX"};
  return Known{*linear, *angular, info.token_id, info.not_after_unix_ms};
}

std::string deferred_report(const Known& k) {
  std::ostringstream out;
  out.imbue(std::locale::classic());
  out << std::setprecision(std::numeric_limits<double>::max_digits10)
      << "KNOWN " << k.linear_mps << ' ' << k.angular_rps << ' ' << k.token_ref
      << ' ' << k.not_after_unix_ms;
  return out.str();
}
}  // namespace pail_example
