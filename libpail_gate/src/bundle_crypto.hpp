// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

#pragma once
#include <string_view>
namespace pail_pep_gate {
// Sodium-only readers have no provider. Only the dual Strict translation
// unit links libcrypto. Absence never enables schema 2.
using PQCheck = bool (*)(std::string_view, std::string_view, std::string_view);
inline PQCheck bundlePQCheck = nullptr;
#ifdef PAIL_TEST_AG1
inline bool (*trialIssuerKey)(std::string_view, unsigned) = nullptr;
#endif
}
