// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

#pragma once

#include <cstdint>
#include <string>

namespace pail_pep_gate {

// DC-10 / C3-C7 : cross-restart wall-clock rewind floor, the read and the judgment.
// The monotonic baseline dies with the process, so a reboot with a rewound
// clock would start a fresh baseline and never notice. The last known wall
// time is persisted in the SAME state file as the bundle version floor —
// a second state file would repeat the F-KEY-07 permission work per file.
// The floor rides the bundle trust path's lifecycle (bundle mode only):
// unsigned-dev has no version floor either.
//
// These functions need neither libsodium nor protobuf. They are compiled from
// one source file (src/wall_floor.cpp) into every flavour of the decision core
// and into the small target pail_gate::wall_floor, which a component that has
// no trust path of its own (the motion bridge) links to make the same judgment.
// The writer of the floor (PersistWallFloor) stays with the trust path
// (keyring_bundle.hpp).

// Resolves the state-file path exactly as LoadTrustedKeyring does
// (PAIL_KEYRING_STATE, else dir(PAIL_KEYRING_BUNDLE or dir(legacy)/
// keyring_bundle.json)/keyring_bundle.state.json). Factored out so the node's
// wall-floor check reads the same file the version floor writes.
std::string KeyringStatePathFromEnv(const std::string &legacy_path);

// 4-valued on purpose (H-B2): "no floor yet" and "could not read the floor"
// must not collapse into one answer. A pre-DC10 state file carries only
// last_version — that is NoFloor, not an error. Unreadable/garbled/negative
// is StateError: a rewind cannot be ruled out, so the caller must refuse.
enum class WallFloor { NoFloor, Ok, Rewind, StateError };

WallFloor CheckWallFloor(const std::string &state_path, int64_t boot_wall_ms);

// The same floor, judged before any ROS participant exists. A secured
// participant on a clock behind its certificates aborts inside the middleware
// before the node's own floor check can refuse; this lets a main() refuse with
// 78 first. True only for a definite rewind (WallFloor::Rewind) on the bundle
// trust path (PAIL_KEYRING_MODE empty or "bundle"), with the state path
// resolved as KeyringStatePathFromEnv(legacy_path). Every other outcome is
// false and left to the node's own check, which also refuses StateError once
// a bundle has loaded.
bool WallFloorRewoundAtStart(const std::string &legacy_path, int64_t boot_wall_ms);

namespace wall_floor_detail {
// The state file's integer keys, read the one way both the floor's reader and
// the trust path's merged writer read them (H-B2): "key not in the file" and
// "key present but unreadable" must not share an answer.
enum class KeyRead { Absent, Ok, Error };
KeyRead ReadStateKey(const std::string &s, const char *key, long long *out);
bool ReadFile(const std::string &path, std::string *out);
// The value of an environment variable, or the fallback when it is unset or empty.
const char *EnvOr(const char *name, const char *fallback);
}  // namespace wall_floor_detail

}  // namespace pail_pep_gate
