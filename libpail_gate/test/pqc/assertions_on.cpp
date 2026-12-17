// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
//
// Compiled into every program of this directory. The batteries judge with assert(), so a
// program built with NDEBUG would check nothing: it must not build at all.
#ifdef NDEBUG
#error "the post-quantum batteries judge with assert(): NDEBUG must not be defined for them"
#endif
