//go:build !pail_latency_trace

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// G61 (0.2.8): without the measurement build tag the agent's latency trace is empty functions.

func latencyTraceBegin() (int64, int64) { return 0, 0 }

func latencyTraceAgent(int64, int64, string, error) {}
