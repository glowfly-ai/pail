// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
package grpcauth

import (
	"crypto/tls"
	"slices"
	"testing"
)

func TestTTEndpointPolicy(t *testing.T) {
	for _, tc := range []struct {
		profile, mode  string
		issuer, strict bool
	}{{"", "", true, true}, {"production", "prefer", true, true}, {"dev", "", true, false}, {"production", "", false, false}, {"dev", "require", false, true}} {
		t.Setenv("PAIL_PROFILE", tc.profile)
		t.Setenv("PAIL_TLS_PQ", tc.mode)
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if err := configurePQ(cfg, tc.issuer); err != nil {
			t.Fatal(err)
		}
		// PAIL-TLS-P256 design v1 (TP-R1, TP-R3): prefer keeps P-256 for stock-gRPC Gates.
		want := []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}
		if tc.strict {
			want = want[:1]
		}
		// prefer keeps TLS 1.2: the stock gRPC of Ubuntu 22.04 connects with it (review finding F2).
		if !slices.Equal(cfg.CurvePreferences, want) || tc.strict && cfg.MinVersion != tls.VersionTLS13 || !tc.strict && cfg.MinVersion != tls.VersionTLS12 {
			t.Errorf("%+v: groups=%v min=%x", tc, cfg.CurvePreferences, cfg.MinVersion)
		}
	}
}
