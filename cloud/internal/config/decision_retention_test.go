// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// 1.1.9 supplement slice S8 (function LLD v3 §5; test LLD T-D2): the retention
// declaration adds decision_data_years — default 1, at least 1, and never more
// than blackbox_years (S25). Each rule breaks alone, as in RET05..07.
package config

import (
	"strings"
	"testing"

	"github.com/glowfly/pail/services/internal/deploysec"
)

func withDecision(bb, dd string) string {
	s := withRetention(bb, "7", "5")
	if dd != "" {
		s += "  decision_data_years: " + dd + "\n"
	}
	return s
}

func TestRET10_DecisionDataYearsDefaultsToOne(t *testing.T) {
	p, err := loadFrom(t, withDecision("5", ""))
	if err != nil || p.Retention.DecisionDataYears != 1 {
		t.Fatalf("absent decision_data_years: %+v err=%v", p, err)
	}
	p, err = loadFrom(t, withDecision("5", "3"))
	if err != nil || p.Retention.DecisionDataYears != 3 {
		t.Fatalf("declared 3: %+v err=%v", p, err)
	}
}

func TestRET11_DecisionDataYearsBelowOneRefused(t *testing.T) {
	_, err := loadFrom(t, withDecision("5", "0"))
	if deploysec.RuleID(err) != "S25" || !strings.Contains(err.Error(), "decision_data_years") {
		t.Fatalf("decision_data_years: 0 must be S25 naming the key: %v", err)
	}
}

func TestRET12_BlackboxBelowDecisionDataRefused(t *testing.T) {
	_, err := loadFrom(t, withDecision("5", "6"))
	if deploysec.RuleID(err) != "S25" || !strings.Contains(err.Error(), "decision_data_years") {
		t.Fatalf("blackbox_years 5 < decision_data_years 6 must be S25: %v", err)
	}
	if _, err := loadFrom(t, withDecision("6", "6")); err != nil {
		t.Fatalf("equal years must load: %v", err)
	}
}

func TestRET13_VerifierParseAgreesOnDecisionData(t *testing.T) {
	r, err := RetentionFromPolicyBytes([]byte(withDecision("5", "2")))
	if err != nil || r.DecisionDataYears != 2 {
		t.Fatalf("verifier read: %+v err=%v", r, err)
	}
	if _, err := RetentionFromPolicyBytes([]byte(withDecision("5", "6"))); deploysec.RuleID(err) != "S25" {
		t.Fatalf("verifier must refuse what the loader refuses: %v", err)
	}
}
