// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package table

import (
	"os"
	"strings"
	"testing"

	_ "go.viam.com/api/component/base/v1"
	_ "go.viam.com/api/robot/v1"
)

// The paths a judge row names are checked against the request type when the
// table is loaded: a `carry` that named a message would exempt everything under
// it from the accounting, and a path that does not exist would only show when a
// request arrives.
func TestValidateAcceptsTheShippedTable(t *testing.T) {
	b, err := os.ReadFile("../../interposer.yaml")
	if err != nil {
		t.Fatal(err)
	}
	tb, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := tb.Validate(); err != nil {
		t.Fatalf("the shipped table does not validate: %v", err)
	}
}

func TestValidateRefusesPathsThatAreNotScalarFieldsOfTheRequest(t *testing.T) {
	row := func(extra string) string {
		return "version: 1\nmethods:\n  /viam.component.base.v1.BaseService/SetVelocity:\n    treat: judge\n    skill: move\n    class: MOVE\n" + extra
	}
	for name, tc := range map[string]struct{ text, want string }{
		"carry names a message":           {row("    carry: [linear]\n    measures:\n      sls.linear_mps: {field: linear.y, scale: 0.001}\n"), "linear"},
		"carry names a field that is not": {row("    carry: [distance_mm]\n    measures:\n      sls.linear_mps: {field: linear.y, scale: 0.001}\n"), "distance_mm"},
		"carry names a map":               {row("    carry: [extra.fields]\n    measures:\n      sls.linear_mps: {field: linear.y, scale: 0.001}\n"), "extra.fields"},
		"measure is not numeric":          {row("    measures:\n      sls.linear_mps: {field: name, scale: 0.001}\n"), "name"},
		"component is not a string":       {row("    component: linear\n    measures:\n      sls.linear_mps: {field: linear.y, scale: 0.001}\n"), "component"},
		"component does not exist":        {row("    component: target\n    measures:\n      sls.linear_mps: {field: linear.y, scale: 0.001}\n"), "target"},
		"the method is not a known one":   {"version: 1\nmethods:\n  /viam.component.base.v1.BaseService/Teleport:\n    treat: judge\n    skill: move\n    class: MOVE\n", "Teleport"},
	} {
		tb, err := Parse([]byte(tc.text))
		if err != nil {
			t.Errorf("%s: Parse refused what only Validate can know: %v", name, err)
			continue
		}
		err = tb.Validate()
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: the refusal does not name %q: %v", name, tc.want, err)
		}
	}
}
