// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package table

import (
	"strings"
	"testing"

	commonpb "go.viam.com/api/common/v1"
	basepb "go.viam.com/api/component/base/v1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

// A judged request is forwarded byte for byte, so everything in it must be
// accounted for: measured, carried by name, or the component name. These cases
// hold that rule: content nobody measured must not reach a robot.

const accounted = `version: 1
methods:
  /viam.component.base.v1.BaseService/SetVelocity:
    treat: judge
    skill: move
    class: MOVE
    component: name
    measures:
      sls.linear_mps: {field: linear.y, scale: 0.001}
      sls.angular_rps: {field: angular.z, scale: 0.017453292519943295}
  /viam.component.base.v1.BaseService/MoveStraight:
    treat: judge
    skill: move_straight
    class: MOVE
    complete: response
    component: name
    carry: [distance_mm]
    measures:
      sls.linear_mps: {field: mm_per_sec, scale: 0.001}
`

func inspect(t *testing.T, method string, req proto.Message, tail ...byte) (map[string]float64, error) {
	t.Helper()
	tb, err := Parse([]byte(accounted))
	if err != nil {
		t.Fatal(err)
	}
	row, _ := tb.Lookup(method)
	desc, err := RequestDescriptor(method)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := proto.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return Inspect(desc, append(raw, tail...), row, "base1")
}

const setVelocity = "/viam.component.base.v1.BaseService/SetVelocity"
const moveStraight = "/viam.component.base.v1.BaseService/MoveStraight"

func TestInspectMeasuresAnAccountedRequest(t *testing.T) {
	got, err := inspect(t, setVelocity, &basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{Y: 300}, Angular: &commonpb.Vector3{Z: 90}})
	if err != nil {
		t.Fatal(err)
	}
	if got["sls.linear_mps"] < 0.2999 || got["sls.linear_mps"] > 0.3001 || got["sls.angular_rps"] < 1.57 || got["sls.angular_rps"] > 1.58 {
		t.Fatalf("measured %v", got)
	}
	// an empty `extra` and a zero vector carry nothing
	if _, err := inspect(t, setVelocity, &basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{}, Extra: &structpb.Struct{}}); err != nil {
		t.Fatalf("a request with empty messages: %v", err)
	}
	// MoveStraight carries its distance by name
	got, err = inspect(t, moveStraight, &basepb.MoveStraightRequest{Name: "base1", DistanceMm: -500, MmPerSec: 200})
	if err != nil || got["sls.linear_mps"] < 0.1999 || got["sls.linear_mps"] > 0.2001 {
		t.Fatalf("MoveStraight: %v %v", got, err)
	}
}

func TestInspectRefusesContentNobodyMeasured(t *testing.T) {
	extra, _ := structpb.NewStruct(map[string]any{"turbo": true})
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 4242, protowire.VarintType), 1)
	for _, tc := range []struct {
		name   string
		method string
		req    proto.Message
		tail   []byte
		want   string
	}{
		{"an axis the table does not measure", setVelocity,
			&basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{X: 5000}}, nil, "linear.x"},
		{"another unmeasured axis beside a measured one", setVelocity,
			&basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{Y: 100}, Angular: &commonpb.Vector3{X: 10}}, nil, "angular.x"},
		{"a populated extra", setVelocity,
			&basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{Y: 100}, Extra: extra}, nil, "extra"},
		{"a field this build does not know", setVelocity,
			&basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{Y: 100}}, unknown, "unknown field"},
		{"another component", setVelocity,
			&basepb.SetVelocityRequest{Name: "base2", Linear: &commonpb.Vector3{Y: 100}}, nil, "base2"},
		{"no component named", setVelocity,
			&basepb.SetVelocityRequest{Linear: &commonpb.Vector3{Y: 100}}, nil, "component"},
		{"a field of MoveStraight that is neither measured nor carried", moveStraight,
			&basepb.MoveStraightRequest{Name: "base1", DistanceMm: 100, MmPerSec: 200, Extra: extra}, nil, "extra"},
	} {
		got, err := inspect(t, tc.method, tc.req, tc.tail...)
		if err == nil {
			t.Errorf("%s: accepted, measured %v", tc.name, got)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: the refusal does not name %q: %v", tc.name, tc.want, err)
		}
	}
}

func TestParseRefusesAccountingKeysOnRowsThatAreNotJudged(t *testing.T) {
	for _, text := range []string{
		"version: 1\nmethods:\n  /a.B/C:\n    treat: pass\n    carry: [x]\n",
		"version: 1\nmethods:\n  /a.B/C:\n    treat: deny\n    component: name\n",
		"version: 1\nmethods:\n  /a.B/C:\n    treat: judge\n    skill: s\n    class: MOVE\n    carry: [\"\"]\n",
	} {
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("accepted:\n%s", text)
		}
	}
}
