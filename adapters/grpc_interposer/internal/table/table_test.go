// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package table

import (
	"math"
	"strings"
	"testing"

	commonpb "go.viam.com/api/common/v1"
	basepb "go.viam.com/api/component/base/v1"
	"google.golang.org/protobuf/proto"
)

const good = `version: 1
methods:
  /viam.component.base.v1.BaseService/SetVelocity:
    treat: judge
    skill: move
    class: MOVE
    measures:
      sls.linear_mps: {field: linear.y, scale: 0.001}
      sls.angular_rps: {field: angular.z, scale: 0.017453292519943295}
  /viam.component.base.v1.BaseService/Stop:
    treat: pass
  /viam.component.base.v1.BaseService/SetPower:
    treat: deny
  /viam.robot.v1.RobotService/StartSession:
    treat: session
`

// PAIL-CASE: table_parse_and_measure
// The table is data and strict; a judge row measures the request by
// reflection in vocabulary units (mm/s → m/s, deg/s → rad/s).
func TestTableParseAndMeasure(t *testing.T) {
	tb, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if got := tb.Skills(); len(got) != 1 || got[0] != "move" {
		t.Fatalf("skills = %v", got)
	}
	if got := tb.MeasureNames(); len(got) != 2 || got[0] != "sls.angular_rps" || got[1] != "sls.linear_mps" {
		t.Fatalf("measure names = %v", got)
	}
	m, ok := tb.Lookup("/viam.component.base.v1.BaseService/SetVelocity")
	if !ok || m.Treat != TreatJudge {
		t.Fatalf("lookup: %+v %v", m, ok)
	}
	if _, ok := tb.Lookup("/viam.component.base.v1.BaseService/DoCommand"); ok {
		t.Fatal("a method absent from the table must not resolve")
	}
	desc, err := RequestDescriptor("/viam.component.base.v1.BaseService/SetVelocity")
	if err != nil {
		t.Fatal(err)
	}
	req := &basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{Y: 300}, Angular: &commonpb.Vector3{Z: 90}}
	raw, _ := proto.Marshal(req)
	got, err := MeasureRequest(desc, raw, m)
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(got["sls.linear_mps"]-0.3) > 1e-9 || math.Abs(got["sls.angular_rps"]-math.Pi/2) > 1e-9 {
		t.Fatalf("measured = %v", got)
	}
	// a negative velocity is a speed of the same magnitude
	raw, _ = proto.Marshal(&basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{Y: -300}})
	got, _ = MeasureRequest(desc, raw, m)
	if math.Abs(got["sls.linear_mps"]-0.3) > 1e-9 || got["sls.angular_rps"] != 0 {
		t.Fatalf("negative/unset measured = %v", got)
	}
}

// PAIL-CASE: table_refusals
// Each malformed table is refused by name — a table that "could not be read"
// must not start an interposer that judges nothing.
func TestTableRefusals(t *testing.T) {
	cases := map[string]string{
		"unknown treat":       strings.Replace(good, "treat: pass", "treat: allow", 1),
		"judge without skill": strings.Replace(good, "    skill: move\n", "", 1),
		"bad class":           strings.Replace(good, "class: MOVE", "class: DRIVE", 1),
		"unknown key":         good + "  /x.Y/Z:\n    treat: pass\n    color: red\n",
		"bad method name":     good + "  BaseService/Foo:\n    treat: pass\n",
		"zero scale":          strings.Replace(good, "scale: 0.001", "scale: 0", 1),
		"pass with skill":     good + "  /x.Y/Z:\n    treat: pass\n    skill: q\n",
		"version 2":           strings.Replace(good, "version: 1", "version: 2", 1),
		"empty methods":       "version: 1\nmethods: {}\n",
	}
	for name, text := range cases {
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// PAIL-CASE: table_measure_path_errors
// A field path that does not resolve is an error, never a silent zero.
func TestMeasurePathErrors(t *testing.T) {
	desc, _ := RequestDescriptor("/viam.component.base.v1.BaseService/SetVelocity")
	raw, _ := proto.Marshal(&basepb.SetVelocityRequest{Name: "base1", Linear: &commonpb.Vector3{Y: 300}})
	for _, path := range []string{"linear.q", "name", "linear", "extra", "linear.y.z"} {
		m := Method{Treat: TreatJudge, Skill: "move", Class: "MOVE", Measures: map[string]Measure{"sls.linear_mps": {Field: path, Scale: 1}}}
		if _, err := MeasureRequest(desc, raw, m); err == nil {
			t.Errorf("path %q: measured without error", path)
		}
	}
	if _, err := RequestDescriptor("/viam.component.base.v1.BaseService/NoSuchRpc"); err == nil {
		t.Error("unknown rpc resolved a descriptor")
	}
}
