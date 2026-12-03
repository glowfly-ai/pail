// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// Package table is the interposer's treatment table: one row per
// gRPC method, as DATA. The Microduck adapter matches methods in code
// (classify.rs); a gRPC robot has hundreds of methods across many services,
// and what to do with each is a deployment fact, not a code fact.
//
// Vocabulary of `treat`:
//
//	judge    the request is measured (proto reflection over `measures`) and
//	         handed to the gate; forwarded only on PERMIT
//	pass     forwarded as-is: read-only queries and the robot's own Stop
//	deny     refused without asking the gate: a command whose envelope cannot
//	         be measured in GUARDRAILS.tsv units (SetPower is -1..1, not m/s)
//	session  answered by the interposer itself and NEVER forwarded — the robot
//	         only ever sees PAIL's session (G-ADP-17, the Viam form of "the
//	         requester cannot take the lease")
//
// A method absent from the table is refused (fail-closed), like a skill absent
// from the registry.
package table

import (
	"fmt"
	"math"
	"os"
	"sort"
	"strings"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"
	"gopkg.in/yaml.v3"
)

type Treat string

const (
	TreatJudge   Treat = "judge"
	TreatPass    Treat = "pass"
	TreatDeny    Treat = "deny"
	TreatSession Treat = "session"
)

// Measure names where in the request a GUARDRAILS.tsv value lives: a dotted
// field path into the request message and a scale into the vocabulary's unit
// (Viam sends mm/s and deg/s; the vocabulary is m/s and rad/s).
type Measure struct {
	Field string  `yaml:"field"`
	Scale float64 `yaml:"scale"`
}

type Method struct {
	Treat Treat `yaml:"treat"`
	// judge only: the registry skill name (config/skills.<robot_class>.yaml) and
	// its action class (MOVE|MANIPULATE|ACTUATE|NONE).
	Skill    string             `yaml:"skill"`
	Class    string             `yaml:"class"`
	Measures map[string]Measure `yaml:"measures"`
	// judge only: "response" = the RPC blocks until the motion is done, so its
	// response IS the robot's completion report (SK-3 robot_report rows).
	Complete string `yaml:"complete"`
	// judge only: the request field that names the target component. A judged
	// request must name the component this interposer serves: the safe-state Stop
	// goes to that component and to no other.
	Component string `yaml:"component"`
	// judge only: request fields that are forwarded without being measured, by
	// dotted path (a distance, an angle). Naming them is a statement: nothing in
	// GUARDRAILS.tsv units bounds them; the step's duration and the speed do.
	Carry []string `yaml:"carry"`
}

type Table struct {
	Version int               `yaml:"version"`
	Methods map[string]Method `yaml:"methods"`
}

var classes = map[string]int32{"MOVE": 1, "MANIPULATE": 2, "ACTUATE": 4, "NONE": 8}

// ClassBit is the kClass* bit the gate's CommandInput.requested_class carries.
func ClassBit(class string) (int32, bool) {
	b, ok := classes[class]
	return b, ok
}

// Load reads and validates the table. Strict: unknown keys, unknown treat
// words, a judge row without skill/class, a measure without a field, and a
// method name not of the form /package.Service/Method are all refused —
// "could not read" must not become "nothing judged".
func Load(path string) (*Table, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

func Parse(b []byte) (*Table, error) {
	var t Table
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&t); err != nil {
		return nil, fmt.Errorf("table: %w", err)
	}
	if t.Version != 1 {
		return nil, fmt.Errorf("table: version must be 1 (got %d)", t.Version)
	}
	if len(t.Methods) == 0 {
		return nil, fmt.Errorf("table: methods is empty — an empty table authorizes nothing and denies everything; write it out")
	}
	for name, m := range t.Methods {
		if !strings.HasPrefix(name, "/") || strings.Count(name, "/") != 2 {
			return nil, fmt.Errorf("table: %q is not a /package.Service/Method name", name)
		}
		switch m.Treat {
		case TreatJudge:
			if m.Skill == "" {
				return nil, fmt.Errorf("table: %s: judge needs a skill", name)
			}
			if _, ok := classes[m.Class]; !ok {
				return nil, fmt.Errorf("table: %s: class %q is not MOVE|MANIPULATE|ACTUATE|NONE", name, m.Class)
			}
			for n, ms := range m.Measures {
				if n == "" || ms.Field == "" {
					return nil, fmt.Errorf("table: %s: measure needs a name and a field", name)
				}
				if ms.Scale == 0 || math.IsNaN(ms.Scale) || math.IsInf(ms.Scale, 0) {
					return nil, fmt.Errorf("table: %s: measure %s: scale must be a finite non-zero number", name, n)
				}
			}
			if m.Complete != "" && m.Complete != "response" {
				return nil, fmt.Errorf("table: %s: complete must be empty or \"response\"", name)
			}
			for _, c := range m.Carry {
				if c == "" {
					return nil, fmt.Errorf("table: %s: carry names a field path; an empty one names nothing", name)
				}
			}
		case TreatPass, TreatDeny, TreatSession:
			if m.Skill != "" || m.Class != "" || len(m.Measures) > 0 || m.Complete != "" || m.Component != "" || len(m.Carry) > 0 {
				return nil, fmt.Errorf("table: %s: %s rows carry no skill/class/measures/complete/component/carry", name, m.Treat)
			}
		default:
			return nil, fmt.Errorf("table: %s: treat %q is not judge|pass|deny|session", name, m.Treat)
		}
	}
	return &t, nil
}

// Validate checks every judge row against the request type of its method: the
// method is a known one, every measure names a numeric scalar field, every
// `carry` names a scalar field (a carried message would exempt everything under
// it from the accounting of Inspect), and `component` names a string field of
// the request itself. It needs the API's descriptors to be linked into the
// binary, which is why it is not part of Parse.
func (t *Table) Validate() error {
	names := make([]string, 0, len(t.Methods))
	for name := range t.Methods {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		m := t.Methods[name]
		if m.Treat != TreatJudge {
			continue
		}
		desc, err := RequestDescriptor(name)
		if err != nil {
			return fmt.Errorf("table: %w", err)
		}
		for measure, ms := range m.Measures {
			fd, err := leaf(desc, ms.Field)
			if err != nil {
				return fmt.Errorf("table: %s: measure %s: %w", name, measure, err)
			}
			if !numeric(fd.Kind()) {
				return fmt.Errorf("table: %s: measure %s: field %q is %s, not numeric", name, measure, ms.Field, fd.Kind())
			}
		}
		for _, c := range m.Carry {
			if _, err := leaf(desc, c); err != nil {
				return fmt.Errorf("table: %s: carry: %w", name, err)
			}
		}
		if m.Component != "" {
			fd := desc.Fields().ByName(protoreflect.Name(m.Component))
			if fd == nil || fd.Kind() != protoreflect.StringKind || fd.IsList() || fd.IsMap() {
				return fmt.Errorf("table: %s: component %q is not a string field of %s", name, m.Component, desc.FullName())
			}
		}
	}
	return nil
}

// leaf resolves a dotted path of singular fields to its last field and
// requires that field to be a scalar: not a message, a list or a map.
func leaf(desc protoreflect.MessageDescriptor, path string) (protoreflect.FieldDescriptor, error) {
	cur := desc
	parts := strings.Split(path, ".")
	for i, p := range parts {
		fd := cur.Fields().ByName(protoreflect.Name(p))
		if fd == nil {
			return nil, fmt.Errorf("%s has no field %q (path %s)", cur.FullName(), p, path)
		}
		if fd.IsList() || fd.IsMap() {
			return nil, fmt.Errorf("field %q is repeated or a map, not a scalar (path %s)", p, path)
		}
		isMessage := fd.Kind() == protoreflect.MessageKind || fd.Kind() == protoreflect.GroupKind
		if i == len(parts)-1 {
			if isMessage {
				return nil, fmt.Errorf("path %s names a message, not a scalar field", path)
			}
			return fd, nil
		}
		if !isMessage {
			return nil, fmt.Errorf("field %q is not a message but the path continues (%s)", p, path)
		}
		cur = fd.Message()
	}
	return nil, fmt.Errorf("empty path")
}

func numeric(k protoreflect.Kind) bool {
	switch k {
	case protoreflect.DoubleKind, protoreflect.FloatKind,
		protoreflect.Int32Kind, protoreflect.Int64Kind, protoreflect.Sint32Kind, protoreflect.Sint64Kind,
		protoreflect.Sfixed32Kind, protoreflect.Sfixed64Kind,
		protoreflect.Uint32Kind, protoreflect.Uint64Kind, protoreflect.Fixed32Kind, protoreflect.Fixed64Kind:
		return true
	}
	return false
}

// Lookup returns the row for a gRPC full method name ("/pkg.Svc/Method").
func (t *Table) Lookup(fullMethod string) (Method, bool) {
	m, ok := t.Methods[fullMethod]
	return m, ok
}

// Skills lists the distinct skill names the judge rows reference, sorted —
// what the preflight compares against the registry.
func (t *Table) Skills() []string {
	set := map[string]struct{}{}
	for _, m := range t.Methods {
		if m.Treat == TreatJudge {
			set[m.Skill] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// MeasureNames lists the distinct GUARDRAILS.tsv names the table measures —
// the adapter's `measures` declaration (ADAPTERS.tsv), derived, not restated.
func (t *Table) MeasureNames() []string {
	set := map[string]struct{}{}
	for _, m := range t.Methods {
		for n := range m.Measures {
			set[n] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// RequestDescriptor finds the request message type of a gRPC method through the
// global registry — the go.viam.com/api packages register their descriptors on
// import, so the interposer needs no hand-written type switch per method.
func RequestDescriptor(fullMethod string) (protoreflect.MessageDescriptor, error) {
	name := strings.ReplaceAll(strings.TrimPrefix(fullMethod, "/"), "/", ".")
	d, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName(name))
	if err != nil {
		return nil, fmt.Errorf("method %s: %w", fullMethod, err)
	}
	md, ok := d.(protoreflect.MethodDescriptor)
	if !ok {
		return nil, fmt.Errorf("method %s: %s is not a method descriptor", fullMethod, name)
	}
	return md.Input(), nil
}

// MeasureRequest decodes the raw request bytes against the method's request
// type and evaluates every measure. A path that does not resolve to a numeric
// field is an error, not a zero: a table that names a field the message does
// not have would otherwise measure "0 m/s" for every command and pass.
func MeasureRequest(desc protoreflect.MessageDescriptor, raw []byte, m Method) (map[string]float64, error) {
	msg := dynamicpb.NewMessage(desc)
	if err := proto.Unmarshal(raw, msg); err != nil {
		return nil, fmt.Errorf("request does not decode as %s: %w", desc.FullName(), err)
	}
	out := make(map[string]float64, len(m.Measures))
	for name, ms := range m.Measures {
		v, err := Extract(msg, ms.Field)
		if err != nil {
			return nil, fmt.Errorf("measure %s: %w", name, err)
		}
		out[name] = math.Abs(v) * ms.Scale
	}
	return out, nil
}

// Inspect is what the judged path does with a request before the gate sees it:
// decode it, account for everything it carries, and measure it.
//
// The request is forwarded byte for byte, so content the table does not know
// would reach the robot unjudged. Every populated field must therefore be one
// of: a measured field, a field the row carries by name, or the component name
// (which must be `component`, the one this interposer serves). Anything else —
// another velocity axis, a populated `extra`, a field this build's schema does
// not have — refuses the request as unmeasurable. Empty sub-messages and zero
// values carry nothing and are accepted.
func Inspect(desc protoreflect.MessageDescriptor, raw []byte, m Method, component string) (map[string]float64, error) {
	msg := dynamicpb.NewMessage(desc)
	if err := proto.Unmarshal(raw, msg); err != nil {
		return nil, fmt.Errorf("request does not decode as %s: %w", desc.FullName(), err)
	}
	allowed := map[string]struct{}{}
	for _, ms := range m.Measures {
		allowed[ms.Field] = struct{}{}
	}
	for _, c := range m.Carry {
		allowed[c] = struct{}{}
	}
	if m.Component != "" {
		allowed[m.Component] = struct{}{}
		fd := desc.Fields().ByName(protoreflect.Name(m.Component))
		if fd == nil || fd.Kind() != protoreflect.StringKind || fd.IsList() {
			return nil, fmt.Errorf("%s has no string field %q to name the component", desc.FullName(), m.Component)
		}
		got := msg.Get(fd).String()
		if got == "" {
			return nil, fmt.Errorf("the request names no component (field %q is empty); this interposer serves %q", m.Component, component)
		}
		if got != component {
			return nil, fmt.Errorf("the request targets component %q; this interposer serves %q", got, component)
		}
	}
	var stray []string
	if err := account(msg, "", allowed, &stray); err != nil {
		return nil, err
	}
	if len(stray) > 0 {
		sort.Strings(stray)
		return nil, fmt.Errorf("fields set but neither measured nor carried by this row: %s", strings.Join(stray, ", "))
	}
	out := make(map[string]float64, len(m.Measures))
	for name, ms := range m.Measures {
		v, err := Extract(msg, ms.Field)
		if err != nil {
			return nil, fmt.Errorf("measure %s: %w", name, err)
		}
		out[name] = math.Abs(v) * ms.Scale
	}
	return out, nil
}

// account lists every populated field under msg that `allowed` does not name,
// and fails on a field number the schema does not have.
func account(msg protoreflect.Message, prefix string, allowed map[string]struct{}, stray *[]string) error {
	if len(msg.GetUnknown()) > 0 {
		where := strings.TrimSuffix(prefix, ".")
		if where == "" {
			where = string(msg.Descriptor().FullName())
		}
		return fmt.Errorf("the request carries an unknown field in %s: this build cannot measure what it does not know", where)
	}
	var err error
	msg.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		path := prefix + string(fd.Name())
		if _, ok := allowed[path]; ok {
			return true
		}
		if !fd.IsList() && !fd.IsMap() && (fd.Kind() == protoreflect.MessageKind || fd.Kind() == protoreflect.GroupKind) {
			before := len(*stray)
			if err = account(v.Message(), path+".", allowed, stray); err != nil {
				return false
			}
			// report a stray sub-tree once, by its root, when nothing under it is allowed
			if len(*stray) > before && !hasPrefix(allowed, path+".") {
				*stray = append((*stray)[:before], path)
			}
			return true
		}
		*stray = append(*stray, path)
		return true
	})
	return err
}

func hasPrefix(allowed map[string]struct{}, prefix string) bool {
	for k := range allowed {
		if strings.HasPrefix(k, prefix) {
			return true
		}
	}
	return false
}

// Extract walks a dotted path of singular fields and returns the numeric leaf.
// An unset message along the path reads as its default (proto3: zero), which is
// the honest value for "the request did not ask for that axis".
func Extract(msg protoreflect.Message, path string) (float64, error) {
	parts := strings.Split(path, ".")
	cur := msg
	for i, p := range parts {
		fd := cur.Descriptor().Fields().ByName(protoreflect.Name(p))
		if fd == nil {
			return 0, fmt.Errorf("%s has no field %q (path %s)", cur.Descriptor().FullName(), p, path)
		}
		if fd.IsList() || fd.IsMap() {
			return 0, fmt.Errorf("field %q is repeated/map — not a scalar path (%s)", p, path)
		}
		last := i == len(parts)-1
		if !last {
			if fd.Kind() != protoreflect.MessageKind {
				return 0, fmt.Errorf("field %q is not a message but the path continues (%s)", p, path)
			}
			cur = cur.Get(fd).Message()
			continue
		}
		v := cur.Get(fd)
		switch fd.Kind() {
		case protoreflect.DoubleKind, protoreflect.FloatKind:
			return v.Float(), nil
		case protoreflect.Int32Kind, protoreflect.Int64Kind, protoreflect.Sint32Kind, protoreflect.Sint64Kind,
			protoreflect.Sfixed32Kind, protoreflect.Sfixed64Kind:
			return float64(v.Int()), nil
		case protoreflect.Uint32Kind, protoreflect.Uint64Kind, protoreflect.Fixed32Kind, protoreflect.Fixed64Kind:
			return float64(v.Uint()), nil
		default:
			return 0, fmt.Errorf("field %q is %s, not numeric (%s)", p, fd.Kind(), path)
		}
	}
	return 0, fmt.Errorf("empty path")
}
