// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// The mode of the robot (to-do row 130): the enforce chain, where the gate stands between the commands and the base,
// or the observe (tap) arrangement, where the base reads the commands itself and the gate judges and records only.
// The mode is one line of policy.yaml (gate_mode). This file holds what the commands do with it:
//   - SC-15: an observe policy is installed only with the operator's word (--accept-observe), and the word is refused
//     without an observe policy;
//   - SC-16: an enforce policy is not installed beside a permission that lets another node read the command topic;
//   - what `status` and `check` say first on an observe robot, and what they expect of the bridge there.

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	// the first line of `status` and `check` on an observe robot
	observeBanner = "THIS ROBOT DOES NOT GATE COMMANDS: gate_mode is observe (the gate judges and records only; the bridge stands down)"
	// the line the bridge prints when the policy says observe, before it leaves with status 0
	bridgeStandDown = "PAIL_BRIDGE_STAND_DOWN"
	bridgeUnit      = "pail-bridge.service"
	// the command topic as DDS names it
	commandTopic = "rt/cmd_vel"
	// a comment line of gate.env: the enclaves the operator named with --allow-command-reader. A comment, so that no
	// program is handed a variable it does not know; `status` and `check` read it back.
	readersNote = "# pail-setup: command readers allowed besides the gate: "
)

var (
	gateModeLine = regexp.MustCompile(`\bgate_mode=(\w+) \(policy=`)
	cmdSubsField = regexp.MustCompile(`PAIL_GATE_IO .*\bcmd_subscribers=(\d+)`)
)

// policyObserve tells whether the policy file says gate_mode: observe. Everything else is enforce, as for the gate and
// the bridge: a file that does not read or parse, no key, any other value.
func policyObserve(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var doc struct {
		GateMode *string `yaml:"gate_mode"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return false
	}
	return doc.GateMode != nil && *doc.GateMode == "observe"
}

// policyAmbiguity names what makes two YAML readers disagree about a policy file ("" when nothing does). The gate and
// the bridge read the file with one parser and this tool with another; they agree on ordinary files. They do not agree
// on a file with a second document, or with a line break only some readers know (a bare carriage return, U+0085,
// U+2028, U+2029): one reader can see `gate_mode: observe` where the other sees a comment. Such a file is refused.
func policyAmbiguity(b []byte) string {
	for i, c := range b {
		if c == '\r' && (i+1 >= len(b) || b[i+1] != '\n') {
			return "a carriage return that is not followed by a line feed"
		}
	}
	for _, r := range string(b) {
		switch r {
		case '\u0085', '\u2028', '\u2029':
			return fmt.Sprintf("the line break character U+%04X", r)
		}
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	var first, second yaml.Node
	if err := dec.Decode(&first); err != nil {
		return "" // SC-9 says what is wrong with a file that does not parse
	}
	if err := dec.Decode(&second); !errors.Is(err, io.EOF) {
		return "more than one YAML document"
	}
	return ""
}

// allowedReaders reads back the names of --allow-command-reader from the placed gate.env.
func allowedReaders(etc string) []string {
	b, err := os.ReadFile(filepath.Join(etc, "gate.env"))
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, readersNote) {
			return splitNames(strings.TrimPrefix(line, readersNote))
		}
	}
	return nil
}

func splitNames(list string) []string {
	var out []string
	for _, name := range strings.Split(list, ",") {
		if name = strings.TrimSpace(name); name != "" {
			out = append(out, name)
		}
	}
	return out
}

// enclaveName tells whether s is an enclave path as --allow-command-reader takes it: plain names joined by "/".
func enclaveName(s string) bool {
	for _, part := range strings.Split(s, "/") {
		if !plainName(part) {
			return false
		}
	}
	return s != ""
}

// judgeGateWord adds to CK-3 what the gate itself said in this start, against the installed policy file:
//   - its mode line: the gate reads the mode once, at its start, with its own reader. When that line and the file
//     disagree, the banner of this command would be wrong, so the line fails;
//   - on an enforce robot, the number of subscribers of the command topic it reports. More than the gate itself means
//     that another program reads the commands: a base driver left on /cmd_vel takes them around the gate.
//
// An older gate writes neither; then nothing is added. ok=false carries the failure text.
func judgeGateWord(observe bool, lines []string, allowed []string) (ok bool, text string) {
	said := ""
	subs := -1
	for _, l := range lines {
		if m := gateModeLine.FindStringSubmatch(l); m != nil {
			said = m[1]
		}
		if m := cmdSubsField.FindStringSubmatch(l); m != nil {
			subs, _ = strconv.Atoi(m[1])
		}
	}
	if said != "" && said != modeName(observe) {
		return false, fmt.Sprintf("the gate started with gate_mode=%s but /etc/pail/policy.yaml now says %s: the gate reads the mode at its "+
			"start only; run pail-setup install again (or restart the services) so that both agree", said, modeName(observe))
	}
	if observe || subs <= 1 {
		return true, ""
	}
	if len(allowed) == 0 {
		return false, fmt.Sprintf("%d programs subscribe /cmd_vel, the gate among them: in the enforce arrangement only the gate reads the "+
			"commands; another reader (a base driver left on /cmd_vel) takes them around the gate", subs)
	}
	return true, fmt.Sprintf("%d programs subscribe /cmd_vel; allowed at installation besides the gate: %s", subs, strings.Join(allowed, ", "))
}

func modeName(observe bool) string {
	if observe {
		return "observe"
	}
	return "enforce"
}

// unitsThatRun are the services that stay active after a start: in observe the bridge stands down (status 0, not
// started again), so it is not waited for.
func unitsThatRun(observe bool) []string {
	var out []string
	for _, unit := range stopOrder {
		if observe && unit == bridgeUnit {
			continue
		}
		out = append(out, unit)
	}
	return out
}

// judgeServices is CK-2. Enforce: the three services are active. Observe: the gate and the agent are active and the
// bridge is not; a bridge that runs there did not read the policy as observe.
func judgeServices(observe bool, active func(string) bool) (string, string, string) {
	var down []string
	for _, unit := range unitsThatRun(observe) {
		if !active(unit) {
			down = append(down, unit)
		}
	}
	switch {
	case len(down) > 0:
		return "CK-2", "FAIL", "not active: " + strings.Join(down, ", ")
	case observe && active(bridgeUnit):
		return "CK-2", "FAIL", bridgeUnit + " is active although gate_mode is observe: this bridge did not stand down (an older bridge, or it reads another policy file)"
	case observe:
		return "CK-2", "PASS", strings.Join(unitsThatRun(true), ", ") + " are active; " + bridgeUnit + " stood down (gate_mode: observe)"
	}
	return "CK-2", "PASS", strings.Join(stopOrder, ", ") + " are active"
}

// judgeBridge is CK-4, on the journal of the bridge's current start.
func judgeBridge(observe bool, lines []string) (string, string, string) {
	stood := hasLine(lines, bridgeStandDown)
	switch {
	case observe && stood:
		return "CK-4", "PASS", "the bridge stood down (gate_mode: observe)"
	case observe:
		return "CK-4", "FAIL", fmt.Sprintf("no line %q in this start of %s although gate_mode is observe", bridgeStandDown, bridgeUnit)
	case stood:
		return "CK-4", "FAIL", "the bridge stood down although the installed policy does not say gate_mode: observe (it reads another policy file)"
	case hasLine(lines, bridgePrefl):
		return "CK-4", "PASS", "the bridge passed its start-up checks"
	}
	return "CK-4", "FAIL", fmt.Sprintf("no line %q in this start of %s", bridgePrefl, bridgeUnit)
}

// topicPattern turns a DDS topic expression (fnmatch: *, ?, [set]) into a regular expression. The star crosses "/",
// as fnmatch does without FNM_PATHNAME. An expression that does not translate is taken to match (nil).
func topicPattern(expr string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(expr); i++ {
		switch c := expr[i]; c {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		case '[':
			end := strings.IndexByte(expr[i+1:], ']')
			if end <= 0 {
				return nil
			}
			set := expr[i+1 : i+1+end]
			// a set that starts with "]" or holds a POSIX class ("[[:lower:]]") does not end at the first "]":
			// not translated, taken to match
			if strings.HasPrefix(expr[i+1:], "]") || strings.HasPrefix(expr[i+1:], "!]") || strings.Contains(set, "[") {
				return nil
			}
			if set[0] == '!' {
				set = "^" + set[1:]
			}
			b.WriteString("[" + strings.ReplaceAll(set, `\`, `\\`) + "]")
			i += end + 1
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil
	}
	return re
}

// commandGrant reads a permissions document and returns the subscribe expression of an allow rule that covers the
// command topic ("" when none does). Every grant of the document is read; deny rules take nothing away, and a grant
// whose default is ALLOW covers every topic no rule names.
func commandGrant(p7s []byte) (string, error) {
	start := bytes.Index(p7s, []byte("<dds"))
	end := bytes.LastIndex(p7s, []byte("</dds>"))
	if start < 0 || end < start {
		return "", fmt.Errorf("no permissions document inside")
	}
	if decl := bytes.LastIndex(p7s[:start], []byte("<?xml")); decl >= 0 {
		start = decl
	}
	var doc struct {
		Grants []struct {
			Allow []struct {
				Subscribe []struct {
					Topics []string `xml:"topics>topic"`
				} `xml:"subscribe"`
			} `xml:"allow_rule"`
			Default string `xml:"default"`
		} `xml:"permissions>grant"`
	}
	if err := xml.Unmarshal(p7s[start:end+len("</dds>")], &doc); err != nil {
		return "", err
	}
	if len(doc.Grants) == 0 {
		return "", fmt.Errorf("no grant inside")
	}
	for _, g := range doc.Grants {
		if strings.EqualFold(strings.TrimSpace(g.Default), "ALLOW") {
			return "<default>ALLOW</default>", nil
		}
		for _, a := range g.Allow {
			for _, s := range a.Subscribe {
				for _, topic := range s.Topics {
					topic = strings.TrimSpace(topic)
					if re := topicPattern(topic); re == nil || re.MatchString(commandTopic) {
						return topic, nil
					}
				}
			}
		}
	}
	return "", nil
}

// SC-15: the mode of the policy and the operator's word agree.
func (c *checkContext) sc15(out *checked) *refused {
	out.observe = policyObserve(c.file("policy.yaml"))
	if c.placed {
		return nil // a placed observe configuration had the word when it was installed
	}
	if b, err := os.ReadFile(c.file("policy.yaml")); err == nil {
		if what := policyAmbiguity(b); what != "" {
			return refuse("SC-15", "policy.yaml holds %s: the gate and this tool could read gate_mode differently; remove it", what)
		}
	}
	switch {
	case out.observe && !c.o.acceptObserve:
		return refuse("SC-15", "policy.yaml says gate_mode: observe: the gate would judge and record and NOT gate commands (the base reads "+
			"them itself); pass --accept-observe to install this on purpose")
	case !out.observe && c.o.acceptObserve:
		return refuse("SC-15", "--accept-observe was given but policy.yaml does not say gate_mode: observe: this robot would gate commands")
	case out.observe && c.o.commandReaders != "":
		return refuse("SC-15", "--allow-command-reader belongs to the enforce arrangement; policy.yaml says gate_mode: observe, where the "+
			"base reads the commands itself")
	}
	return nil
}

// SC-16: in the enforce arrangement only the gate may read the command topic. A subscribe permission another enclave
// holds for it (left from the tap arrangement, or too wide) lets that node take the commands around the gate, and no
// start-up line shows it. Read at installation only: the other enclaves are not placed.
func (c *checkContext) sc16(out *checked) *refused {
	if c.placed || out.observe {
		return nil
	}
	allowed := map[string]bool{}
	for _, name := range splitNames(c.o.commandReaders) {
		allowed[name] = true
	}
	// an enclave is a folder that holds a permissions document or an identity; folders above it are namespaces
	// (ros2 security makes enclaves/a/b for the enclave /a/b). The gate's own enclave is the one reader of the chain.
	root := c.file("sros2_keystore/enclaves")
	var names []string
	marks := map[string]bool{"permissions.p7s": true, "permissions.xml": true, "cert.pem": true, "key.pem": true}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && marks[d.Name()] {
			if rel, rerr := filepath.Rel(root, filepath.Dir(p)); rerr == nil && rel != "." && rel != pailEnclaves[0] {
				names = append(names, filepath.ToSlash(rel))
			}
		}
		return nil
	})
	if err != nil {
		return refuse("SC-16", "sros2_keystore/enclaves: %v", err)
	}
	sort.Strings(names)
	seen := ""
	for _, name := range names {
		if name == seen {
			continue
		}
		seen = name
		rel := "sros2_keystore/enclaves/" + name + "/permissions.p7s"
		b, err := os.ReadFile(c.file(rel))
		if err != nil {
			return refuse("SC-16", "enclave %s: its permissions cannot be read, so it cannot be told whether it may read /cmd_vel: %v", name, err)
		}
		topic, err := commandGrant(b)
		if err != nil {
			return refuse("SC-16", "enclave %s: %s cannot be read, so it cannot be told whether it may read /cmd_vel: %v", name, rel, err)
		}
		if topic != "" && !allowed[name] {
			return refuse("SC-16", "enclave %s may subscribe /cmd_vel (%s in %s): in the enforce arrangement only the gate reads "+
				"the commands, and a permission left from the tap arrangement lets the base read them unfiltered; remove the grant, or "+
				"name the enclave with --allow-command-reader if it only records", name, topic, rel)
		}
	}
	return nil
}
