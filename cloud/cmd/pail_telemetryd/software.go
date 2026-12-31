// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sort"

	"github.com/glowfly/pail/services/internal/blackbox"
	"github.com/glowfly/pail/services/internal/buildinfo"
)

// GET /v1/telemetry/software (EC-2, EUC D2): which build of each component the
// chain says is running, and whether the SBOM on disk is the one that build
// claims. Every answer is a word, never a fold:
//
//	source           sealed (chain has ATTESTATION/CONFIG_SEALED, or the agent's own SOFTWARE_INVENTORY entry, for it) · unsealed
//	build_info_state valid · invalid (present but not the 7-token form) · absent
//	sbom.state       present (file there and sha256 == claim) · hash_mismatch ·
//	                 absent (no file) · unclaimed (file there, build_info claims no hash)
//
// The rows are the closed component vocabulary, so a component that never
// attested is a row that says so — not a missing row. Reads the chain
// directly (blackbox.WalkDir) rather than the ledger index: the index carries
// no build_info column and adding one is a schema bump for a value that is
// read once per query.

type sbomView struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
	Format string `json:"format"`
	State  string `json:"state"`
	Note   string `json:"note,omitempty"` // v2: content_addressed_corrupt
}

type softwareComponent struct {
	Component      string   `json:"component"`
	BuildInfo      string   `json:"build_info"`
	BuildInfoState string   `json:"build_info_state"`
	Source         string   `json:"source"`
	Kind           string   `json:"kind"`
	Seq            uint64   `json:"seq"`
	UnixMs         uint64   `json:"unix_ms"`
	Error          string   `json:"error,omitempty"`
	SBOM           sbomView `json:"sbom"`
}

type softwareResponse struct {
	Version    int                 `json:"version"`
	Source     string              `json:"source"`
	SBOMDir    string              `json:"sbom_dir"`
	Components []softwareComponent `json:"components"`
	Errors     []string            `json:"errors"`
	// S-0: only when robots are mixed, so a one-robot answer keeps its old bytes.
	AmbiguousFleet      *bool `json:"ambiguous_fleet,omitempty"`
	FleetRobots         *int  `json:"fleet_robots,omitempty"`
	UnattributedRecords *int  `json:"unattributed_records,omitempty"`
}

// softwareComponentV2 is one row of the per-robot answer (?v=2).
type softwareComponentV2 struct {
	RobotID        string   `json:"robot_id"`
	Attribution    string   `json:"attribution"` // shared | robot | unattributed | none
	Component      string   `json:"component"`
	BuildInfo      string   `json:"build_info"`
	BuildInfoState string   `json:"build_info_state"`
	Source         string   `json:"source"`
	Kind           string   `json:"kind"`
	Seq            uint64   `json:"seq"`
	UnixMs         uint64   `json:"unix_ms"`
	Error          string   `json:"error,omitempty"`
	SBOM           sbomView `json:"sbom"`
}

type softwareResponseV2 struct {
	Version             int                   `json:"version"`
	Source              string                `json:"source"`
	Meaning             string                `json:"meaning"` // last_recorded_build: not the running build, not list completeness
	SBOMDir             string                `json:"sbom_dir"`
	Robots              []string              `json:"robots"`
	UnattributedRecords int                   `json:"unattributed_records"`
	Components          []softwareComponentV2 `json:"components"`
	Errors              []string              `json:"errors"`
}

// sbomFileFor maps a component to the SBOM file its image ships. The four Go
// components are one module and one image, so they share one part list; the
// mirror ships inside the gate image.
func sbomFileFor(component string) string {
	switch component {
	case "pep_gate", "permit_mirror":
		return "pep_gate.cdx.json"
	}
	return "pail_services_go.cdx.json"
}

// buildClaim is what one record says about the build of a component.
type buildClaim struct {
	Component string `json:"component"`
	BuildInfo string `json:"build_info"`
	RobotID   string `json:"robot_id"`
}

// buildClaimOf reads a build from record 60, 61 or 62. Of record 62 only the entry "agent" names one (the robot agent, by its
// own word); the other entries give an empty component. false: the payload cannot be read.
func buildClaimOf(r blackbox.Record) (buildClaim, bool) {
	var p buildClaim
	if r.Type != blackbox.RecordSoftwareInventory {
		return p, json.Unmarshal(r.Payload, &p) == nil && p.Component != ""
	}
	var o struct {
		Entry       string `json:"entry"`
		RobotID     string `json:"robot_id"`
		Observation struct {
			Agent struct {
				BuildInfo string `json:"build_info"`
			} `json:"agent"`
		} `json:"observation"`
	}
	if json.Unmarshal(r.Payload, &o) != nil {
		return p, false
	}
	if o.Entry == "agent" {
		p = buildClaim{Component: "robot_agent", BuildInfo: o.Observation.Agent.BuildInfo, RobotID: o.RobotID}
	}
	return p, true
}

type sealedBuild struct {
	buildInfo string
	kind      string
	seq       uint64
	unixMs    uint64
}

// latestBuilds walks the chain once and keeps, per component, the newest
// record that carries a build_info field. A record whose payload does not
// parse is counted, not skipped silently.
func latestBuilds(dir string) (map[string]sealedBuild, int, error) {
	out, skipped, _, err := latestBuildsFleet(dir)
	return out, skipped, err
}

// fleetFacts is what the v1 header needs to say that robots were mixed.
type fleetFacts struct {
	robots       map[string]bool
	unattributed int
}

func latestBuildsFleet(dir string) (map[string]sealedBuild, int, fleetFacts, error) {
	out := map[string]sealedBuild{}
	facts := fleetFacts{robots: map[string]bool{}}
	skipped := 0
	_, err := blackbox.WalkDir(dir, func(r blackbox.Record) error {
		var kind string
		switch r.Type {
		case blackbox.RecordAttestation:
			kind = "ATTESTATION"
		case blackbox.RecordConfigSealed:
			kind = "CONFIG_SEALED"
		case blackbox.RecordSoftwareInventory:
			kind = "SOFTWARE_INVENTORY"
		default:
			return nil
		}
		p, ok := buildClaimOf(r)
		if !ok {
			skipped++
			return nil
		}
		if p.Component == "" {
			return nil // a software observation that is not the agent's own build
		}
		out[p.Component] = sealedBuild{buildInfo: p.BuildInfo, kind: kind, seq: r.SegmentSeq, unixMs: r.UnixMs}
		if isRobotComponent(p.Component) {
			if p.RobotID != "" {
				facts.robots[p.RobotID] = true
			} else {
				facts.unattributed++
			}
		}
		return nil
	})
	return out, skipped, facts, err
}

// robotComponents run once per robot; sharedComponents once per deployment.
// Both keep the order of buildinfo.Components (S-0). They live here, not in
// internal/buildinfo, whose bytes are frozen by the rc23 review ledger.
var (
	robotComponents  = []string{"pep_gate", "robot_agent", "permit_mirror"}
	sharedComponents = []string{"issuer", "telemetryd"}
)

func isRobotComponent(c string) bool {
	for _, x := range robotComponents {
		if x == c {
			return true
		}
	}
	return false
}

// rowKey is the v2 selection key: shared components once, robot components
// per robot, robot components without robot_id apart (never merged into a robot).
type rowKey struct{ robot, component, attr string }

func latestBuildsByRobot(dir string) (map[rowKey]sealedBuild, []string, int, int, error) {
	out := map[rowKey]sealedBuild{}
	robots := map[string]bool{}
	unattributed, skipped := 0, 0
	_, err := blackbox.WalkDir(dir, func(r blackbox.Record) error {
		var kind string
		switch r.Type {
		case blackbox.RecordAttestation:
			kind = "ATTESTATION"
		case blackbox.RecordConfigSealed:
			kind = "CONFIG_SEALED"
		case blackbox.RecordSoftwareInventory:
			kind = "SOFTWARE_INVENTORY"
		default:
			return nil
		}
		p, ok := buildClaimOf(r)
		if !ok {
			skipped++
			return nil
		}
		if p.Component == "" {
			return nil // a software observation that is not the agent's own build
		}
		k := rowKey{component: p.Component, attr: "shared"}
		if isRobotComponent(p.Component) {
			if p.RobotID != "" {
				k.robot, k.attr = p.RobotID, "robot"
				robots[p.RobotID] = true
			} else {
				k.attr = "unattributed"
				unattributed++
			}
		}
		out[k] = sealedBuild{buildInfo: p.BuildInfo, kind: kind, seq: r.SegmentSeq, unixMs: r.UnixMs}
		return nil
	})
	var list []string
	for r := range robots {
		list = append(list, r)
	}
	sort.Strings(list)
	return out, list, unattributed, skipped, err
}

func sbomState(dir, file, claim string) sbomView {
	v := sbomView{File: file, Format: "cyclonedx-json"}
	b, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		v.State = "absent"
		return v
	}
	sum := sha256.Sum256(b)
	v.SHA256 = hex.EncodeToString(sum[:])
	switch {
	case claim == "":
		v.State = "unclaimed"
	case claim == v.SHA256:
		v.State = "present"
	default:
		v.State = "hash_mismatch"
	}
	return v
}

// sbomStateV2 looks for the content-addressed SBOM (<claim>.cdx.json) first. A
// file under that name whose bytes do not hash to the name is a mismatch; it
// never falls back to an older file that happens to match.
func sbomStateV2(dir, component, claim string) sbomView {
	if claim != "" && claim != "-" {
		name := claim + ".cdx.json"
		if b, err := os.ReadFile(filepath.Join(dir, name)); err == nil {
			sum := sha256.Sum256(b)
			v := sbomView{File: name, SHA256: hex.EncodeToString(sum[:]), Format: "cyclonedx-json", State: "present"}
			if v.SHA256 != claim {
				v.State, v.Note = "hash_mismatch", "content_addressed_corrupt"
			}
			return v
		}
	}
	return sbomState(dir, sbomFileFor(component), claim)
}

func rowV2(robot, attr, c string, b sealedBuild, ok bool, sbomDir string) softwareComponentV2 {
	row := softwareComponentV2{RobotID: robot, Attribution: attr, Component: c, Source: "unsealed", BuildInfoState: "absent"}
	claim := ""
	if ok {
		row.Source, row.Kind, row.Seq, row.UnixMs, row.BuildInfo = "sealed", b.kind, b.seq, b.unixMs, b.buildInfo
		if b.buildInfo != "" {
			if info, perr := buildinfo.Parse(b.buildInfo); perr != nil {
				row.BuildInfoState = "invalid"
				row.Error = perr.Error()
			} else {
				row.BuildInfoState = "valid"
				claim = info.SBOMSHA256
			}
		}
	}
	row.SBOM = sbomStateV2(sbomDir, c, claim)
	return row
}

// softwareViewV2 is the per-robot answer (S-0). Row order: shared (vocabulary
// order), each robot's components (robot id order, then vocabulary order),
// unattributed rows, then "none" rows when no robot is known.
func softwareViewV2(blackboxDir, sbomDir string) (softwareResponseV2, int) {
	out := softwareResponseV2{Version: 2, Meaning: "last_recorded_build", SBOMDir: sbomDir, Robots: []string{},
		Components: []softwareComponentV2{}, Errors: []string{}}
	builds, robots, unattributed, skipped, err := latestBuildsByRobot(blackboxDir)
	if err != nil {
		out.Source = "unreadable"
		out.Errors = append(out.Errors, err.Error())
		return out, http.StatusServiceUnavailable
	}
	out.Source = "chain"
	if robots != nil {
		out.Robots = robots
	}
	out.UnattributedRecords = unattributed
	if skipped > 0 {
		out.Errors = append(out.Errors, "skipped records with unreadable payload: "+itoa(skipped))
	}
	if unattributed > 0 {
		out.Errors = append(out.Errors, "robot component without robot_id: "+itoa(unattributed))
	}
	for _, c := range sharedComponents {
		b, ok := builds[rowKey{component: c, attr: "shared"}]
		out.Components = append(out.Components, rowV2("", "shared", c, b, ok, sbomDir))
	}
	for _, r := range robots {
		for _, c := range robotComponents {
			b, ok := builds[rowKey{robot: r, component: c, attr: "robot"}]
			out.Components = append(out.Components, rowV2(r, "robot", c, b, ok, sbomDir))
		}
	}
	for _, c := range robotComponents {
		if b, ok := builds[rowKey{component: c, attr: "unattributed"}]; ok {
			out.Components = append(out.Components, rowV2("", "unattributed", c, b, true, sbomDir))
		}
	}
	if len(robots) == 0 {
		for _, c := range robotComponents {
			if _, ok := builds[rowKey{component: c, attr: "unattributed"}]; !ok {
				out.Components = append(out.Components, rowV2("", "none", c, sealedBuild{}, false, sbomDir))
			}
		}
	}
	return out, http.StatusOK
}

func softwareView(blackboxDir, sbomDir string) (softwareResponse, int) {
	out := softwareResponse{Version: 1, SBOMDir: sbomDir, Components: []softwareComponent{}, Errors: []string{}}
	builds, skipped, facts, err := latestBuildsFleet(blackboxDir)
	if err != nil {
		out.Source = "unreadable"
		out.Errors = append(out.Errors, err.Error())
		return out, http.StatusServiceUnavailable
	}
	out.Source = "chain"
	if skipped > 0 {
		out.Errors = append(out.Errors, "skipped records with unreadable payload: "+itoa(skipped))
	}
	for _, c := range buildinfo.Components {
		row := softwareComponent{Component: c, Source: "unsealed", BuildInfoState: "absent"}
		claim := ""
		if b, ok := builds[c]; ok {
			row.Source, row.Kind, row.Seq, row.UnixMs, row.BuildInfo = "sealed", b.kind, b.seq, b.unixMs, b.buildInfo
			if b.buildInfo != "" {
				if info, perr := buildinfo.Parse(b.buildInfo); perr != nil {
					row.BuildInfoState = "invalid"
					row.Error = perr.Error()
				} else {
					row.BuildInfoState = "valid"
					claim = info.SBOMSHA256
				}
			}
		}
		row.SBOM = sbomState(sbomDir, sbomFileFor(c), claim)
		out.Components = append(out.Components, row)
	}
	// S-0: say that one v1 row mixes robots; such an answer is not per-machine evidence.
	if n := len(facts.robots); n >= 2 || (n >= 1 && facts.unattributed >= 1) {
		yes, u := true, facts.unattributed
		out.AmbiguousFleet, out.FleetRobots, out.UnattributedRecords = &yes, &n, &u
	}
	return out, http.StatusOK
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func softwareHandler(blackboxDir, sbomDir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		// S-0: no argument and v=1 keep the old answer; v=2 is the per-robot answer.
		var view any
		var code int
		vs, given := r.URL.Query()["v"]
		switch {
		case !given:
			view, code = softwareView(blackboxDir, sbomDir)
		case len(vs) != 1:
			http.Error(w, "v must be given once", http.StatusBadRequest)
			return
		case vs[0] == "1":
			view, code = softwareView(blackboxDir, sbomDir)
		case vs[0] == "2":
			view, code = softwareViewV2(blackboxDir, sbomDir)
		default:
			http.Error(w, "v must be 1 or 2", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		if r.Method == http.MethodHead {
			return
		}
		_ = json.NewEncoder(w).Encode(view)
	}
}
