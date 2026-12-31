// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// The checks of `install` (SC-1 to SC-16; SC-15 and SC-16 are in mode.go). They read the staged copy only, never the folder the operator gave.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	cfg "github.com/glowfly/pail/services/internal/config"
	"github.com/glowfly/pail/services/internal/crypto"
	"github.com/glowfly/pail/services/internal/deploysec"
	"github.com/glowfly/pail/services/internal/grpcauth"
	"github.com/glowfly/pail/services/internal/identity"
	"github.com/glowfly/pail/services/internal/skills"
)

// refused is one failed check: the check id and what is wrong.
type refused struct{ id, msg string }

func (r *refused) Error() string { return r.id + " " + r.msg }

func refuse(id, format string, a ...interface{}) *refused {
	return &refused{id: id, msg: fmt.Sprintf(format, a...)}
}

// pailEnclaves are the enclaves the PAIL nodes use; only these are placed under /etc/pail.
var pailEnclaves = []string{"pep_gate", "motion_bridge"}

// forbiddenNames (SC-2 by name): a name without "/" is refused at any depth, one with "/" is a path from the top.
var forbiddenNames = []string{"issuer_*.json", "operator_ed25519.json", "mirror_ed25519.json", "grpc_certs/ca.key", "root.json",
	"keys/payload.json", "keys/keyring.json", "sros2_keystore/private/", "requesters.yaml", "site_model.yaml"}

// checked is what the checks learned about the staged configuration.
type checked struct {
	robot, class string
	bundle       *crypto.BundlePayload
	bundleRaw    []byte
	rootPub      ed25519.PublicKey
	enclaves     []string // other enclaves in the folder, not placed
	observe      bool     // policy.yaml says gate_mode: observe (SC-15)
}

func privateKeyPaths(robot string) map[string]bool {
	return map[string]bool{"grpc_certs/" + robot + "/client.key": true, "grpc_certs/" + robot + "/server.key": true, "keys/agent_ed25519.json": true}
}

func isPrivateKeyPath(rel, robot string) bool {
	if privateKeyPaths(robot)[rel] {
		return true
	}
	ok, _ := path.Match("sros2_keystore/enclaves/*/key.pem", rel)
	return ok
}

// writtenNames are the files pail-setup writes into /etc/pail; the operator's folder must not bring them.
var writtenNames = []string{"ros.env", "gate.env", "bridge.env", "agent.env", "dds_profile.xml"}

var plainNameRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// plainName is a robot or class name that can stand in a path and on a line of an environment file.
func plainName(s string) bool { return plainNameRE.MatchString(s) && s != "." && s != ".." }

// onePrivateKeyBlock: the bytes are one PEM block of a private key and white space.
func onePrivateKeyBlock(b []byte) bool {
	blk, rest := pem.Decode(b)
	return blk != nil && strings.HasSuffix(blk.Type, "PRIVATE KEY") && len(bytes.TrimSpace(rest)) == 0 &&
		len(bytes.TrimSpace(b[:bytes.Index(b, []byte("-----BEGIN"))])) == 0
}

func holdsPrivateKey(b []byte) bool {
	if bytes.Contains(b, []byte("ed25519_private_key_base64")) || bytes.Contains(b, []byte("PRIVATE KEY-----")) {
		return true
	}
	return false
}

// walkFiles lists the regular files and directories under dir as slash paths relative to dir.
func walkFiles(dir string) (files, dirs []string, err error) {
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if rel == "." {
			return nil
		}
		if d.IsDir() {
			dirs = append(dirs, filepath.ToSlash(rel))
		} else {
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	return files, dirs, err
}

type checkContext struct {
	o       *installOptions
	staged  string // the staged copy
	etc     string // /etc/pail under the root
	keyring string // /var/lib/pail/keyring under the root
	now     time.Time
	// check (CK-1) runs the checks on the placed /etc/pail: the files pail-setup wrote are expected there, and the
	// bundle is the one in the keyring place
	placed   bool
	bundleAt string
}

func (c *checkContext) file(rel string) string {
	if c.bundleAt != "" && rel == "keys/"+bundleFile {
		return c.bundleAt
	}
	return filepath.Join(c.staged, filepath.FromSlash(rel))
}

func (c *checkContext) run() (*checked, *refused) {
	out := &checked{}
	steps := []func(*checked) *refused{c.sc4, c.sc1, c.sc2, c.sc3, c.sc5, c.sc6, c.sc7, c.sc8, c.sc9, c.sc10, c.sc11, c.sc12, c.sc13, c.sc15, c.sc16, c.sc14}
	for _, step := range steps {
		if r := step(out); r != nil {
			return nil, r
		}
	}
	return out, nil
}

// SC-4 comes first: SC-1 names files under the robot folder.
func (c *checkContext) sc4(out *checked) *refused {
	entries, err := os.ReadDir(c.file("grpc_certs"))
	if err != nil {
		return refuse("SC-4", "grpc_certs: %v", err)
	}
	var robots []string
	for _, e := range entries {
		if e.IsDir() {
			robots = append(robots, e.Name())
		}
	}
	if len(robots) != 1 {
		return refuse("SC-4", "grpc_certs holds %d robot folders %v; exactly one is expected", len(robots), robots)
	}
	if !plainName(robots[0]) {
		return refuse("SC-4", "the robot folder name %q has characters other than A-Z a-z 0-9 . _ -", robots[0])
	}
	if c.o.robotID != "" && c.o.robotID != robots[0] {
		return refuse("SC-4", "--robot-id %s, but the configuration is for %s", c.o.robotID, robots[0])
	}
	out.robot = robots[0]
	return nil
}

func (c *checkContext) sc1(out *checked) *refused {
	class := c.o.robotClass
	if class == "" {
		matches, _ := filepath.Glob(c.file("skills.*.yaml"))
		if len(matches) != 1 {
			return refuse("SC-1", "give --robot-class: the folder holds %d skills.<class>.yaml files", len(matches))
		}
		class = strings.TrimSuffix(strings.TrimPrefix(filepath.Base(matches[0]), "skills."), ".yaml")
	}
	if !plainName(class) {
		return refuse("SC-1", "the robot class %q has characters other than A-Z a-z 0-9 . _ -", class)
	}
	out.class = class
	r := out.robot
	for _, rel := range []string{"policy.yaml", "skills." + class + ".yaml", "robot_registry.yaml", "keys/keyring_bundle.json", "keys/root_pub.b64",
		"keys/agent_ed25519.json", "grpc_certs/ca.crt", "grpc_certs/" + r + "/client.crt", "grpc_certs/" + r + "/client.key",
		"grpc_certs/" + r + "/server.crt", "grpc_certs/" + r + "/server.key", "sros2_keystore/enclaves/governance.p7s"} {
		if st, err := os.Stat(c.file(rel)); err != nil || !st.Mode().IsRegular() {
			return refuse("SC-1", "%s is missing", rel)
		}
	}
	for _, rel := range []string{"sros2_keystore/public", "sros2_keystore/enclaves/pep_gate", "sros2_keystore/enclaves/motion_bridge"} {
		if st, err := os.Stat(c.file(rel)); err != nil || !st.IsDir() {
			return refuse("SC-1", "%s/ is missing", rel)
		}
	}
	return nil
}

func (c *checkContext) sc2(out *checked) *refused {
	files, dirs, err := walkFiles(c.staged)
	if err != nil {
		return refuse("SC-2", "cannot read the staged copy: %v", err)
	}
	for _, rel := range files {
		if c.placed {
			break
		}
		for _, own := range writtenNames {
			if rel == own {
				return refuse("SC-2", "%s is written by pail-setup; remove it from the configuration folder", rel)
			}
		}
	}
	for _, rel := range append(append([]string{}, dirs...), files...) {
		for _, f := range forbiddenNames {
			if strings.HasSuffix(f, "/") {
				if rel == strings.TrimSuffix(f, "/") || strings.HasPrefix(rel, f) {
					return refuse("SC-2", "%s must not come to the robot", f)
				}
				continue
			}
			if strings.Contains(f, "/") {
				if rel == f {
					return refuse("SC-2", "%s must not come to the robot", rel)
				}
				continue
			}
			if ok, _ := path.Match(f, path.Base(rel)); ok {
				return refuse("SC-2", "%s must not come to the robot", rel)
			}
		}
	}
	for _, rel := range files {
		if isPrivateKeyPath(rel, out.robot) {
			if strings.HasSuffix(rel, ".json") {
				continue // the agent key file: SC-8 reads it field by field
			}
			b, err := os.ReadFile(c.file(rel))
			if err != nil {
				return refuse("SC-2", "cannot read %s: %v", rel, err)
			}
			if !onePrivateKeyBlock(b) {
				return refuse("SC-2", "%s must hold exactly one private key block and nothing else", rel)
			}
			continue
		}
		b, err := os.ReadFile(c.file(rel))
		if err != nil {
			return refuse("SC-2", "cannot read %s: %v", rel, err)
		}
		if holdsPrivateKey(b) {
			return refuse("SC-2", "%s holds a private key; only the client, server, agent and enclave keys may", rel)
		}
	}
	return nil
}

func (c *checkContext) sc3(out *checked) *refused {
	files, _, _ := walkFiles(c.staged)
	for _, rel := range files {
		if !isPrivateKeyPath(rel, out.robot) {
			continue
		}
		st, err := os.Stat(c.file(rel))
		if err != nil {
			return refuse("SC-3", "%s: %v", rel, err)
		}
		if deploysec.ModeTooWide(st.Mode().Perm()) {
			return refuse("SC-3", "%s has mode %04o; a private key must be readable by its owner only", rel, st.Mode().Perm())
		}
	}
	return nil
}

func readCert(p string) (*x509.Certificate, []byte, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, nil, fmt.Errorf("not a PEM certificate")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	return cert, b, err
}

func (c *checkContext) sc5(out *checked) *refused {
	ca, _, err := readCert(c.file("grpc_certs/ca.crt"))
	if err != nil {
		return refuse("SC-5", "grpc_certs/ca.crt: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	for _, pair := range []struct {
		name  string
		usage x509.ExtKeyUsage
	}{{"client", x509.ExtKeyUsageClientAuth}, {"server", x509.ExtKeyUsageServerAuth}} {
		rel := "grpc_certs/" + out.robot + "/" + pair.name
		cert, certPEM, err := readCert(c.file(rel + ".crt"))
		if err != nil {
			return refuse("SC-5", "%s.crt: %v", rel, err)
		}
		if c.now.Before(cert.NotBefore) || c.now.After(cert.NotAfter) {
			return refuse("SC-5", "%s.crt is valid from %s to %s", rel, cert.NotBefore.Format(time.RFC3339), cert.NotAfter.Format(time.RFC3339))
		}
		if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: c.now, KeyUsages: []x509.ExtKeyUsage{pair.usage}}); err != nil {
			return refuse("SC-5", "%s.crt does not verify against grpc_certs/ca.crt for %s use: %v", rel, pair.name, err)
		}
		// Go treats a certificate that names no extended key usage as good for every use; the use of this place has to
		// be named in the certificate
		named := false
		for _, u := range cert.ExtKeyUsage {
			named = named || u == pair.usage
		}
		if !named {
			return refuse("SC-5", "%s.crt does not name the %s use (extended key usage)", rel, pair.name)
		}
		if pair.name == "server" {
			if err := cert.VerifyHostname("127.0.0.1"); err != nil {
				return refuse("SC-5", "%s.crt does not name 127.0.0.1", rel)
			}
		}
		keyPEM, err := os.ReadFile(c.file(rel + ".key"))
		if err != nil {
			return refuse("SC-5", "%s.key: %v", rel, err)
		}
		if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
			return refuse("SC-5", "%s.key is not the key of %s.crt", rel, rel)
		}
	}
	for _, enclave := range pailEnclaves {
		rel := "sros2_keystore/enclaves/" + enclave + "/"
		certPEM, err := os.ReadFile(c.file(rel + "cert.pem"))
		if err != nil {
			return refuse("SC-5", "%scert.pem: %v", rel, err)
		}
		keyPEM, err := os.ReadFile(c.file(rel + "key.pem"))
		if err != nil {
			return refuse("SC-5", "%skey.pem: %v", rel, err)
		}
		if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
			return refuse("SC-5", "%skey.pem is not the key of %scert.pem", rel, rel)
		}
	}
	return nil
}

func (c *checkContext) sc6(out *checked) *refused {
	raw, err := os.ReadFile(c.file("robot_registry.yaml"))
	if err != nil {
		return refuse("SC-6", "robot_registry.yaml: %v", err)
	}
	reg, err := identity.Parse(raw)
	if err != nil {
		return refuse("SC-6", "robot_registry.yaml: %v", err)
	}
	cert, _, err := readCert(c.file("grpc_certs/" + out.robot + "/client.crt"))
	if err != nil {
		return refuse("SC-6", "client.crt: %v", err)
	}
	sum := sha256.Sum256(cert.Raw)
	if b := reg.Bind(grpcauth.CallerMTLS, hex.EncodeToString(sum[:]), out.robot); b.Verdict != identity.Bound {
		return refuse("SC-6", "the client certificate is not bound to %s in robot_registry.yaml (%s)", out.robot, b.Reason)
	}
	return nil
}

func (c *checkContext) sc7(out *checked) *refused {
	b, err := os.ReadFile(c.file("keys/root_pub.b64"))
	if err != nil {
		return refuse("SC-7", "keys/root_pub.b64: %v", err)
	}
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return refuse("SC-7", "keys/root_pub.b64 is not an Ed25519 public key")
	}
	raw, err := os.ReadFile(c.file("keys/keyring_bundle.json"))
	if err != nil {
		return refuse("SC-7", "keys/keyring_bundle.json: %v", err)
	}
	p, _, err := crypto.VerifyBundle(raw, ed25519.PublicKey(pub))
	if err != nil {
		return refuse("SC-7", "keys/keyring_bundle.json does not verify with keys/root_pub.b64: %v", err)
	}
	expires := time.Unix(p.ExpiresAtUnix, 0)
	if !c.now.Before(expires) {
		return refuse("SC-7", "the keyring bundle expired at %s", expires.UTC().Format(time.RFC3339))
	}
	if remaining := expires.Sub(c.now); remaining > time.Duration(c.o.maxLifetime)*time.Second {
		return refuse("SC-7", "the keyring bundle has %s left, above the limit of %d seconds", remaining.Round(time.Second), c.o.maxLifetime)
	}
	out.bundle, out.bundleRaw, out.rootPub = p, raw, ed25519.PublicKey(pub)
	return nil
}

func (c *checkContext) sc8(out *checked) *refused {
	b, err := os.ReadFile(c.file("keys/agent_ed25519.json"))
	if err != nil {
		return refuse("SC-8", "keys/agent_ed25519.json: %v", err)
	}
	var kf crypto.KeyFileJSON
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&kf); err != nil || dec.More() {
		if err == nil {
			err = fmt.Errorf("more than one value")
		}
		return refuse("SC-8", "keys/agent_ed25519.json does not read: %v", err)
	}
	pub, e1 := base64.StdEncoding.DecodeString(kf.PublicKeyB64)
	priv, e2 := base64.StdEncoding.DecodeString(kf.PrivKeyB64)
	if e1 != nil || e2 != nil || len(pub) != ed25519.PublicKeySize || len(priv) != ed25519.PrivateKeySize ||
		!bytes.Equal(ed25519.PrivateKey(priv).Public().(ed25519.PublicKey), pub) {
		return refuse("SC-8", "keys/agent_ed25519.json does not hold a matching Ed25519 key pair")
	}
	for _, e := range out.bundle.Keys {
		if k, err := base64.StdEncoding.DecodeString(e.PublicKeyB64); err == nil && bytes.Equal(k, pub) {
			return nil
		}
	}
	return refuse("SC-8", "the agent key %s is not in the keyring bundle", kf.KeyID)
}

func (c *checkContext) sc9(out *checked) *refused {
	if _, _, err := cfg.LoadPolicy(c.file("policy.yaml")); err != nil {
		return refuse("SC-9", "policy.yaml does not load: %v", err)
	}
	raw, err := os.ReadFile(c.file("skills." + out.class + ".yaml"))
	if err != nil {
		return refuse("SC-9", "skills.%s.yaml: %v", out.class, err)
	}
	if _, err := skills.Parse(raw, out.class); err != nil {
		return refuse("SC-9", "skills.%s.yaml does not load: %v", out.class, err)
	}
	return nil
}

func (c *checkContext) sc10(out *checked) *refused {
	var items []deploysec.KeyMaterial
	read := func(p string) ([]byte, error) { return os.ReadFile(p) }
	items = append(items, deploysec.ScanEd25519File(read, c.file("keys/agent_ed25519.json"), "agent key")...)
	items = append(items, deploysec.TrustAnchorFromPub("root key", "root", out.rootPub)...)
	for _, e := range out.bundle.Keys {
		if k, err := base64.StdEncoding.DecodeString(e.PublicKeyB64); err == nil {
			items = append(items, deploysec.TrustAnchorFromPub("keyring bundle", e.KeyID, k)...)
		}
	}
	for _, rel := range []string{"grpc_certs/ca.crt", "grpc_certs/" + out.robot + "/client.crt", "grpc_certs/" + out.robot + "/server.crt"} {
		items = append(items, deploysec.ScanCertFile(read, c.file(rel), rel)...)
	}
	for _, it := range items {
		if known, ok := deploysec.LookupDevKey(it.Fingerprint); ok {
			return refuse("SC-10", "%s is a development key committed to the source repository (%s)", it.Where, known.Label)
		}
	}
	return nil
}

func (c *checkContext) sc11(out *checked) *refused {
	// a bundle in place that this root key signed and that is newer than this one (the agent fetched it): an older
	// bundle must not replace it. A link or an unreadable file here is left to the keyring check before the stop.
	if raw, err := readRegularNoFollow(filepath.Join(c.keyring, bundleFile)); err == nil {
		if p, _, err := crypto.VerifyBundle(raw, out.rootPub); err == nil && p.BundleVersion > out.bundle.BundleVersion {
			return refuse("SC-11", "the keyring bundle in place has version %d, newer than the version %d being installed; "+
				"install a bundle of version %d or later", p.BundleVersion, out.bundle.BundleVersion, p.BundleVersion)
		}
	}
	b, err := os.ReadFile(filepath.Join(c.keyring, stateFile))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return refuse("SC-11", "the version floor cannot be read: %v", err)
	}
	var st struct {
		LastVersion uint64 `json:"last_version"`
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return refuse("SC-11", "the version floor does not read: %v", err)
	}
	if out.bundle.BundleVersion < st.LastVersion {
		return refuse("SC-11", "the bundle version %d is below the installed floor %d", out.bundle.BundleVersion, st.LastVersion)
	}
	return nil
}

func readEnvFile(p string) map[string]string {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	env := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && !strings.HasPrefix(k, "#") {
			env[k] = v
		}
	}
	return env
}

func (c *checkContext) sc12(out *checked) *refused {
	for _, name := range []string{"gate.env", "bridge.env", "agent.env"} {
		env := readEnvFile(filepath.Join(c.etc, name))
		if env == nil {
			continue
		}
		if env["PAIL_PROFILE"] == "dev" {
			return refuse("SC-12", "a development-profile configuration is installed; run `pail-setup remove --yes` first")
		}
		if id := env["PAIL_ROBOT_ID"]; id != "" && id != out.robot {
			return refuse("SC-12", "this robot is installed as %s; run `pail-setup remove --yes` before installing %s", id, out.robot)
		}
	}
	return nil
}

// domainsOf reads the domain ids an enclave's permissions document allows to subject (the grant whose subject_name is
// subject; ros2 security writes "CN=/<enclave>", the subject of the enclave's certificate). The document is S/MIME: the
// XML is in clear text inside it; the signature itself is checked by DDS security when the node starts.
func domainsOf(p7s []byte, subject string) ([][2]int, error) {
	start := bytes.Index(p7s, []byte("<dds"))
	end := bytes.LastIndex(p7s, []byte("</dds>"))
	if start < 0 || end < start {
		return nil, fmt.Errorf("no permissions document inside")
	}
	if decl := bytes.LastIndex(p7s[:start], []byte("<?xml")); decl >= 0 {
		start = decl
	}
	var doc struct {
		Grants []struct {
			Subject string `xml:"subject_name"`
			Allow   []struct {
				Domains struct {
					IDs    []string `xml:"id"`
					Ranges []struct {
						Min string `xml:"min"`
						Max string `xml:"max"`
					} `xml:"id_range"`
				} `xml:"domains"`
			} `xml:"allow_rule"`
		} `xml:"permissions>grant"`
	}
	if err := xml.Unmarshal(p7s[start:end+len("</dds>")], &doc); err != nil {
		return nil, err
	}
	var out [][2]int
	found := false
	for _, g := range doc.Grants {
		if strings.TrimSpace(g.Subject) != subject {
			continue
		}
		found = true
		for _, a := range g.Allow {
			for _, id := range a.Domains.IDs {
				n, err := strconv.Atoi(strings.TrimSpace(id))
				if err != nil {
					return nil, fmt.Errorf("domain id %q", id)
				}
				out = append(out, [2]int{n, n})
			}
			for _, r := range a.Domains.Ranges {
				lo, e1 := strconv.Atoi(strings.TrimSpace(r.Min))
				hi, e2 := strconv.Atoi(strings.TrimSpace(r.Max))
				if strings.TrimSpace(r.Max) == "" {
					hi, e2 = 232, nil
				}
				if e1 != nil || e2 != nil {
					return nil, fmt.Errorf("domain range %q..%q", r.Min, r.Max)
				}
				out = append(out, [2]int{lo, hi})
			}
		}
	}
	if !found {
		return nil, fmt.Errorf("no grant for %s", subject)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no allowed domain")
	}
	return out, nil
}

func (c *checkContext) sc13(out *checked) *refused {
	for _, enclave := range pailEnclaves {
		rel := "sros2_keystore/enclaves/" + enclave + "/permissions.p7s"
		b, err := os.ReadFile(c.file(rel))
		if err != nil {
			return refuse("SC-13", "%s: %v", rel, err)
		}
		ranges, err := domainsOf(b, "CN=/"+enclave)
		if err != nil {
			return refuse("SC-13", "%s cannot be read: %v", rel, err)
		}
		ok := false
		for _, r := range ranges {
			ok = ok || (c.o.domain >= r[0] && c.o.domain <= r[1])
		}
		if !ok {
			return refuse("SC-13", "ROS domain %d is outside the domains %v that %s allows", c.o.domain, ranges, rel)
		}
	}
	entries, _ := os.ReadDir(c.file("sros2_keystore/enclaves"))
	for _, e := range entries {
		if e.IsDir() && e.Name() != pailEnclaves[0] && e.Name() != pailEnclaves[1] {
			out.enclaves = append(out.enclaves, e.Name())
		}
	}
	sort.Strings(out.enclaves)
	return nil
}

// SC-14: under --root the port is checked only when --agent-port names one (the host running the tests may use 50051).
func (c *checkContext) sc14(out *checked) *refused {
	port := c.o.agentPort
	if c.o.root != "" && port == 0 {
		return nil
	}
	if port == 0 {
		port = 50051
		if c.o.root == "" && serviceActive("pail-robot-agent.service") {
			return nil // our own agent holds it; it is stopped before the exchange
		}
	}
	inUse := false
	if conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 300*time.Millisecond); err == nil {
		conn.Close()
		inUse = true
	} else if l, err := net.Listen("tcp", ":"+strconv.Itoa(port)); err != nil {
		inUse = true
	} else {
		l.Close()
	}
	if !inUse {
		return nil
	}
	return refuse("SC-14", "port %d, which the agent uses, is in use by another process%s", port, portUser(port))
}
