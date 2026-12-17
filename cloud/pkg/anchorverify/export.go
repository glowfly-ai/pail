// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
package anchorverify

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
)

func unpack(data []byte) map[string][]byte {
	z, e := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if e != nil || len(z.File) > 65536 {
		return nil
	}
	files := map[string][]byte{}
	var left int64 = 64 << 20
	for _, f := range z.File {
		if _, ok := files[f.Name]; ok || !f.Mode().IsRegular() || strings.ContainsAny(f.Name, "/\\\x00") || f.UncompressedSize64 > uint64(left) {
			return nil
		}
		r, e := f.Open()
		if e != nil {
			return nil
		}
		b, e := io.ReadAll(io.LimitReader(r, left+1))
		r.Close()
		left -= int64(len(b))
		if e != nil || left < 0 {
			return nil
		}
		files[f.Name] = b
	}
	return files
}
func (k *trust) archive(data []byte) bool {
	f := unpack(data)
	var m struct {
		Tenant   string
		From, To uint64
		Files    map[string]string
	}
	raw := f["manifest.json"]
	if !unique(raw) || json.Unmarshal(raw, &m) != nil || m.Tenant == "" || m.From > m.To || m.To-m.From >= uint64(len(f)) || len(m.Files)+2 != len(f) {
		return false
	}
	for n, h := range m.Files {
		b, ok := f[n]
		if !ok || n == "manifest.json" || n == "manifest.sig" || digest(b) != h {
			return false
		}
	}
	var bundled trust
	if !bundled.load(f["service-keys.json"]) || bundled.Origin != k.Origin || !slices.Equal(bundled.Log, k.Log) {
		return false
	}
	// Verify the exact historical prefix against external pins, never ZIP keys.
	prefix := append(slices.Clone(k.history), k)
	n := len(bundled.history)
	if n >= len(prefix) {
		return false
	}
	for i, p := range append(bundled.history, &bundled) {
		pin := prefix[i]
		if pin.Generation != p.Generation || !bytes.Equal(pin.Ed25519, p.Ed25519) || !bytes.Equal(pin.MLDSA65, p.MLDSA65) {
			return false
		}
	}
	signer := *prefix[n]
	signer.history = prefix[:n]
	signer.check = k.check
	if !signer.dual(6, raw, f["manifest.sig"]) {
		return false
	}
	var items []json.RawMessage
	for i := 1; ; i++ {
		b, ok := f[fmt.Sprintf("seal_%d.json", i)]
		if !ok {
			break
		}
		var s seal
		if json.Unmarshal(b, &s) != nil || !bytes.Equal(s.Checkpoint, f[fmt.Sprintf("checkpoint_%d", i)]) || !bytes.Equal(s.MLDSA65, f[fmt.Sprintf("checkpoint_%d.mldsa65", i)]) {
			return false
		}
		items = append(items, b)
	}
	last, ok := signer.chain(items)
	k.waiting = signer.waiting
	if !ok || m.To >= last.Size {
		return false
	}
	for n := range f {
		if strings.HasPrefix(n, "seal_") {
			var i int
			if _, e := fmt.Sscanf(n, "seal_%d.json", &i); e != nil || i < 1 || i > len(items) || n != fmt.Sprintf("seal_%d.json", i) {
				return false
			}
		}
	}
	for i := m.From; i <= m.To; i++ {
		leaf := f[fmt.Sprintf("leaf_%d", i)]
		var path [][]byte
		if json.Unmarshal(f[fmt.Sprintf("proof_%d.json", i)], &path) != nil || !included(leaf, i, last.Size, path, last.Root) || !signer.receipt(m.Tenant, i, leaf, f[fmt.Sprintf("receipt_%d.json", i)]) {
			return false
		}
	}
	return true
}
func (k *trust) receipt(tenant string, index uint64, leaf, b []byte) bool {
	var r struct {
		Generation         uint64
		Tenant, Policy, ML string
		Receipt            []byte
	}
	p := strings.Split(string(leaf), ":")
	if len(p) != 11 || p[0] != "pail-saas-anchor" || p[1] != "v2" || p[2] != tenant || !unique(b) || json.Unmarshal(b, &r) != nil || r.Tenant != tenant {
		return false
	}
	if !(r.Policy == "dual" && r.ML != "" && r.ML != "-" || r.Policy == "ed25519" && r.ML == "-") {
		return false
	}
	msg := fmt.Sprintf("pail-saas-receipt:v1:%s:%d:%s:%s:%s", strings.Join(p[2:5], ":"), index, strings.Join(p[5:8], ":"), r.Policy, r.ML)
	pin := k.at(r.Generation)
	return pin != nil && pin.dual(5, []byte(msg), r.Receipt)
}
