// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// A certificate without an extended key usage verifies for every use in Go; SC-5 requires the use of its place to be
// named in the certificate.

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"
)

// leafWithoutUsage is a certificate signed by the CA of m that names no extended key usage.
func (m *material) leafWithoutUsage(t *testing.T, cn string, ips []net.IP) ([]byte, []byte, []byte) {
	t.Helper()
	k := ecKey(t)
	m.serial++
	tpl := &x509.Certificate{SerialNumber: big.NewInt(m.serial), Subject: pkix.Name{CommonName: cn}, NotBefore: m.now.Add(-time.Hour),
		NotAfter: m.now.Add(30 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, IPAddresses: ips, DNSNames: []string{"localhost"},
		BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, m.caCert, &k.PublicKey, m.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), der, ecKeyPEM(t, k)
}

func TestReview2CertificateWithoutUsageIsRefused(t *testing.T) {
	for _, place := range []string{"client", "server"} {
		place := place
		t.Run(place, func(t *testing.T) {
			config, root, m := freshPair(t)
			cn := m.robot
			if place == "server" {
				cn += "-agent"
			}
			certPEM, der, keyPEM := m.leafWithoutUsage(t, cn, []net.IP{net.ParseIP("127.0.0.1")})
			mustWrite(t, m.path("grpc_certs/"+m.robot+"/"+place+".crt"), certPEM, 0o644)
			mustWrite(t, m.path("grpc_certs/"+m.robot+"/"+place+".key"), keyPEM, 0o600)
			if place == "client" {
				sum := sha256.Sum256(der)
				m.writeRegistry(t, hex.EncodeToString(sum[:]))
			}
			out := installRefused(t, root, config, "SC-5")
			if !regexpMatch(`grpc_certs/`+m.robot+`/`+place+`\.crt`, out) {
				t.Errorf("the refusal does not name %s.crt:\n%s", place, out)
			}
		})
	}
}
