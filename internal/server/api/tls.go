package api

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
)

// The web UI runs in a browser, so the server certificate must be one every
// common browser accepts. Go's TLS stack (the CLI, loadgen) and OpenSSL
// (curl in the Ansible role) also accept keys the browsers refuse, such as
// Ed25519: without this check such a server works from the command line and
// fails only in the browser (ERR_SSL_VERSION_OR_CIPHER_MISMATCH in Chrome).

// browserSignatureSchemes are the TLS 1.3 signature schemes each browser
// offers in its ClientHello for the server's certificate (2026; the legacy
// SHA-1 schemes left out, TLS 1.3 does not use them for certificates).
// None offers Ed25519, and Chrome does not offer ECDSA P-521.
var browserSignatureSchemes = []struct {
	name    string
	schemes []tls.SignatureScheme
}{
	{"Chrome", []tls.SignatureScheme{
		tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256, tls.PKCS1WithSHA256,
		tls.ECDSAWithP384AndSHA384, tls.PSSWithSHA384, tls.PKCS1WithSHA384,
		tls.PSSWithSHA512, tls.PKCS1WithSHA512,
	}},
	{"Firefox", []tls.SignatureScheme{
		tls.ECDSAWithP256AndSHA256, tls.ECDSAWithP384AndSHA384, tls.ECDSAWithP521AndSHA512,
		tls.PSSWithSHA256, tls.PSSWithSHA384, tls.PSSWithSHA512,
		tls.PKCS1WithSHA256, tls.PKCS1WithSHA384, tls.PKCS1WithSHA512,
	}},
	{"Safari", []tls.SignatureScheme{
		tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256, tls.PKCS1WithSHA256,
		tls.ECDSAWithP384AndSHA384, tls.PSSWithSHA384, tls.PKCS1WithSHA384,
		tls.ECDSAWithP521AndSHA512, tls.PSSWithSHA512, tls.PKCS1WithSHA512,
	}},
}

// browserCipherSuites are the TLS 1.2 cipher suites the server accepts: the
// ECDHE suites with AEAD that every current browser offers (Mozilla's
// "intermediate" configuration). TLS 1.3 suites are not configurable in Go;
// all three are AEAD.
var browserCipherSuites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
}

// minRSABits is the smallest RSA key browsers accept.
const minRSABits = 2048

// certHint says how to create a certificate every browser accepts.
const certHint = "create an ECDSA P-256 key (openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 …, docs/server.md#tls)"

// LoadCertificate loads the server certificate and key and checks that
// Chrome, Firefox and Safari can use them, so that a certificate the web UI
// cannot work with stops the server at start.
func LoadCertificate(certFile, keyFile string) (*tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("TLS certificate: %w", err)
	}
	if err := CheckBrowserCertificate(&cert); err != nil {
		return nil, fmt.Errorf("TLS certificate %s: %w", certFile, err)
	}
	return &cert, nil
}

// CheckBrowserCertificate reports whether a TLS 1.3 handshake of every
// common browser can use the certificate's key.
func CheckBrowserCertificate(cert *tls.Certificate) error {
	if cert.Leaf == nil {
		return errors.New("no parsed certificate")
	}
	kind := keyKind(cert.Leaf.PublicKey)
	if k, ok := cert.Leaf.PublicKey.(*rsa.PublicKey); ok && k.N.BitLen() < minRSABits {
		return fmt.Errorf("browsers refuse %s keys (at least %d bits); %s", kind, minRSABits, certHint)
	}
	var refused []string
	for _, b := range browserSignatureSchemes {
		chi := &tls.ClientHelloInfo{
			SupportedVersions: []uint16{tls.VersionTLS13},
			SignatureSchemes:  b.schemes,
			SupportedCurves:   []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384},
			CipherSuites:      []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256},
		}
		if chi.SupportsCertificate(cert) != nil {
			refused = append(refused, b.name)
		}
	}
	if len(refused) > 0 {
		return fmt.Errorf("%s keys are not supported by %s; %s", kind, strings.Join(refused, ", "), certHint)
	}
	return nil
}

// keyKind names a public key for a message: "Ed25519", "ECDSA P-521",
// "RSA 1024-bit".
func keyKind(pub any) string {
	switch k := pub.(type) {
	case ed25519.PublicKey:
		return "Ed25519"
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d-bit", k.N.BitLen())
	default:
		return fmt.Sprintf("%T", pub)
	}
}

// tlsConfig is the server's TLS configuration: TLS 1.2 or later, and in
// TLS 1.2 only the browser cipher suites. Key exchange groups are Go's
// defaults (X25519MLKEM768, X25519, P-256, P-384), which every browser
// shares.
func tlsConfig(cert *tls.Certificate) *tls.Config {
	c := &tls.Config{MinVersion: tls.VersionTLS12, CipherSuites: browserCipherSuites}
	if cert != nil {
		c.Certificates = []tls.Certificate{*cert}
	}
	return c
}
