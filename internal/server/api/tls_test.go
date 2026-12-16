//go:debug rsa1024min=0

package api

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// writeCert writes a self-signed server certificate for 127.0.0.1 with the
// given key to dir and returns the certificate and key file.
func writeCert(t *testing.T, dir string, key crypto.Signer) (certFile, keyFile string) {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "provenum-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func mustKey(t *testing.T, kind string) crypto.Signer {
	t.Helper()
	var (
		k   crypto.Signer
		err error
	)
	switch kind {
	case "P-256":
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "P-384":
		k, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "P-521":
		k, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case "RSA-2048":
		k, err = rsa.GenerateKey(rand.Reader, 2048)
	case "RSA-1024":
		k, err = rsa.GenerateKey(rand.Reader, 1024)
	case "Ed25519":
		_, k, err = ed25519.GenerateKey(rand.Reader)
	default:
		t.Fatalf("unknown key kind %q", kind)
	}
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestLoadCertificateBrowserKeys(t *testing.T) {
	for _, tc := range []struct {
		key  string
		want string // "" = accepted; otherwise a part of the error
	}{
		{"P-256", ""},
		{"P-384", ""},
		{"RSA-2048", ""},
		// The certificate of the M4 step 2 acceptance: curl and the CLI
		// accepted it, Chrome refused the handshake.
		{"Ed25519", "Ed25519 keys are not supported by Chrome, Firefox, Safari"},
		{"P-521", "ECDSA P-521 keys are not supported by Chrome;"},
		{"RSA-1024", "browsers refuse RSA 1024-bit keys (at least 2048 bits)"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			certFile, keyFile := writeCert(t, t.TempDir(), mustKey(t, tc.key))
			cert, err := LoadCertificate(certFile, keyFile)
			if tc.want == "" {
				if err != nil || cert == nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("accepted")
			}
			for _, part := range []string{tc.want, certFile, "ECDSA P-256", "docs/server.md#tls"} {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("error %q lacks %q", err, part)
				}
			}
		})
	}
}

func TestLoadCertificateMissingKey(t *testing.T) {
	certFile, _ := writeCert(t, t.TempDir(), mustKey(t, "P-256"))
	if _, err := LoadCertificate(certFile, filepath.Join(t.TempDir(), "missing.pem")); err == nil {
		t.Fatal("loaded without a key")
	}
}

// TestServeTLSBrowserHandshake runs handshakes with the settings browsers
// use against the server with an ECDSA P-256 certificate, and checks that
// what browsers no longer offer is refused.
func TestServeTLSBrowserHandshake(t *testing.T) {
	certFile, keyFile := writeCert(t, t.TempDir(), mustKey(t, "P-256"))
	cert, err := LoadCertificate(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)

	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	go func() {
		served <- Serve(ctx, log, h, ServeOptions{Listener: ln, TLS: cert, ShutdownTimeout: 5 * time.Second})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-served; err != nil {
			t.Errorf("serve: %v", err)
		}
	})

	// Chrome's TLS 1.2 cipher suites in its order, the CBC and RSA key
	// exchange suites included.
	chrome12 := []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
		tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_256_CBC_SHA,
	}
	for _, tc := range []struct {
		name    string
		cfg     *tls.Config
		ok      bool
		version uint16
		suite   uint16
	}{
		{"TLS 1.3, browser key exchange", &tls.Config{
			MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		}, true, tls.VersionTLS13, 0},
		{"TLS 1.3, X25519 only (Safari before post-quantum key exchange)", &tls.Config{
			MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
		}, true, tls.VersionTLS13, 0},
		{"TLS 1.2, Chrome's cipher suites", &tls.Config{
			MaxVersion: tls.VersionTLS12, CipherSuites: chrome12, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		}, true, tls.VersionTLS12, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		{"TLS 1.2 without AEAD refused", &tls.Config{
			MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA},
		}, false, 0, 0},
		{"TLS 1.1 refused", &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}, false, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg.Clone()
			cfg.RootCAs = roots
			cfg.ServerName = "127.0.0.1"
			conn, err := (&tls.Dialer{Config: cfg}).DialContext(t.Context(), "tcp", ln.Addr().String())
			if !tc.ok {
				if err == nil {
					_ = conn.Close()
					t.Fatal("handshake succeeded")
				}
				return
			}
			if err != nil {
				t.Fatalf("handshake: %v", err)
			}
			defer func() { _ = conn.Close() }()
			tc2, isTLS := conn.(*tls.Conn)
			if !isTLS {
				t.Fatalf("%T is not a TLS connection", conn)
			}
			st := tc2.ConnectionState()
			if st.Version != tc.version || (tc.suite != 0 && st.CipherSuite != tc.suite) || !slices.Contains(cfg.CurvePreferences, st.CurveID) {
				t.Errorf("negotiated %s, %s, %s; want %s, %s, one of %v", tls.VersionName(st.Version), tls.CipherSuiteName(st.CipherSuite), st.CurveID,
					tls.VersionName(tc.version), tls.CipherSuiteName(tc.suite), cfg.CurvePreferences)
			}
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+ln.Addr().String()+"/", nil)
			if err := req.Write(conn); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 512)
			n, _ := io.ReadAtLeast(conn, b, 1)
			if !strings.HasPrefix(string(b[:n]), "HTTP/1.1 200") {
				t.Errorf("response %q", b[:n])
			}
		})
	}
}
