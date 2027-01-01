package cmd

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"
)

func generateTestCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
}

func startTestTLSServer(t *testing.T, tlsConfig *tls.Config, http1 bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/request", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	server := &http.Server{
		Handler:   mux,
		TLSConfig: tlsConfig,
	}
	go func() {
		_ = serveTLS(server, ln, "", "", http1)
	}()
	t.Cleanup(func() { _ = server.Close() })
	return ln.Addr().String()
}

func TestServeTLS_TLS11WithHTTP2EnabledFallsBackToHTTP11(t *testing.T) {
	cert := generateTestCert(t)
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS13,
	}
	addr := startTestTLSServer(t, tlsConfig, false)

	// Simulate curl --tls-max 1.1 offering ALPN h2 and http/1.1.
	conn, err := tls.Dial("tcp", addr, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS11,
		MaxVersion:         tls.VersionTLS11,
		NextProtos:         []string{"h2", "http/1.1"},
	})
	if err != nil {
		t.Fatalf("TLS 1.1 handshake failed: %v", err)
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if state.Version != tls.VersionTLS11 {
		t.Fatalf("negotiated TLS version = %x, want TLS 1.1 (%x)", state.Version, tls.VersionTLS11)
	}
	if state.NegotiatedProtocol == "h2" {
		t.Fatalf("negotiated ALPN h2 over TLS 1.1; want http/1.1 fallback")
	}

	req := "GET /request HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatalf("write HTTP/1.1 request: %v", err)
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil && n == 0 {
		t.Fatalf("read HTTP/1.1 response: %v", err)
	}
	resp := string(buf[:n])
	if len(resp) < 12 || resp[:12] != "HTTP/1.1 200" {
		t.Fatalf("unexpected response: %q", resp)
	}
}

func TestServeTLS_TLS12WithHTTP2EnabledNegotiatesH2(t *testing.T) {
	cert := generateTestCert(t)
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS13,
	}
	addr := startTestTLSServer(t, tlsConfig, false)

	conn, err := tls.Dial("tcp", addr, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS12,
		NextProtos:         []string{"h2", "http/1.1"},
	})
	if err != nil {
		t.Fatalf("TLS 1.2 handshake failed: %v", err)
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if state.NegotiatedProtocol != "h2" {
		t.Fatalf("negotiated ALPN = %q, want %q", state.NegotiatedProtocol, "h2")
	}
}

func TestServeTLS_ServerMaxTLS11FallsBackToHTTP11(t *testing.T) {
	cert := generateTestCert(t)
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS11,
	}
	addr := startTestTLSServer(t, tlsConfig, false)

	conn, err := tls.Dial("tcp", addr, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h2", "http/1.1"},
	})
	if err != nil {
		t.Fatalf("TLS handshake with server max TLS 1.1 failed: %v", err)
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if state.Version != tls.VersionTLS11 {
		t.Fatalf("negotiated TLS version = %x, want TLS 1.1 (%x)", state.Version, tls.VersionTLS11)
	}
	if state.NegotiatedProtocol == "h2" {
		t.Fatalf("negotiated ALPN h2 when server MaxVersion is TLS 1.1; want http/1.1 fallback")
	}
}

func TestServeTLS_TLS11WithOnlyH2Rejected(t *testing.T) {
	cert := generateTestCert(t)
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS13,
	}
	addr := startTestTLSServer(t, tlsConfig, false)

	conn, err := tls.Dial("tcp", addr, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS11,
		MaxVersion:         tls.VersionTLS11,
		NextProtos:         []string{"h2"},
	})
	if err == nil {
		_ = conn.Close()
		t.Fatalf("expected handshake failure when TLS 1.1 client only offers h2")
	}
}
