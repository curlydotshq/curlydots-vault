package main

import (
	"crypto/tls"
	"crypto/x509"
	"net/http/httptest"
	"testing"
)

func TestLiveDatabaseTLS(t *testing.T) {
	endpoint := httptest.NewTLSServer(nil)
	defer endpoint.Close()
	ca := x509.NewCertPool()
	ca.AddCert(endpoint.Certificate())
	for _, option := range []string{"true", "false", "preferred", "skip-verify", "false&allowFallbackToPlaintext=true"} {
		cfg, err := databaseConfig("live", "tcp(127.0.0.1:3306)/vault?tls="+option, ca)
		if err != nil || cfg.TLS == nil || cfg.TLS.ServerName != "127.0.0.1" || cfg.TLS.InsecureSkipVerify || cfg.TLS.MinVersion < tls.VersionTLS12 || cfg.AllowFallbackToPlaintext {
			t.Fatalf("unsafe TLS configuration for %s", option)
		}
		conn, err := tls.Dial("tcp", endpoint.Listener.Addr().String(), cfg.TLS)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}
	for _, tc := range []struct {
		host string
		ca   *x509.CertPool
	}{{"wrong.invalid", ca}, {"127.0.0.1", x509.NewCertPool()}} {
		cfg, err := databaseConfig("live", "tcp("+tc.host+":3306)/vault?tls=preferred", tc.ca)
		if err != nil {
			t.Fatal(err)
		}
		if conn, err := tls.Dial("tcp", endpoint.Listener.Addr().String(), cfg.TLS); err == nil {
			conn.Close()
			t.Fatal("accepted a wrong hostname or untrusted certificate")
		}
	}
}

func TestDatabaseModes(t *testing.T) {
	const dsn = "tcp(localhost:3306)/vault"
	if cfg, err := databaseConfig("mock", dsn, nil); err != nil || cfg.TLS != nil {
		t.Fatal("local mock should not require TLS")
	}
	if cfg, err := databaseConfig("live", dsn, nil); err != nil || cfg.TLS == nil || cfg.TLS.RootCAs != nil || cfg.TLS.ServerName != "localhost" {
		t.Fatal("live mode must default to verified TLS with system roots")
	}
	if _, err := databaseConfig("", dsn, nil); err == nil {
		t.Fatal("missing mode accepted")
	}
	for _, invalid := range []string{"unix(/mysql.sock)/vault", dsn + "?multiStatements=true", dsn + "?allowAllFiles=true"} {
		if _, err := databaseConfig("live", invalid, nil); err == nil {
			t.Fatal("invalid live DSN accepted")
		}
	}
}
