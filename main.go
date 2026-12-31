package main

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/go-sql-driver/mysql"
)

func secret(name string) []byte {
	b, err := os.ReadFile(filepath.Join(os.Getenv("VAULT_DIR"), name))
	if err != nil {
		log.Fatal("missing vault file: ", name)
	}
	return b
}

func roots(name string) *x509.CertPool {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(secret(name)) {
		log.Fatal("invalid CA: ", name)
	}
	return pool
}

func databaseConfig(mode, dsn string, ca *x509.CertPool) (*mysql.Config, error) {
	cfg, err := mysql.ParseDSN(strings.TrimSpace(dsn))
	if err != nil || cfg.DBName == "" || cfg.MultiStatements || cfg.AllowAllFiles || (mode != "live" && mode != "mock") {
		return nil, errors.New("invalid MySQL configuration")
	}
	if mode == "live" {
		host, _, err := net.SplitHostPort(cfg.Addr)
		if err != nil || host == "" || cfg.Net != "tcp" {
			return nil, errors.New("live MySQL requires a TCP host")
		}
		// ParseDSN already populated TLS and fallback flags, even for tls=preferred.
		cfg.TLSConfig = ""
		cfg.TLS = &tls.Config{ServerName: host, RootCAs: ca, MinVersion: tls.VersionTLS12}
		cfg.AllowFallbackToPlaintext = false
	}
	cfg.Timeout = 5 * time.Second
	cfg.ReadTimeout = 20 * time.Second
	cfg.WriteTimeout = 5 * time.Second
	cfg.Logger = log.New(io.Discard, "", 0)
	return cfg, nil
}

func database(mode string) *sql.DB {
	var ca *x509.CertPool
	if mode == "live" {
		if _, err := os.Stat(filepath.Join(os.Getenv("VAULT_DIR"), "mysql-ca.pem")); !os.IsNotExist(err) {
			ca = roots("mysql-ca.pem")
		}
	}
	cfg, err := databaseConfig(mode, string(secret("mysql.dsn")), ca)
	if err != nil {
		log.Fatal(err)
	}
	c, err := mysql.NewConnector(cfg)
	if err != nil {
		log.Fatal("invalid database connector")
	}
	db := sql.OpenDB(c)
	db.SetMaxOpenConns(24)
	db.SetConnMaxLifetime(3 * time.Minute)
	if db.Ping() != nil {
		log.Fatal("vault database unreachable")
	}
	return db
}

func main() {
	mode := os.Getenv("VAULT_MODE")
	addr := os.Getenv("VAULT_ADDR")
	verify := len(os.Args) == 2 && os.Args[1] == "verify-stored"
	if len(os.Args) != 1 && !verify {
		log.Fatal("usage: vault [verify-stored]")
	}
	if (mode != "live" && mode != "mock") || os.Getenv("VAULT_DIR") == "" || (!verify && addr == "") {
		log.Fatal("set VAULT_MODE, VAULT_DIR and (for serving) VAULT_ADDR")
	}
	master, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(secret("master.key"))))
	if err != nil || len(master) != 32 {
		log.Fatal("invalid master key")
	}
	defer clear(master)
	if verify {
		db := database(mode)
		defer db.Close()
		vault := server{mode: mode, master: master}
		if !vault.verifyStored(db, os.Stdout) {
			log.Fatal("stored credential verification failed")
		}
		return
	}
	block, _ := pem.Decode(secret("browser.key"))
	if block == nil {
		log.Fatal("invalid browser key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(*rsa.PrivateKey)
	if err != nil || !ok || key.N.BitLen() < 3072 {
		log.Fatal("expected RSA 3072+ browser key")
	}
	db := database(mode)
	defer db.Close()
	var transport http.RoundTripper = &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true, IdleConnTimeout: 60 * time.Second}
	if mode == "mock" {
		transport = mockProvider{}
	}
	client := &http.Client{Transport: transport, Timeout: 120 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	vault := &server{providers: providers{client: client, db: db}, browser: key, master: master, mode: mode}
	cert, err := tls.X509KeyPair(secret("server.pem"), secret("server.key"))
	if err != nil {
		log.Fatal("invalid server certificate")
	}
	srv := &http.Server{Addr: addr, Handler: vault, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 150 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0), TLSConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots("ca.pem"), Certificates: []tls.Certificate{cert},
		VerifyConnection: func(c tls.ConnectionState) error {
			for _, name := range c.PeerCertificates[0].DNSNames {
				if name == "ai-worker.curlydots.internal" {
					return nil
				}
			}
			return errors.New("worker certificate required")
		},
	}}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	go func() {
		if err := srv.ListenAndServeTLS("", ""); !errors.Is(err, http.ErrServerClosed) {
			log.Fatal("vault listener failed")
		}
	}()
	<-ctx.Done()
	deadline, cancel := context.WithTimeout(context.Background(), 140*time.Second)
	defer cancel()
	_ = srv.Shutdown(deadline)
}
