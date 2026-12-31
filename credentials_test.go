package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// Keep just the columns used by mutate, counting every write including lock-row inserts.
type credentialDB struct {
	driver.Conn
	id, provider    string
	ciphertext      []byte
	operations      map[any][]driver.Value
	writes, commits int
}

func (d *credentialDB) Driver() driver.Driver                                        { return nil }
func (d *credentialDB) Connect(context.Context) (driver.Conn, error)                 { return d, nil }
func (d *credentialDB) Close() error                                                 { return nil }
func (d *credentialDB) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) { return d, nil }
func (d *credentialDB) Commit() error                                                { d.commits++; return nil }
func (d *credentialDB) Rollback() error                                              { return nil }
func (d *credentialDB) ExecContext(_ context.Context, q string, a []driver.NamedValue) (driver.Result, error) {
	d.writes++
	switch {
	case strings.HasPrefix(q, "INSERT INTO vault_credentials"), strings.HasPrefix(q, "DELETE FROM vault_resources"):
	case strings.HasPrefix(q, "UPDATE vault_credentials"):
		d.id, d.provider, d.ciphertext = a[0].Value.(string), a[1].Value.(string), a[2].Value.([]byte)
	case strings.HasPrefix(q, "DELETE FROM vault_credentials"):
		d.id, d.provider, d.ciphertext = "", "", nil
	case strings.HasPrefix(q, "INSERT INTO vault_operations"):
		d.operations[a[0].Value] = []driver.Value{a[2].Value, a[5].Value, a[6].Value}
	default:
		return nil, errors.New("unexpected write")
	}
	return driver.RowsAffected(1), nil
}

type credentialRow struct {
	columns []string
	row     []driver.Value
}

func (r *credentialRow) Columns() []string { return r.columns }
func (r *credentialRow) Close() error      { return nil }
func (r *credentialRow) Next(dst []driver.Value) error {
	if r.row == nil {
		return io.EOF
	}
	copy(dst, r.row)
	r.row = nil
	return nil
}
func (d *credentialDB) QueryContext(_ context.Context, q string, a []driver.NamedValue) (driver.Rows, error) {
	switch {
	case strings.Contains(q, "FROM vault_credentials"):
		row := &credentialRow{columns: []string{"id", "provider"}}
		if d.id != "" || d.commits == 0 {
			row.row = []driver.Value{d.id, d.provider}
		}
		return row, nil
	case strings.Contains(q, "WHERE operation_id="):
		return &credentialRow{[]string{"hash", "status", "hint"}, d.operations[a[0].Value]}, nil
	case strings.Contains(q, "WHERE nonce="):
		return &resourceBool{}, nil
	}
	return nil, errors.New("unexpected query")
}

func TestEnrollmentAndReadOnlyReplay(t *testing.T) {
	browser, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.RSA_OAEP_256, Key: &browser.PublicKey}, nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(submission{Team: "42", Provider: "openai", Key: providerTestKey, Nonce: "12345678-abcd-4321-8901-123456789abc", Expires: time.Now().Unix() + 120})
	sealed, err := enc.Encrypt(body)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := sealed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range []int{200, 401, 403} {
		db := &credentialDB{operations: make(map[any][]driver.Value)}
		calls := 0
		s := server{mode: "mock", browser: browser, master: bytes.Repeat([]byte{1}, 32)}
		s.db = sql.OpenDB(db)
		defer s.db.Close()
		s.client = &http.Client{Transport: testProviderTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			return providerReply(status, providerTestKey)
		})}
		check := func(m mutation, want receipt) {
			t.Helper()
			writes := db.writes
			raw, _ := json.Marshal(m)
			req := httptest.NewRequest("POST", "/credentials", bytes.NewReader(raw))
			req.Header.Set("X-Vault-Mode", "mock")
			w := httptest.NewRecorder()
			s.ServeHTTP(w, req)
			var got receipt
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got != want || strings.Contains(w.Body.String(), providerTestKey) {
				t.Fatalf("expected %s, got HTTP %d status %s", want.Status, w.Code, got.Status)
			}
			if m.ReplayOnly && db.writes != writes {
				t.Fatal("replay performed a write")
			}
		}
		m := mutation{Team: "42", ID: strings.Repeat("0", 26), Provider: "openai", Action: "store", Envelope: envelope, ReplayOnly: true}
		check(m, receipt{Status: "forbidden"})
		m.ReplayOnly = false
		m.Envelope = providerTestKey
		check(m, receipt{Status: "failed"})
		m.Envelope = envelope
		want := map[int]receipt{200: {"succeeded", "cret"}, 401: {Status: "rejected"}, 403: {Status: "forbidden"}}[status]
		check(m, want)
		m.ReplayOnly = true
		check(m, want)
		m.Envelope += "changed"
		check(m, receipt{Status: "failed"})
		if calls != 1 || db.commits != 1 || bytes.Contains(db.ciphertext, []byte(providerTestKey)) {
			t.Fatal("unexpected verification, commit count, or plaintext storage")
		}
		if status != 200 {
			if db.id != "" {
				t.Fatal("rejected key was installed")
			}
			continue
		}
		if db.id != m.ID || len(db.ciphertext) == 0 {
			t.Fatal("credential not stored")
		}
		remove := mutation{Team: m.Team, ID: strings.Repeat("1", 26), Provider: m.Provider, Action: "remove", Previous: m.ID, ReplayOnly: true}
		check(remove, receipt{Status: "forbidden"})
		remove.ReplayOnly = false
		check(remove, receipt{Status: "succeeded"})
		remove.ReplayOnly = true
		check(remove, receipt{Status: "succeeded"})
		if db.id != "" || db.commits != 2 {
			t.Fatal("removal did not commit exactly once")
		}
	}
}
