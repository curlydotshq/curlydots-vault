package main

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"testing"
)

type restoreSnapshot struct {
	driver.Conn
	rows [][]driver.Value
	err  error
}

func (r *restoreSnapshot) Driver() driver.Driver                        { return nil }
func (r *restoreSnapshot) Connect(context.Context) (driver.Conn, error) { return r, nil }
func (r *restoreSnapshot) Close() error                                 { return nil }
func (r *restoreSnapshot) Columns() []string {
	return []string{"team_id", "credential_id", "provider", "ciphertext"}
}
func (r *restoreSnapshot) QueryContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Rows, error) {
	if !strings.HasPrefix(q, "SELECT ") || !strings.Contains(q, "FROM vault_credentials") {
		return nil, errors.New("unexpected query")
	}
	return r, nil
}
func (r *restoreSnapshot) Next(dst []driver.Value) error {
	if len(r.rows) == 0 {
		if r.err != nil {
			return r.err
		}
		return io.EOF
	}
	copy(dst, r.rows[0])
	r.rows = r.rows[1:]
	return nil
}

func TestVerifyStored(t *testing.T) {
	vault := server{mode: "live", master: bytes.Repeat([]byte{1}, 32)}
	var good [][]driver.Value
	for i, provider := range []string{"openai", "anthropic", "gemini"} {
		team := []string{"101", "102", "103"}[i]
		id := strings.Repeat("0", 23) + team
		aead, aad, err := vault.record(team, id, provider)
		if err != nil {
			t.Fatal(err)
		}
		good = append(good, []driver.Value{team, id, provider, aead.Seal(nil, nil, []byte(providerTestKey), aad)})
	}
	bad := [][]driver.Value{
		{"104", good[0][1], "openai", good[0][3]},
		{"105", nil, "gemini", nil},
		{"106", good[2][1], "gemini", []byte("truncated")},
	}
	for _, tc := range []struct {
		name string
		rows [][]driver.Value
		err  error
		want string
		ok   bool
	}{
		{"all providers", good, nil, "total=3 verified=3 failed=0\n", true},
		{"continue after malformed records", append(bad, good...), nil, "total=6 verified=3 failed=3\n", false},
		{"wrong master", good, nil, "total=3 verified=0 failed=3\n", false},
		{"empty snapshot", nil, nil, "total=0 verified=0 failed=0\n", false},
		{"interrupted scan", good, errors.New(providerTestKey), "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := sql.OpenDB(&restoreSnapshot{rows: tc.rows, err: tc.err})
			defer db.Close()
			check := vault
			if tc.name == "wrong master" {
				check.master = bytes.Repeat([]byte{2}, 32)
			}
			var out bytes.Buffer
			if ok := check.verifyStored(db, &out); ok != tc.ok || out.String() != tc.want {
				t.Fatal("wrong verification status or non-aggregate output")
			}
		})
	}
}
