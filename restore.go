package main

import (
	"database/sql"
	"fmt"
	"io"
)

// Run against a restored snapshot with a SELECT-only login. Rejected first
// enrollments leave an empty team lock row; partial records must still fail.
func (s *server) verifyStored(db *sql.DB, out io.Writer) bool {
	rows, err := db.Query(`SELECT team_id, credential_id, provider, ciphertext FROM vault_credentials
		WHERE credential_id IS NOT NULL OR provider IS NOT NULL OR ciphertext IS NOT NULL`)
	if err != nil {
		return false
	}
	defer rows.Close()
	var verified, failed int
	for rows.Next() {
		var team, id, provider string
		var sealed []byte
		if rows.Scan(&team, &id, &provider, &sealed) != nil || !validTeam.MatchString(team) || !validID.MatchString(id) || !validProvider.MatchString(provider) {
			failed++
			continue
		}
		aead, aad, err := s.record(team, id, provider)
		if err != nil {
			failed++
			continue
		}
		key, err := aead.Open(nil, nil, sealed, aad)
		if err != nil || !validKey.Match(key) {
			failed++
		} else {
			verified++
		}
		clear(key)
	}
	if rows.Err() != nil {
		return false
	}
	_, err = fmt.Fprintf(out, "total=%d verified=%d failed=%d\n", verified+failed, verified, failed)
	// An empty snapshot cannot demonstrate that the master key works.
	return err == nil && verified > 0 && failed == 0
}
