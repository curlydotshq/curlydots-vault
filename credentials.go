package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rsa"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"time"

	"github.com/go-jose/go-jose/v4"
)

type server struct {
	providers
	browser *rsa.PrivateKey
	master  []byte
	mode    string
}

type mutation struct {
	ID         string `json:"id"`
	Team       string `json:"team_id"`
	Provider   string `json:"provider"`
	Previous   string `json:"previous"`
	Action     string `json:"action"`
	Envelope   string `json:"envelope"`
	ReplayOnly bool   `json:"replay_only,omitempty"`
}

type submission struct {
	Team     string `json:"team_id"`
	Provider string `json:"provider"`
	Key      string `json:"api_key"`
	Expires  int64  `json:"expires_at"`
	Nonce    string `json:"nonce"`
}

type receipt struct {
	Status string `json:"status"`
	Hint   string `json:"hint"`
}

var (
	validTeam     = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)
	validID       = regexp.MustCompile(`^[0-7][0-9A-HJKMNP-TV-Z]{25}$`)
	validProvider = regexp.MustCompile(`^(openai|anthropic|gemini)$`)
	validKey      = regexp.MustCompile(`^[!-~]{20,512}$`)
	validNonce    = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$`)
)

func (s *server) record(team, id, provider string) (cipher.AEAD, []byte, error) {
	aad := "curlydots/vault/v1/" + team + "/" + id + "/" + provider
	key, err := hkdf.Key(sha256.New, s.master, nil, aad, 32)
	if err != nil {
		return nil, nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	return aead, []byte(aad), err
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Header.Get("X-Vault-Mode") != s.mode || r.URL.IsAbs() || r.URL.RawPath != "" {
		w.WriteHeader(403)
		return
	}
	if r.URL.Path == "/credentials" && r.Method == http.MethodPost && r.URL.RawQuery == "" {
		var m mutation
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&m) != nil || decoder.Decode(&struct{}{}) != io.EOF || !validID.MatchString(m.ID) || !validTeam.MatchString(m.Team) || !validProvider.MatchString(m.Provider) || (m.Previous != "" && !validID.MatchString(m.Previous)) || (m.Action != "store" && m.Action != "remove") || (m.Action == "remove" && (m.Previous == "" || m.Envelope != "")) {
			w.WriteHeader(400)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		result, err := s.mutate(ctx, m)
		if err != nil {
			w.WriteHeader(503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(result)
		return
	}
	team, id, provider := r.Header.Get("X-Vault-Team"), r.Header.Get("X-Vault-Credential"), r.Header.Get("X-Vault-Provider")
	if !validTeam.MatchString(team) || !validID.MatchString(id) || !validProvider.MatchString(provider) {
		w.WriteHeader(403)
		return
	}
	var sealed []byte
	err := s.db.QueryRowContext(r.Context(), `SELECT ciphertext FROM vault_credentials WHERE team_id=? AND credential_id=? AND provider=?`, team, id, provider).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		w.WriteHeader(403)
		return
	}
	if err != nil {
		w.WriteHeader(503)
		return
	}
	aead, aad, err := s.record(team, id, provider)
	if err != nil {
		w.WriteHeader(503)
		return
	}
	key, err := aead.Open(nil, nil, sealed, aad)
	if err != nil {
		w.WriteHeader(503)
		return
	}
	defer clear(key)
	s.serve(w, r, id, provider, string(key))
}

func (s *server) open(m mutation) (submission, bool) {
	jwe, err := jose.ParseEncryptedCompact(m.Envelope, []jose.KeyAlgorithm{jose.RSA_OAEP_256}, []jose.ContentEncryption{jose.A256GCM})
	if err != nil || len(jwe.Header.ExtraHeaders) != 1 || jwe.Header.ExtraHeaders["enc"] != "A256GCM" || jwe.Header.KeyID != "" || jwe.Header.JSONWebKey != nil {
		return submission{}, false
	}
	body, err := jwe.Decrypt(s.browser)
	if err != nil {
		return submission{}, false
	}
	defer clear(body)
	var b submission
	if json.Unmarshal(body, &b) != nil {
		return submission{}, false
	}
	now := time.Now().Unix()
	return b, b.Team == m.Team && b.Provider == m.Provider && validKey.MatchString(b.Key) && validNonce.MatchString(b.Nonce) && b.Expires > now && b.Expires <= now+150
}

// The team lock serializes replacement with removal. A committed response can be
// replayed after a worker crash, but the same browser nonce cannot be enrolled twice.
func (s *server) mutate(ctx context.Context, m mutation) (receipt, error) {
	failed := receipt{Status: "failed"}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return failed, err
	}
	defer tx.Rollback()
	if !m.ReplayOnly {
		if _, err = tx.ExecContext(ctx, `INSERT INTO vault_credentials(team_id) VALUES(?) ON DUPLICATE KEY UPDATE team_id=team_id`, m.Team); err != nil {
			return failed, err
		}
	}
	// Replay permission is not part of the original mutation's identity.
	identity := m
	identity.ReplayOnly = false
	raw, _ := json.Marshal(identity)
	hash := sha256.Sum256(raw)
	var prev, provider string
	if err = tx.QueryRowContext(ctx, `SELECT COALESCE(credential_id,''),COALESCE(provider,'') FROM vault_credentials WHERE team_id=? FOR UPDATE`, m.Team).Scan(&prev, &provider); err != nil && !(m.ReplayOnly && errors.Is(err, sql.ErrNoRows)) {
		return failed, err
	}
	var res receipt
	var original []byte
	err = tx.QueryRowContext(ctx, `SELECT request_hash,status,hint FROM vault_operations WHERE operation_id=?`, m.ID).Scan(&original, &res.Status, &res.Hint)
	if err == nil {
		if !bytes.Equal(original, hash[:]) {
			return failed, nil
		}
		return res, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return failed, err
	}
	if m.ReplayOnly {
		return receipt{Status: "forbidden"}, nil
	}
	if prev != m.Previous || (m.Action == "remove" && provider != m.Provider) {
		return failed, nil
	}
	var nonce any
	res.Status = "succeeded"
	if m.Action == "store" {
		b, ok := s.open(m)
		if !ok {
			return failed, nil
		}
		nonce = b.Nonce
		var exists bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM vault_operations WHERE nonce=?)`, nonce).Scan(&exists); err != nil || exists {
			return failed, err
		}
		switch s.verify(ctx, m.Provider, b.Key) {
		case 200:
			res.Hint = b.Key[len(b.Key)-4:]
			aead, aad, err := s.record(m.Team, m.ID, m.Provider)
			if err != nil {
				return failed, err
			}
			if _, err = tx.ExecContext(ctx, `DELETE FROM vault_resources WHERE credential_id=?`, prev); err != nil {
				return failed, err
			}
			if _, err = tx.ExecContext(ctx, `UPDATE vault_credentials SET credential_id=?,provider=?,ciphertext=? WHERE team_id=?`, m.ID, m.Provider, aead.Seal(nil, nil, []byte(b.Key), aad), m.Team); err != nil {
				return failed, err
			}
		case 401:
			res.Status = "rejected"
		case 403:
			res.Status = "forbidden"
		default:
			return failed, errors.New("verification unavailable")
		}
	} else {
		if _, err = tx.ExecContext(ctx, `DELETE FROM vault_credentials WHERE team_id=?`, m.Team); err != nil {
			return failed, err
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO vault_operations(operation_id,team_id,request_hash,nonce,action,status,hint) VALUES(?,?,?,?,?,?,?)`, m.ID, m.Team, hash[:], nonce, m.Action, res.Status, res.Hint); err != nil {
		return failed, err
	}
	return res, tx.Commit()
}
