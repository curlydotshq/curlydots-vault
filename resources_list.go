package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func anthropicFingerprint(requests []any) string {
	return fmt.Sprintf("%d:%d:%s", len(requests), time.Now().Unix()-300, rand.Text())
}

// An Anthropic list has no caller metadata. Never grant a capability based on a
// timestamp and count or probe an unrelated results file. If even the vault lost
// the create reply, keep the submission uncertain rather than trigger a resend.
func (s resourceScope) ambiguous(ctx context.Context, m providerObject) bool {
	count := 0
	for _, v := range object(m["request_counts"]) {
		n, _ := v.(float64)
		count += int(n)
	}
	created, err := time.Parse(time.RFC3339, field(m, "created_at"))
	if err != nil || count == 0 {
		return true
	}
	var exists bool
	err = s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM vault_resources WHERE credential_id=? AND kind='pending' AND resource_id LIKE ? AND CAST(SUBSTRING_INDEX(SUBSTRING_INDEX(resource_id,':',2),':',-1) AS UNSIGNED) <= ?)`, s.id, strconv.Itoa(count)+":%", created.Unix()).Scan(&exists)
	return err != nil || exists
}

func (s resourceScope) listed(ctx context.Context, m providerObject, id string) (providerObject, int) {
	meta := object(m["metadata"])
	proof := field(m, "input_file_id")
	if s.provider == "gemini" {
		proof = field(meta, "displayName")
	}
	switch s.check(ctx, "batch", id) {
	case 503:
		return nil, 503
	case 403:
		if s.provider == "anthropic" {
			if s.ambiguous(ctx, m) {
				return nil, 503
			}
			return nil, 200
		}
		if proof == "" || len(proof) > 255 {
			return nil, 200
		}
		switch s.check(ctx, "pending", proof) {
		case 403:
			return nil, 200
		case 503:
			return nil, 503
		}
		if !s.save(ctx, "batch", id) || !s.forget(ctx, "pending", proof) {
			return nil, 503
		}
	}
	// Return only the reconciliation fields, not file IDs, result URLs, inputs,
	// inline results or any account-wide metadata from the list endpoint.
	switch s.provider {
	case "gemini":
		name, _, _ := strings.Cut(proof, ".")
		return providerObject{"name": id, "metadata": providerObject{"displayName": name}}, 200
	case "anthropic":
		return providerObject{"id": id, "created_at": m["created_at"], "request_counts": m["request_counts"], "processing_status": m["processing_status"], "archived_at": m["archived_at"]}, 200
	default:
		return providerObject{"id": id, "created_at": m["created_at"], "metadata": providerObject{"curlydots_submission": meta["curlydots_submission"]}}, 200
	}
}

func (p providers) list(ctx context.Context, s resourceScope, key string, u *url.URL) (int, []byte) {
	if len(u.RawQuery) > 4096 {
		return 400, nil
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return 400, nil
	}
	size, cursor, collection := "limit", "after", "data"
	switch s.provider {
	case "anthropic":
		cursor = "after_id"
	case "gemini":
		size, cursor, collection = "pageSize", "pageToken", "operations"
	}
	for k, v := range q {
		if len(v) != 1 || (k != cursor && k != size) || v[0] == "" {
			return 400, nil
		}
	}
	if limit := q.Get(size); limit != "" {
		n, err := strconv.Atoi(limit)
		if err != nil || n < 1 || n > 100 {
			return 400, nil
		}
	}
	if after := q.Get(cursor); after != "" && s.provider != "gemini" {
		if code := s.check(ctx, "batch", after); code != 200 {
			return code, nil
		}
	}
	// Skip pages containing no owned IDs: Laravel treats an empty data page as
	// the end. Never send back a foreign last_id just to continue pagination.
	for range 20 {
		status, body := p.request(ctx, s.provider, key, "GET", u.Path, "", q, nil)
		if status >= 400 {
			return status, nil
		}
		var page providerObject
		if json.Unmarshal(body, &page) != nil || page == nil {
			return 502, nil
		}
		rows, ok := page[collection].([]any)
		if (!ok && (s.provider != "gemini" || page[collection] != nil)) || len(rows) > 100 {
			return 502, nil
		}
		filtered := []providerObject{}
		var last, owned string
		for _, raw := range rows {
			m := object(raw)
			last = s.batchID(m)
			if last == "" {
				return 502, nil
			}
			row, code := s.listed(ctx, m, last)
			if code != 200 {
				return code, nil
			}
			if row != nil {
				filtered = append(filtered, row)
				owned = last
			}
		}
		if s.provider == "gemini" {
			return 200, encodeProvider(providerObject{collection: filtered, "nextPageToken": field(page, "nextPageToken")})
		}
		more := page["has_more"] == true
		if !more || owned != "" {
			return 200, encodeProvider(providerObject{collection: filtered, "has_more": more, "last_id": owned})
		}
		if last == "" || last == q.Get(cursor) {
			return 502, nil
		}
		q.Set(cursor, last)
	}
	return 503, nil
}
