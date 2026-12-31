package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"strings"
)

type resourceScope struct {
	db           *sql.DB
	id, provider string
}

func (s resourceScope) save(ctx context.Context, kind, id string) bool {
	_, err := s.db.ExecContext(ctx, `INSERT INTO vault_resources (credential_id,kind,resource_id) VALUES (?,?,?) ON DUPLICATE KEY UPDATE resource_id=resource_id`, s.id, kind, id)
	return err == nil
}

func (s resourceScope) forget(ctx context.Context, kind, id string) bool {
	_, err := s.db.ExecContext(ctx, `DELETE FROM vault_resources WHERE credential_id=? AND kind=? AND resource_id=?`, s.id, kind, id)
	return err == nil
}

func (s resourceScope) check(ctx context.Context, kind, id string) int {
	var exists bool
	if s.db == nil || s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM vault_resources WHERE credential_id=? AND kind=? AND resource_id=?)`, s.id, kind, id).Scan(&exists) != nil {
		return 503
	}
	if !exists {
		return 403
	}
	return 200
}

func (s resourceScope) authorize(ctx context.Context, route providerRoute, body []byte) int {
	if route.operation == "generate" || route.operation == "models" {
		return 200
	}
	if s.db == nil {
		return 503
	}
	if s.provider == "openai" {
		switch route.operation {
		case "create":
			var batch providerObject
			if json.Unmarshal(body, &batch) != nil {
				return 400
			}
			return s.check(ctx, "input", field(batch, "input_file_id"))
		case "download":
			return s.check(ctx, "output", route.resource)
		case "remove":
			if status := s.check(ctx, "input", route.resource); status != 403 {
				return status
			}
			return s.check(ctx, "output", route.resource)
		}
	}
	if route.resource != "" {
		return s.check(ctx, "batch", route.resource)
	}
	return 200
}

func (s resourceScope) batchID(m providerObject) string {
	id := field(m, "id")
	path := "/v1/batches/" + id
	switch s.provider {
	case "anthropic":
		path = "/v1/messages/batches/" + id
	case "gemini":
		id = field(m, "name")
		path = "/v1beta/" + id
	}
	if route := matchProvider(s.provider, "GET", path); route.operation != "inspect" || route.resource != id {
		return ""
	}
	return id
}

func (s resourceScope) accept(ctx context.Context, route providerRoute, status int, data []byte) (int, []byte) {
	switch route.operation {
	case "remove":
		kinds := []string{"batch"}
		if s.provider == "openai" {
			kinds = []string{"input", "output"}
		}
		for _, kind := range kinds {
			if !s.forget(ctx, kind, route.resource) {
				return 503, nil
			}
		}
		return status, nil
	case "cancel":
		return status, nil
	case "results", "download":
		var out bytes.Buffer
		for line := range bytes.Lines(data) {
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			var result providerObject
			if json.Unmarshal(line, &result) != nil || result == nil {
				return 502, nil
			}
			sanitizeErrors(result)
			out.Write(encodeProvider(result))
			out.WriteByte('\n')
		}
		return status, out.Bytes()
	}
	var m providerObject
	if json.Unmarshal(data, &m) != nil || m == nil {
		return 502, nil
	}
	switch route.operation {
	case "models":
		return modelList(s.provider, status, m)
	case "generate":
		if m["error"] != nil {
			return 502, nil
		}
	case "upload":
		id := field(m, "id")
		if !fileName.MatchString(id) {
			return 502, nil
		}
		if !s.save(ctx, "input", id) {
			return 503, nil
		}
		return status, encodeProvider(providerObject{"id": id})
	case "create":
		id := s.batchID(m)
		if id == "" {
			return 502, nil
		}
		if !s.save(ctx, "batch", id) {
			return 503, nil
		}
		if s.provider == "gemini" {
			return status, encodeProvider(providerObject{"name": id})
		}
		return status, encodeProvider(providerObject{"id": id})
	case "inspect":
		if s.batchID(m) != route.resource {
			return 502, nil
		}
		switch s.provider {
		case "openai":
			if input := field(m, "input_file_id"); input != "" {
				if !fileName.MatchString(input) {
					return 502, nil
				}
				switch s.check(ctx, "input", input) {
				case 503:
					return 503, nil
				case 403:
					delete(m, "input_file_id")
				}
			}
			// Only a direct read of a known batch can grant a file capability.
			for _, attr := range []string{"error_file_id", "output_file_id"} {
				if m[attr] == nil {
					continue
				}
				file := field(m, attr)
				if !fileName.MatchString(file) {
					return 502, nil
				}
				if !s.save(ctx, "output", file) {
					return 503, nil
				}
			}
		case "anthropic":
			if field(m, "results_url") != "" {
				m["results_url"] = "/v1/messages/batches/" + route.resource + "/results"
			}
		case "gemini":
			delete(object(m["metadata"]), "inputConfig")
		}
	}
	sanitizeErrors(m)
	return status, encodeProvider(m)
}

// Return only what the app needs to offer a model, not account metadata.
func modelList(provider string, status int, m providerObject) (int, []byte) {
	collection, fields := "data", []string{"id", "created", "display_name", "max_tokens", "capabilities"}
	if provider == "gemini" {
		collection, fields = "models", []string{"name", "displayName", "supportedGenerationMethods", "outputTokenLimit"}
	}
	rows, ok := m[collection].([]any)
	if !ok {
		return 502, nil
	}
	models := []providerObject{}
	for _, raw := range rows {
		model := providerObject{}
		for _, name := range fields {
			if value, ok := object(raw)[name]; ok {
				model[name] = value
			}
		}
		models = append(models, model)
	}
	return status, encodeProvider(providerObject{collection: models})
}

// Providers embed raw error messages in successful batch and JSONL responses.
func sanitizeErrors(value any) {
	switch v := value.(type) {
	case providerObject:
		for k, child := range v {
			if child != nil && strings.EqualFold(k, "error") {
				var code any = "provider_error"
				if n, ok := object(child)["code"].(float64); ok && n >= 0 && n <= 599 && n == float64(int(n)) {
					code = n
				}
				v[k] = providerObject{"type": "provider_error", "code": code}
				continue
			}
			if k == "errors" {
				delete(v, k)
				continue
			}
			sanitizeErrors(child)
		}
	case []any:
		for _, child := range v {
			sanitizeErrors(child)
		}
	}
}
