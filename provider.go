package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"time"
)

type providers struct {
	client *http.Client
	db     *sql.DB
}

const (
	providerInputLimit  = 16 << 20
	providerOutputLimit = 32 << 20
)

var providerHosts = map[string]string{
	"openai":    "api.openai.com",
	"anthropic": "api.anthropic.com",
	"gemini":    "generativelanguage.googleapis.com",
}

type providerRoute struct {
	operation string
	resource  string
}

var providerPaths = []struct {
	provider, method, operation string
	path                        *regexp.Regexp
}{
	{"openai", "GET", "models", regexp.MustCompile(`^/v1/models$`)},
	{"openai", "POST", "generate", regexp.MustCompile(`^/v1/responses$`)},
	{"openai", "POST", "decide", regexp.MustCompile(`^/v1/decisions$`)},
	{"openai", "POST", "upload", regexp.MustCompile(`^/v1/files$`)},
	{"openai", "GET", "download", regexp.MustCompile(`^/v1/files/(file-[\w-]{1,128})/content$`)},
	{"openai", "DELETE", "remove", regexp.MustCompile(`^/v1/files/(file-[\w-]{1,128})$`)},
	{"openai", "POST", "create", regexp.MustCompile(`^/v1/batches$`)},
	{"openai", "GET", "list", regexp.MustCompile(`^/v1/batches$`)},
	{"openai", "GET", "inspect", regexp.MustCompile(`^/v1/batches/(batch_[\w-]{1,128})$`)},
	{"openai", "POST", "cancel", regexp.MustCompile(`^/v1/batches/(batch_[\w-]{1,128})/cancel$`)},
	{"anthropic", "GET", "models", regexp.MustCompile(`^/v1/models$`)},
	{"anthropic", "POST", "generate", regexp.MustCompile(`^/v1/messages$`)},
	{"anthropic", "POST", "create", regexp.MustCompile(`^/v1/messages/batches$`)},
	{"anthropic", "GET", "list", regexp.MustCompile(`^/v1/messages/batches$`)},
	{"anthropic", "GET", "inspect", regexp.MustCompile(`^/v1/messages/batches/(msgbatch_[\w-]{1,128})$`)},
	{"anthropic", "POST", "cancel", regexp.MustCompile(`^/v1/messages/batches/(msgbatch_[\w-]{1,128})/cancel$`)},
	{"anthropic", "GET", "results", regexp.MustCompile(`^/v1/messages/batches/(msgbatch_[\w-]{1,128})/results$`)},
	{"anthropic", "DELETE", "remove", regexp.MustCompile(`^/v1/messages/batches/(msgbatch_[\w-]{1,128})$`)},
	{"gemini", "GET", "models", regexp.MustCompile(`^/v1beta/models$`)},
	{"gemini", "POST", "generate", regexp.MustCompile(`^/v1beta/models/[\w-][\w.-]{0,127}:generateContent$`)},
	{"gemini", "POST", "decide", regexp.MustCompile(`^/v1beta/decisions$`)},
	{"gemini", "POST", "create", regexp.MustCompile(`^/v1beta/models/[\w-][\w.-]{0,127}:batchGenerateContent$`)},
	{"gemini", "GET", "list", regexp.MustCompile(`^/v1beta/batches$`)},
	{"gemini", "GET", "inspect", regexp.MustCompile(`^/v1beta/(batches/[\w-]{1,128})$`)},
	{"gemini", "POST", "cancel", regexp.MustCompile(`^/v1beta/(batches/[\w-]{1,128}):cancel$`)},
	{"gemini", "DELETE", "remove", regexp.MustCompile(`^/v1beta/(batches/[\w-]{1,128})$`)},
}

// The only query a model list request may carry: the whole catalog on one page.
var modelQueries = map[string]string{"anthropic": "limit=1000", "gemini": "pageSize=1000"}

func matchProvider(provider, method, path string) providerRoute {
	for _, entry := range providerPaths {
		if provider == entry.provider && method == entry.method {
			if match := entry.path.FindStringSubmatch(path); match != nil {
				route := providerRoute{operation: entry.operation}
				if len(match) > 1 {
					route.resource = match[1]
				}
				return route
			}
		}
	}
	return providerRoute{}
}

func (p providers) verify(ctx context.Context, provider, key string) int {
	path := "/v1/models"
	if provider == "gemini" {
		path = "/v1beta/models"
	}
	status, _ := p.request(ctx, provider, key, "GET", path, "", nil, nil)
	if provider == "gemini" && status == 400 {
		return 401
	}
	switch status {
	case 200, 401, 403:
		return status
	default:
		return 503
	}
}

// Never clone incoming headers or let the caller select an origin, even indirectly
// via redirects, cookies, provider result URLs, or absolute request targets.
func (p providers) request(ctx context.Context, provider, key, method, path, media string, query url.Values, body []byte) (int, []byte) {
	if providerHosts[provider] == "" || key == "" {
		return 503, nil
	}
	target := url.URL{Scheme: "https", Host: providerHosts[provider], Path: path, RawQuery: query.Encode()}
	req, err := http.NewRequestWithContext(ctx, method, target.String(), bytes.NewReader(body))
	if err != nil {
		return 503, nil
	}
	if media != "" {
		req.Header.Set("Content-Type", media)
	}
	switch provider {
	case "openai":
		req.Header.Set("Authorization", "Bearer "+key)
	case "anthropic":
		req.Header.Set("x-api-key", key)
		req.Header.Set("anthropic-version", "2023-06-01")
	case "gemini":
		req.Header.Set("x-goog-api-key", key)
	}
	client := http.Client{Transport: p.client.Transport, Timeout: p.client.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if client.Timeout <= 0 || client.Timeout > 120*time.Second {
		client.Timeout = 120 * time.Second
	}
	resp, err := client.Do(req)
	if err != nil {
		return 502, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 && resp.StatusCode <= 599 {
		return resp.StatusCode, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 502, nil
	}
	// verify passes no query: it needs the status only, whatever the body holds.
	if query == nil {
		return resp.StatusCode, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, providerOutputLimit+1))
	if err != nil || len(data) > providerOutputLimit || bytes.Contains(data, []byte(key)) {
		return 502, nil
	}
	return resp.StatusCode, data
}

func (p providers) serve(w http.ResponseWriter, r *http.Request, credentialID, provider, key string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	route := matchProvider(provider, r.Method, r.URL.Path)
	query := ""
	if route.operation == "models" {
		query = modelQueries[provider]
	}
	if route.operation == "" || r.URL.RawPath != "" || r.URL.IsAbs() || r.URL.Opaque != "" || r.Header.Get("Content-Encoding") != "" || (route.operation != "list" && r.URL.RawQuery != query) {
		w.WriteHeader(403)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, providerInputLimit+1))
	if err != nil || len(body) > providerInputLimit {
		w.WriteHeader(413)
		return
	}
	ctx := r.Context()
	scope := resourceScope{db: p.db, id: credentialID, provider: provider}
	var status int
	var result []byte
	if route.operation == "list" {
		if len(body) != 0 {
			w.WriteHeader(400)
			return
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 120*time.Second)
		defer cancel()
		status, result = p.list(ctx, scope, key, r.URL)
	} else {
		body, media, pending, ok := providerPayload(provider, route.operation, r.Header.Get("Content-Type"), body)
		if !ok || len(body) > providerInputLimit {
			w.WriteHeader(400)
			return
		}
		if code := scope.authorize(ctx, route, body); code != 200 {
			w.WriteHeader(code)
			return
		}
		if route.operation == "create" || route.operation == "upload" {
			// Record accepted resources even if the gateway times out first.
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), 125*time.Second)
			defer cancel()
		}
		if pending != "" && !scope.save(ctx, "pending", pending) {
			w.WriteHeader(503)
			return
		}
		status, result = p.request(ctx, provider, key, r.Method, r.URL.Path, media, r.URL.Query(), body)
		if status < 300 {
			status, result = scope.accept(ctx, route, status, result)
		}
		if pending != "" && (status < 300 || (status >= 400 && status < 500 && status != 408)) {
			scope.forget(ctx, "pending", pending)
		}
	}
	if status >= 400 {
		w.WriteHeader(status)
		return
	}
	escapedKey := encodeProvider(key)
	if len(result) > providerOutputLimit || bytes.Contains(result, []byte(key)) || bytes.Contains(result, escapedKey[1:len(escapedKey)-1]) {
		w.WriteHeader(502)
		return
	}
	if route.operation == "download" || route.operation == "results" {
		w.Header().Set("Content-Type", "application/x-ndjson")
	}
	w.WriteHeader(status)
	_, _ = w.Write(result)
}

type providerObject = map[string]any

func object(v any) providerObject             { m, _ := v.(providerObject); return m }
func items(v any) []any                       { a, _ := v.([]any); return a }
func field(m providerObject, k string) string { s, _ := m[k].(string); return s }
func encodeProvider(v any) []byte             { b, _ := json.Marshal(v); return b }
