package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Only the final HTTPS hop is simulated. Routing, payload filtering and resource
// ownership checks still run in the vault before and after this transport.
type mockProvider struct{}

func mockReply(status int, data any) (*http.Response, error) {
	body, lines := data.([]byte)
	media := "application/json"
	if lines {
		media = "application/x-ndjson"
	} else {
		body = encodeProvider(data)
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {media}},
		Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body))}, nil
}

func (mockProvider) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		defer r.Body.Close()
	}
	var provider, key string
	models := "/v1/models"
	switch r.URL.Host {
	case "api.openai.com":
		provider = "openai"
		if token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
			key = token
		}
	case "api.anthropic.com":
		provider = "anthropic"
		if r.Header.Get("anthropic-version") == "2023-06-01" {
			key = r.Header.Get("x-api-key")
		}
	case "generativelanguage.googleapis.com":
		provider, models = "gemini", "/v1beta/models"
		key = r.Header.Get("x-goog-api-key")
	default:
		return mockReply(404, nil)
	}
	if !strings.HasPrefix(key, "vault-test-") {
		return mockReply(401, nil)
	}
	if strings.HasPrefix(key, "vault-test-forbidden-") {
		return mockReply(403, nil)
	}
	if r.Method == "GET" && r.URL.Path == models {
		switch provider {
		case "gemini":
			return mockReply(200, providerObject{"models": []providerObject{{"name": "models/gemini-3.5-flash-lite", "displayName": "Gemini 3.5 Flash-Lite", "outputTokenLimit": 65536,
				"supportedGenerationMethods": []string{"generateContent", "batchGenerateContent"}}}})
		case "anthropic":
			return mockReply(200, providerObject{"data": []providerObject{{"id": "claude-sonnet-5-5", "display_name": "Claude Sonnet 5.5"}}, "has_more": false})
		default:
			return mockReply(200, providerObject{"data": []providerObject{{"id": "gpt-6.1-terra", "created": 1, "owned_by": "openai"}}})
		}
	}
	route := matchProvider(provider, r.Method, r.URL.Path)
	var body providerObject
	if route.operation == "generate" || route.operation == "create" {
		if r.Body == nil || r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(io.LimitReader(r.Body, providerInputLimit)).Decode(&body) != nil {
			return mockReply(400, nil)
		}
	}
	model := field(body, "model")
	if provider == "gemini" {
		model, _, _ = strings.Cut(strings.TrimPrefix(r.URL.Path, models+"/"), ":")
	}
	if route.operation == "generate" {
		return mockReply(200, mockTranslation(provider, model, "standard"))
	}
	return mockBatches.handle(r, route, provider, sha256.Sum256([]byte(key)), model, body)
}

func mockTranslation(provider, model, id string) providerObject {
	const text = `{"translated_value":"Bonjour"}`
	switch provider {
	case "openai":
		return providerObject{
			"id": "resp_" + id, "model": model, "status": "completed", "object": "response",
			"output": []providerObject{{"type": "message", "status": "completed", "role": "assistant",
				"content": []providerObject{{"type": "output_text", "text": text}}}},
			"usage": providerObject{"input_tokens": 120, "output_tokens": 16, "total_tokens": 136,
				"input_tokens_details": providerObject{"cached_tokens": 0}, "output_tokens_details": providerObject{"reasoning_tokens": 8}},
		}
	case "anthropic":
		return providerObject{
			"id": "msg_" + id, "model": model, "type": "message", "role": "assistant", "stop_reason": "end_turn",
			"content": []providerObject{{"type": "text", "text": text}},
			"usage":   providerObject{"input_tokens": 120, "output_tokens": 8, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0},
		}
	default:
		return providerObject{
			"responseId": "gem_" + id, "modelVersion": model,
			"candidates":    []providerObject{{"finishReason": "STOP", "content": providerObject{"role": "model", "parts": []providerObject{{"text": text}}}}},
			"usageMetadata": providerObject{"promptTokenCount": 120, "candidatesTokenCount": 8, "thoughtsTokenCount": 8, "totalTokenCount": 136},
		}
	}
}

// Never retain prompts or keys. The process prefix prevents stale resource grants
// in MySQL from matching a new mock resource after a restart.
var mockBatches = mockStore{prefix: rand.Text()}

type mockStore struct {
	sync.Mutex
	prefix  string
	next    int
	records []*mockRecord
}

type mockItem struct{ id, model string }

type mockRecord struct {
	owner                              [32]byte
	provider, id, input, output, token string
	created                            time.Time
	items                              []mockItem
	cancelled                          bool
}

func (s *mockStore) handle(r *http.Request, route providerRoute, provider string, owner [32]byte, model string, body providerObject) (*http.Response, error) {
	s.Lock()
	defer s.Unlock()
	var found *mockRecord
	resource := route.resource
	if route.operation == "create" && provider == "openai" {
		resource = field(body, "input_file_id")
	}
	rows := []providerObject{}
	for _, b := range s.records {
		if b.provider != provider || b.owner != owner {
			continue
		}
		if route.operation == "list" && !strings.HasPrefix(b.id, "file-") {
			rows = append(rows, b.summary())
		}
		if resource != "" && (b.id == resource || b.output == resource) {
			found = b
			break
		}
	}
	switch route.operation {
	case "list":
		if provider == "gemini" {
			return mockReply(200, providerObject{"operations": rows})
		}
		return mockReply(200, providerObject{"data": rows, "has_more": false})
	case "upload", "create":
		s.next++
		suffix := s.prefix + "_" + strconv.Itoa(s.next)
		b := &mockRecord{owner: owner, provider: provider, created: time.Now().UTC()}
		switch {
		case route.operation == "upload":
			b.id = "file-in-" + suffix
			b.items = mockUpload(r)
		case provider == "openai":
			if found == nil {
				return mockReply(404, nil)
			}
			b.id, b.input, b.output = "batch_"+suffix, found.id, "file-out-"+suffix
			b.token, b.items = field(object(body["metadata"]), "curlydots_submission"), found.items
		case provider == "anthropic":
			b.id = "msgbatch_" + suffix
			for _, request := range items(body["requests"]) {
				m := object(request)
				b.items = append(b.items, mockItem{field(m, "custom_id"), field(object(m["params"]), "model")})
			}
		case provider == "gemini":
			batch := object(body["batch"])
			b.id, b.token = "batches/"+suffix, field(batch, "display_name")
			for _, request := range items(object(object(batch["input_config"])["requests"])["requests"]) {
				b.items = append(b.items, mockItem{field(object(object(request)["metadata"]), "key"), model})
			}
		}
		if len(b.items) == 0 || len(b.items) > 1000 {
			return mockReply(400, nil)
		}
		s.records = append([]*mockRecord{b}, s.records[:min(63, len(s.records))]...)
		if provider == "gemini" {
			return mockReply(200, providerObject{"name": b.id})
		}
		return mockReply(200, providerObject{"id": b.id})
	}
	if found == nil {
		return mockReply(404, nil)
	}
	switch route.operation {
	case "remove":
		if route.resource == found.output {
			found.output = ""
			found.items = nil
		} else {
			s.records = slices.DeleteFunc(s.records, func(b *mockRecord) bool { return b == found })
		}
		return mockReply(200, providerObject{})
	case "cancel":
		found.cancelled = true
		return mockReply(200, providerObject{})
	case "inspect":
		m := found.summary()
		if provider == "gemini" {
			m["response"] = providerObject{"inlinedResponses": providerObject{"inlinedResponses": found.results()}}
		}
		return mockReply(200, m)
	case "download", "results":
		if route.operation == "download" && found.output != route.resource {
			return mockReply(404, nil)
		}
		var out bytes.Buffer
		enc := json.NewEncoder(&out)
		for _, line := range found.results() {
			enc.Encode(line)
		}
		return mockReply(200, out.Bytes())
	}
	return mockReply(404, nil)
}

func mockUpload(r *http.Request) []mockItem {
	reader, err := r.Clone(r.Context()).MultipartReader()
	if err != nil {
		return nil
	}
	for {
		part, err := reader.NextPart()
		if err != nil {
			return nil
		}
		if part.FormName() != "file" {
			continue
		}
		dec := json.NewDecoder(part)
		var entries []mockItem
		for dec.More() {
			var line providerObject
			if dec.Decode(&line) != nil || len(entries) >= 1000 {
				return nil
			}
			entries = append(entries, mockItem{field(line, "custom_id"), field(object(line["body"]), "model")})
		}
		return entries
	}
}

func (b *mockRecord) summary() providerObject {
	switch b.provider {
	case "openai":
		m := providerObject{"id": b.id, "input_file_id": b.input, "created_at": b.created.Unix(), "status": "completed", "metadata": providerObject{"curlydots_submission": b.token}}
		if b.cancelled {
			m["status"] = "cancelled"
		} else if b.output != "" {
			m["output_file_id"] = b.output
		}
		return m
	case "anthropic":
		kind := "succeeded"
		if b.cancelled {
			kind = "canceled"
		}
		return providerObject{"id": b.id, "created_at": b.created.Format(time.RFC3339), "processing_status": "ended", "request_counts": providerObject{kind: len(b.items)}, "results_url": "https://api.anthropic.com/v1/messages/batches/" + b.id + "/results"}
	default:
		state := "BATCH_STATE_SUCCEEDED"
		if b.cancelled {
			state = "BATCH_STATE_CANCELLED"
		}
		return providerObject{"name": b.id, "done": true, "metadata": providerObject{"displayName": b.token, "state": state}}
	}
}

func (b *mockRecord) results() []providerObject {
	rows := make([]providerObject, 0, len(b.items))
	for i, item := range b.items {
		answer := mockTranslation(b.provider, item.model, strings.TrimPrefix(b.id, "batches/")+"_"+strconv.Itoa(i))
		switch b.provider {
		case "openai":
			if !b.cancelled {
				rows = append(rows, providerObject{"custom_id": item.id, "response": providerObject{"status_code": 200, "body": answer}, "error": nil})
			}
		case "anthropic":
			result := providerObject{"type": "succeeded", "message": answer}
			if b.cancelled {
				result = providerObject{"type": "canceled"}
			}
			rows = append(rows, providerObject{"custom_id": item.id, "result": result})
		case "gemini":
			row := providerObject{"metadata": providerObject{"key": item.id}}
			if b.cancelled {
				row["error"] = providerObject{"code": 1}
			} else {
				row["response"] = answer
			}
			rows = append(rows, row)
		}
	}
	return rows
}
