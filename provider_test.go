package main

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const (
	providerTestKey   = "synthetic-provider-secret"
	openAITestBody    = `{"model":"gpt-6.1-terra","tools":[],"input":[{"role":"user","content":[{"type":"input_text","text":"translate"}]}],"text":{"format":{"type":"json_schema"}}}`
	anthropicTestBody = `{"model":"claude-sonnet-5-5","messages":[{"role":"user","content":[{"type":"text","text":"translate"}]}],"max_tokens":256,"output_config":{"format":{"type":"json_schema"}}}`
	geminiTestBody    = `{"contents":[{"role":"user","parts":[{"text":"translate"}]}],"generationConfig":{"response_mime_type":"application/json"}}`
)

type testProviderTransport func(*http.Request) (*http.Response, error)

func (f testProviderTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func providerReply(status int, body string) (*http.Response, error) {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{"Location": {"https://example.invalid/redirect"}, "X-Secret": {providerTestKey}}}, nil
}

func providerCall(t *testing.T, p providers, cred, provider, method, path, media, body string, status int) string {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", media)
	r.Header.Set("X-Vault-Team", "secret-team")
	r.Header.Set("Authorization", "Bearer caller")
	w := httptest.NewRecorder()
	p.serve(w, r, cred, provider, providerTestKey)
	if w.Code != status || w.Header().Get("Location") != "" || w.Header().Get("X-Secret") != "" || strings.Contains(w.Body.String(), providerTestKey) || status >= 400 && w.Body.Len() != 0 {
		t.Fatalf("%s %s: got %d (%d bytes), want %d with no leaks", method, path, w.Code, w.Body.Len(), status)
	}
	return w.Body.String()
}

func TestProviderOriginsAndVerification(t *testing.T) {
	for _, tc := range []struct{ provider, host, path, models, auth, value, body string }{
		{"openai", "api.openai.com", "/v1/responses", "/v1/models", "Authorization", "Bearer " + providerTestKey, openAITestBody},
		{"gemini", "generativelanguage.googleapis.com", "/v1beta/models/gemini-3.5-flash-lite:generateContent", "/v1beta/models", "X-Goog-Api-Key", providerTestKey, geminiTestBody},
		{"anthropic", "api.anthropic.com", "/v1/messages", "/v1/models", "X-Api-Key", providerTestKey, anthropicTestBody},
	} {
		status := 200
		calls := 0
		p := providers{client: &http.Client{Transport: testProviderTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Scheme != "https" || r.URL.Host != tc.host || r.URL.RawQuery != "" || r.Header.Get(tc.auth) != tc.value || r.Header.Get("X-Vault-Team") != "" || strings.Contains(r.Header.Get("Authorization"), "caller") || (r.Method == "POST" && r.URL.Path != tc.path) || (r.Method == "GET" && r.URL.Path != tc.models) {
				t.Fatal("incorrect outbound destination or credentials")
			}
			if status == 0 {
				return nil, errors.New(providerTestKey)
			}
			if status != 200 {
				return providerReply(status, providerTestKey)
			}
			return providerReply(200, `{"ok":true}`)
		})}}
		providerCall(t, p, "cred", tc.provider, "POST", tc.path, "application/json", tc.body, 200)
		for code, want := range map[int]int{200: 200, 400: 503, 401: 401, 403: 403, 429: 503, 500: 503, 307: 503, 0: 503} {
			status = code
			if tc.provider == "gemini" && code == 400 {
				want = 401
			}
			if got := p.verify(t.Context(), tc.provider, providerTestKey); got != want {
				t.Fatalf("verify returned %d, wanted %d", got, want)
			}
			if code != 200 {
				expected := code
				if code == 307 || code == 0 {
					expected = 502
				}
				providerCall(t, p, "cred", tc.provider, "POST", tc.path, "application/json", tc.body, expected)
			}
		}
		if calls != 16 {
			t.Fatalf("unexpected retry/redirect: %d", calls)
		}
	}
}

func TestProviderRejectsUnusableSuccess(t *testing.T) {
	for _, body := range []string{`{"error":{"message":"private"}}`, `{"x":"synthetic-provider-\u0073ecret"}`, `{"x":"` + strings.Repeat("x", providerOutputLimit) + `"}`} {
		p := providers{client: &http.Client{Transport: testProviderTransport(func(*http.Request) (*http.Response, error) { return providerReply(200, body) })}}
		providerCall(t, p, "cred", "openai", "POST", "/v1/responses", "application/json", openAITestBody, 502)
	}
}

func TestProviderRejectsUnexpectedOperations(t *testing.T) {
	p := providers{client: &http.Client{Transport: testProviderTransport(func(*http.Request) (*http.Response, error) { t.Fatal("unexpected upstream call"); return nil, nil })}}
	for _, tc := range []struct {
		method, path, body string
		status             int
	}{
		{"GET", "/v1/files", "", 403}, {"GET", "/v1/models?limit=5", "", 403}, {"GET", "/v1/models/gpt-6-luna", "", 403}, {"POST", "/v1/models", "{}", 403}, {"GET", "/v1/models", "x", 400}, {"POST", "/v1/messages", anthropicTestBody, 403},
		{"POST", "/v1/responses?key=bad", openAITestBody, 403}, {"POST", "/v1/%72esponses", openAITestBody, 403},
		{"GET", "/v1/batches?limit=100&limit=5", "", 400}, {"GET", "/v1/batches?url=x", "", 400}, {"GET", "/v1/batches", " ", 400},
		{"POST", "/v1/responses", strings.Replace(openAITestBody, `"tools":[]`, `"previous_response_id":"resp_other"`, 1), 400},
		{"POST", "/v1/responses", strings.Replace(openAITestBody, "input_text", "input_file", 1), 400},
		{"POST", "/v1/responses", strings.Repeat("x", providerInputLimit+1), 413},
	} {
		providerCall(t, p, "cred", "openai", tc.method, tc.path, "application/json", tc.body, tc.status)
	}
}

func TestProviderModelList(t *testing.T) {
	for _, tc := range []struct{ provider, path, reply, want string }{
		{"openai", "/v1/models", `{"data":[{"id":"gpt-6-luna","created":7,"owned_by":"org-private"}]}`, `{"data":[{"created":7,"id":"gpt-6-luna"}]}`},
		{"anthropic", "/v1/models?limit=1000", `{"data":[{"id":"claude-x","display_name":"X","max_tokens":9,"capabilities":{"batch":{"supported":true}},"line":"x"}],"last_id":"private"}`, `{"data":[{"capabilities":{"batch":{"supported":true}},"display_name":"X","id":"claude-x","max_tokens":9}]}`},
		{"gemini", "/v1beta/models?pageSize=1000", `{"models":[{"name":"models/gemini-x","displayName":"X","outputTokenLimit":9,"supportedGenerationMethods":["generateContent"],"description":"private"}]}`, `{"models":[{"displayName":"X","name":"models/gemini-x","outputTokenLimit":9,"supportedGenerationMethods":["generateContent"]}]}`},
	} {
		status, reply := 200, tc.reply
		p := providers{client: &http.Client{Transport: testProviderTransport(func(r *http.Request) (*http.Response, error) {
			if r.Method != "GET" || r.URL.Host != providerHosts[tc.provider] || r.URL.RequestURI() != tc.path {
				t.Fatalf("unexpected upstream request %s", r.URL)
			}
			return providerReply(status, reply)
		})}}
		if got := providerCall(t, p, "cred", tc.provider, "GET", tc.path, "", "", 200); got != tc.want {
			t.Fatalf("%s: got %s", tc.provider, got)
		}
		reply = `{"error":{"message":"private"}}`
		providerCall(t, p, "cred", tc.provider, "GET", tc.path, "", "", 502)
		status = 401
		providerCall(t, p, "cred", tc.provider, "GET", tc.path, "", "", 401)
	}
}

// Exercise the ownership decisions without connecting to a shared database.
type resourceMemory map[[3]any]bool
type resourceConn struct {
	driver.Conn
	rows resourceMemory
}
type resourceBool struct{ value, done bool }

func (m resourceMemory) Driver() driver.Driver { return nil }
func (m resourceMemory) Connect(context.Context) (driver.Conn, error) {
	return resourceConn{rows: m}, nil
}
func (resourceConn) Close() error { return nil }
func (c resourceConn) ExecContext(_ context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	k := [3]any{args[0].Value, args[1].Value, args[2].Value}
	c.rows[k] = strings.HasPrefix(q, "INSERT")
	return driver.RowsAffected(1), nil
}
func (c resourceConn) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	return &resourceBool{value: c.rows[[3]any{args[0].Value, args[1].Value, args[2].Value}]}, nil
}
func (*resourceBool) Columns() []string { return []string{"exists"} }
func (*resourceBool) Close() error      { return nil }
func (r *resourceBool) Next(dst []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dst[0] = r.value
	return nil
}

func TestProviderOpenAIOwnershipAndRecovery(t *testing.T) {
	db := sql.OpenDB(resourceMemory{})
	defer db.Close()
	reply := ""
	code := 200
	p := providers{db: db, client: &http.Client{Transport: testProviderTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/v1/batches" && r.Method == "GET" && r.URL.Query().Get("after") == "" {
			return providerReply(200, `{"data":[{"id":"batch_foreign","output_file_id":"file-other"}],"has_more":true}`)
		}
		return providerReply(code, reply)
	})}}
	call := func(cred, method, path, body string, status int) string {
		t.Helper()
		return providerCall(t, p, cred, "openai", method, "/v1/"+path, "application/json", body, status)
	}
	for _, endpoint := range []string{"/v1/files", "/v1/responses"} {
		var b bytes.Buffer
		writer := multipart.NewWriter(&b)
		part, _ := writer.CreateFormFile("file", "translations.jsonl")
		io.WriteString(part, `{"method":"POST","custom_id":"item-1","url":"`+endpoint+`","body":`+openAITestBody+`}`)
		writer.WriteField("purpose", "batch")
		writer.Close()
		reply = `{"id":"file-in"}`
		want := 400
		if endpoint == "/v1/responses" {
			want = 200
		}
		providerCall(t, p, "a", "openai", "POST", "/v1/files", writer.FormDataContentType(), b.String(), want)
	}
	create := `{"input_file_id":"file-in","endpoint":"/v1/responses","completion_window":"24h","metadata":{"curlydots_submission":"token"}}`
	call("b", "POST", "batches", create, 403)
	call("a", "GET", "files/file-in/content", "", 403)
	code = 500
	call("a", "POST", "batches", create, 500)
	code = 200
	reply = `{"data":[{"id":"batch_mine","input_file_id":"file-in","metadata":{"curlydots_submission":"token"},"output_file_id":"file-other"}]}`
	got := call("a", "GET", "batches?limit=100", "", 200)
	if !strings.Contains(got, "batch_mine") || strings.Contains(got, "file-") || strings.Contains(got, "foreign") {
		t.Fatal(got)
	}
	call("a", "GET", "files/file-other/content", "", 403)
	call("b", "POST", "batches/batch_mine/cancel", "[]", 403)
	call("a", "POST", "batches/batch_mine/cancel", "[]", 200)
	reply = `{"id":"batch_mine","status":"completed","input_file_id":"file-in","output_file_id":"file-out","error_file_id":"file-err"}`
	call("a", "GET", "batches/batch_mine", "", 200)
	reply = `{"custom_id":"item-1","error":{"message":"private"}}`
	if strings.Contains(call("a", "GET", "files/file-err/content", "", 200), "private") {
		t.Fatal("leaked embedded error")
	}
	call("b", "GET", "files/file-out/content", "", 403)
	call("a", "GET", "files/file-out/content", "", 200)
	for _, file := range []string{"file-in", "file-out", "file-err"} {
		call("b", "DELETE", "files/"+file, "", 403)
		call("a", "DELETE", "files/"+file, "", 200)
		call("a", "DELETE", "files/"+file, "", 403)
	}
}

func TestProviderInlineBatches(t *testing.T) {
	db := sql.OpenDB(resourceMemory{})
	defer db.Close()
	reply := ""
	name := ""
	p := providers{db: db, client: &http.Client{Transport: testProviderTransport(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, ":batchGenerateContent") {
			var payload providerObject
			json.NewDecoder(r.Body).Decode(&payload)
			name = field(object(payload["batch"]), "display_name")
		}
		return providerReply(200, reply)
	})}}
	call := func(cred, provider, method, path, body string, want int) string {
		t.Helper()
		return providerCall(t, p, cred, provider, method, path, "application/json", body, want)
	}
	const anth = "/v1/messages/batches"
	reply = `{"id":"msgbatch_owned"}`
	call("a", "anthropic", "POST", anth, `{"requests":[{"custom_id":"item-1","params":`+anthropicTestBody+`}]}`, 200)
	reply = `{"data":[{"id":"msgbatch_owned"},{"id":"msgbatch_foreign","created_at":"2026-01-01T00:00:00Z","request_counts":{"succeeded":1}}]}`
	if strings.Contains(call("a", "anthropic", "GET", anth, "", 200), "foreign") {
		t.Fatal("foreign record exposed")
	}
	call("a", "anthropic", "GET", anth+"/msgbatch_foreign/results", "", 403)
	reply = `{"id":"msgbatch_owned","processing_status":"ended","results_url":"https://example.invalid/foreign"}`
	if strings.Contains(call("a", "anthropic", "GET", anth+"/msgbatch_owned", "", 200), "foreign") {
		t.Fatal("results url exposed")
	}
	call("a", "anthropic", "GET", anth+"/msgbatch_owned/results", "", 200)
	call("a", "anthropic", "DELETE", anth+"/msgbatch_owned", "", 200)
	call("a", "anthropic", "GET", anth+"/msgbatch_owned/results", "", 403)
	reply = `{"name":"batches/owned"}`
	call("b", "gemini", "POST", "/v1beta/models/gemini-3.5-flash-lite:batchGenerateContent", `{"batch":{"display_name":"curlydots-translations-token","input_config":{"requests":{"requests":[{"request":`+geminiTestBody+`,"metadata":{"key":"item-1"}}]}}}}`, 200)
	reply = `{"operations":[{"name":"batches/owned","metadata":{"displayName":"` + name + `"}},{"name":"batches/foreign"}]}`
	got := call("b", "gemini", "GET", "/v1beta/batches?pageSize=100", "", 200)
	if !strings.Contains(got, `"curlydots-translations-token"`) || strings.Contains(got, "foreign") {
		t.Fatal(got)
	}
	call("a", "gemini", "POST", "/v1beta/batches/owned:cancel", "{}", 403)
	call("b", "gemini", "POST", "/v1beta/batches/owned:cancel", "{}", 200)
	call("b", "gemini", "DELETE", "/v1beta/batches/owned", "", 200)
	call("b", "gemini", "GET", "/v1beta/batches/owned", "", 403)
}
