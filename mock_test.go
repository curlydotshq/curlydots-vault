package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMockRejectsMisplacedCredentials(t *testing.T) {
	for _, tc := range []struct{ url, header string }{
		{"https://api.openai.com/v1/models", "Authorization"}, // Missing Bearer scheme.
		{"https://api.anthropic.com/v1/models", "x-api-key"},  // Missing version.
		{"https://generativelanguage.googleapis.com/v1beta/models", "x-api-key"},
	} {
		r := httptest.NewRequest("GET", tc.url, nil)
		r.Header.Set(tc.header, "vault-test-demo")
		res, err := (mockProvider{}).RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 401 {
			t.Errorf("%s: got %d, want 401", tc.url, res.StatusCode)
		}
	}
}

func TestMockProviders(t *testing.T) {
	for _, tc := range []struct{ provider, path, body, usage string }{
		{"openai", "/v1/responses", openAITestBody, `"output_tokens":16`},
		{"anthropic", "/v1/messages", anthropicTestBody, `"output_tokens":8`},
		{"gemini", "/v1beta/models/gemini-3.5-flash-lite:generateContent", geminiTestBody, `"candidatesTokenCount":8`},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			p := providers{client: &http.Client{Transport: mockProvider{}}, db: sql.OpenDB(resourceMemory{})}
			defer p.db.Close()
			key := "vault-test-" + tc.provider
			for token, want := range map[string]int{key: 200, "invalid": 401, "vault-test-forbidden-demo": 403} {
				if got := p.verify(t.Context(), tc.provider, token); got != want {
					t.Fatalf("verify returned %d, want %d", got, want)
				}
			}
			call := func(method, path, body string, media ...string) string {
				t.Helper()
				r := httptest.NewRequest(method, path, strings.NewReader(body))
				r.Header.Set("Content-Type", "application/json")
				if len(media) > 0 {
					r.Header.Set("Content-Type", media[0])
				}
				w := httptest.NewRecorder()
				p.serve(w, r, "team", tc.provider, key)
				if w.Code != 200 || strings.Contains(w.Body.String(), key) {
					t.Fatalf("%s %s: status %d or leaked key", method, path, w.Code)
				}
				return w.Body.String()
			}
			getField := func(data, name string) string {
				t.Helper()
				var m providerObject
				if json.Unmarshal([]byte(data), &m) != nil || field(m, name) == "" {
					t.Fatalf("missing %s: %s", name, data)
				}
				return field(m, name)
			}
			const translation = `{\"translated_value\":\"Bonjour\"}`
			if got := call("POST", tc.path, tc.body); !strings.Contains(got, translation) || !strings.Contains(got, tc.usage) {
				t.Fatal(got)
			}
			ids := []string{"line-A-41", "custom_927"}
			for _, cancel := range []bool{false, true} {
				var reqs []string
				for _, id := range ids {
					switch tc.provider {
					case "openai":
						reqs = append(reqs, fmt.Sprintf(`{"custom_id":%q,"method":"POST","url":"/v1/responses","body":%s}`, id, tc.body))
					case "anthropic":
						reqs = append(reqs, fmt.Sprintf(`{"custom_id":%q,"params":%s}`, id, tc.body))
					case "gemini":
						reqs = append(reqs, fmt.Sprintf(`{"metadata":{"key":%q},"request":%s}`, id, tc.body))
					}
				}
				var list, create, body, input string
				idField, cancelSuffix := "id", "/cancel"
				switch tc.provider {
				case "openai":
					var buf bytes.Buffer
					writer := multipart.NewWriter(&buf)
					part, _ := writer.CreateFormFile("file", "translations.jsonl")
					fmt.Fprint(part, strings.Join(reqs, "\n"))
					writer.WriteField("purpose", "batch")
					writer.Close()
					input = getField(call("POST", "/v1/files", buf.String(), writer.FormDataContentType()), "id")
					list, create = "/v1/batches", "/v1/batches"
					body = fmt.Sprintf(`{"input_file_id":%q,"endpoint":"/v1/responses","completion_window":"24h","metadata":{"curlydots_submission":"token"}}`, input)
				case "anthropic":
					list, create = "/v1/messages/batches", "/v1/messages/batches"
					body = `{"requests":[` + strings.Join(reqs, ",") + `]}`
				case "gemini":
					idField, cancelSuffix = "name", ":cancel"
					list, create = "/v1beta/batches", "/v1beta/models/gemini-3.5-flash-lite:batchGenerateContent"
					body = `{"batch":{"display_name":"curlydots-translations-token","input_config":{"requests":{"requests":[` + strings.Join(reqs, ",") + `]}}}}`
				}
				id := getField(call("POST", create, body), idField)
				path := list + "/" + strings.TrimPrefix(id, "batches/")
				if got := call("GET", list, ""); !strings.Contains(got, id) {
					t.Fatal(got)
				}
				if cancel {
					call("POST", path+cancelSuffix, "{}")
				}
				result := call("GET", path, "")
				switch tc.provider {
				case "openai":
					call("DELETE", "/v1/files/"+input, "")
					if cancel {
						if getField(result, "status") != "cancelled" || strings.Contains(result, "output_file_id") {
							t.Fatal(result)
						}
						continue
					}
					output := "/v1/files/" + getField(result, "output_file_id")
					result = call("GET", output+"/content", "")
					call("DELETE", output, "")
				case "anthropic":
					result = call("GET", getField(result, "results_url"), "")
					call("DELETE", path, "")
				case "gemini":
					call("DELETE", path, "")
				}
				for _, id := range ids {
					if strings.Count(result, id) != 1 {
						t.Fatal(result)
					}
				}
				if cancel {
					if strings.Contains(result, translation) || !strings.Contains(strings.ToLower(result), "cancel") {
						t.Fatal(result)
					}
				} else if strings.Count(result, translation) != 2 || strings.Count(result, tc.usage) != 2 {
					t.Fatal(result)
				}
			}
		})
	}
}
