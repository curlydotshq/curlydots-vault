package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"regexp"
	"strings"
)

var providerName = regexp.MustCompile(`^[\w-][\w.-]{0,127}$`)
var fileName = regexp.MustCompile(`^file-[\w-]{1,128}$`)

func only(m providerObject, keys string) bool {
	for k := range m {
		if strings.Contains(k, " ") || !strings.Contains(" "+keys+" ", " "+k+" ") {
			return false
		}
	}
	return m != nil
}

// Only inline text is needed. In particular, reject previous responses, file
// references, MCP servers, provider tools and cached content, including in batches.
func generation(provider string, m providerObject) bool {
	var messages []any
	partKey, partType := "content", "text"
	if provider != "gemini" && !providerName.MatchString(field(m, "model")) {
		return false
	}
	switch provider {
	case "openai":
		format := field(object(object(m["text"])["format"]), "type")
		if !only(m, "model input max_output_tokens temperature top_p tools parallel_tool_calls reasoning text store") || len(items(m["tools"])) != 0 || (format != "json_schema" && format != "json_object") {
			return false
		}
		delete(m, "tools")
		messages = items(m["input"])
		partType = "input_text"
	case "anthropic":
		if !only(m, "model messages max_tokens thinking temperature top_p output_config") || field(object(object(m["output_config"])["format"]), "type") != "json_schema" {
			return false
		}
		messages = items(m["messages"])
	case "gemini":
		if !only(m, "contents generationConfig") || field(object(m["generationConfig"]), "response_mime_type") != "application/json" {
			return false
		}
		messages = items(m["contents"])
		partKey = "parts"
		partType = ""
	}
	hasUser := false
	for _, message := range messages {
		msg := object(message)
		if provider == "openai" && only(msg, "role content") && msg["role"] == "system" && field(msg, "content") != "" {
			continue
		}
		if !only(msg, "role "+partKey) || field(msg, "role") != "user" {
			return false
		}
		hasUser = true
		parts := items(msg[partKey])
		if len(parts) == 0 {
			return false
		}
		for _, raw := range parts {
			part := object(raw)
			if !only(part, "type text") || field(part, "type") != partType || field(part, "text") == "" {
				return false
			}
		}
	}
	return hasUser
}

// Decisions payloads only carry inline text and bounded predicate/noul questions.
func decision(provider string, m providerObject) bool {
	if !providerName.MatchString(field(m, "model")) {
		return false
	}
	switch provider {
	case "openai":
		if !only(m, "model input questions") || field(m, "input") == "" {
			return false
		}
		questions := items(m["questions"])
		if len(questions) == 0 || len(questions) > 400 {
			return false
		}
		for _, raw := range questions {
			q := object(raw)
			if !only(q, "type name instructions") || field(q, "type") != "predicate" || !providerName.MatchString(field(q, "name")) || field(q, "instructions") == "" {
				return false
			}
		}
		return true
	case "gemini":
		if !only(m, "model input questions") {
			return false
		}
		inputs := items(m["input"])
		if len(inputs) == 0 {
			return false
		}
		for _, raw := range inputs {
			part := object(raw)
			if !only(part, "type text") || field(part, "type") != "text" || field(part, "text") == "" {
				return false
			}
		}
		questions := object(m["questions"])
		if len(questions) == 0 || len(questions) > 1000 {
			return false
		}
		for name, raw := range questions {
			q := object(raw)
			if !providerName.MatchString(name) || !only(q, "type instructions") || field(q, "type") != "noul" || field(q, "instructions") == "" {
				return false
			}
		}
		return true
	}
	return false
}

func providerPayload(provider, operation, media string, body []byte) ([]byte, string, string, bool) {
	if operation == "upload" {
		data, contentType := batchUpload(media, body)
		return data, contentType, "", data != nil
	}
	if operation != "generate" && operation != "create" && operation != "decide" {
		trimmed := string(bytes.TrimSpace(body))
		return nil, "", "", trimmed == "" || (operation == "cancel" || operation == "remove") && (trimmed == "[]" || trimmed == "{}")
	}
	var m providerObject
	if json.Unmarshal(body, &m) != nil || m == nil {
		return nil, "", "", false
	}
	if operation == "generate" {
		ok := generation(provider, m)
		return encodeProvider(m), "application/json", "", ok
	}
	if operation == "decide" {
		ok := decision(provider, m)
		return encodeProvider(m), "application/json", "", ok
	}
	pending := ""
	switch provider {
	case "openai":
		meta := object(m["metadata"])
		if !only(m, "input_file_id endpoint completion_window metadata") || !only(meta, "curlydots_submission") || !providerName.MatchString(field(meta, "curlydots_submission")) || !fileName.MatchString(field(m, "input_file_id")) || m["endpoint"] != "/v1/responses" || m["completion_window"] != "24h" {
			return nil, "", "", false
		}
		pending = field(m, "input_file_id")
	case "anthropic":
		requests := items(m["requests"])
		if !only(m, "requests") || len(requests) == 0 || len(requests) > 1000 {
			return nil, "", "", false
		}
		for _, raw := range requests {
			req := object(raw)
			if !only(req, "custom_id params") || !providerName.MatchString(field(req, "custom_id")) || !generation(provider, object(req["params"])) {
				return nil, "", "", false
			}
		}
		pending = anthropicFingerprint(requests)
	case "gemini":
		batch := object(m["batch"])
		config := object(batch["input_config"])
		inline := object(config["requests"])
		requests := items(inline["requests"])
		name := field(batch, "display_name")
		if !only(m, "batch") || !only(batch, "display_name input_config") || !only(config, "requests") || !only(inline, "requests") || !providerName.MatchString(name) || !strings.HasPrefix(name, "curlydots-translations-") || len(requests) == 0 || len(requests) > 1000 {
			return nil, "", "", false
		}
		for _, raw := range requests {
			req := object(raw)
			meta := object(req["metadata"])
			if !only(req, "request metadata") || !only(meta, "key") || !providerName.MatchString(field(meta, "key")) || !generation(provider, object(req["request"])) {
				return nil, "", "", false
			}
		}
		// Caller-supplied display names alone cannot prove ownership.
		pending = name + "." + rand.Text()
		batch["display_name"] = pending
	}
	return encodeProvider(m), "application/json", pending, true
}

// Parse and reconstruct both multipart and JSONL to avoid parser disagreement
// over duplicate fields, extra parts or a second endpoint hidden in a line.
func batchUpload(media string, body []byte) ([]byte, string) {
	typ, params, err := mime.ParseMediaType(media)
	if err != nil || typ != "multipart/form-data" || params["boundary"] == "" {
		return nil, ""
	}
	reader := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	var lines bytes.Buffer
	purpose := false
	for i := 0; i < 2; i++ {
		part, err := reader.NextPart()
		if err != nil {
			return nil, ""
		}
		data, err := io.ReadAll(part)
		if err != nil {
			return nil, ""
		}
		if part.FormName() == "purpose" && string(data) == "batch" {
			purpose = true
			continue
		}
		if part.FormName() != "file" {
			return nil, ""
		}
		count := 0
		for line := range bytes.Lines(data) {
			count++
			var m providerObject
			if count > 1000 || json.Unmarshal(line, &m) != nil || !only(m, "custom_id method url body") || m["method"] != "POST" || m["url"] != "/v1/responses" || !providerName.MatchString(field(m, "custom_id")) || !generation("openai", object(m["body"])) {
				return nil, ""
			}
			lines.Write(encodeProvider(m))
			lines.WriteByte('\n')
		}
	}
	if _, err := reader.NextPart(); err != io.EOF || !purpose || lines.Len() == 0 {
		return nil, ""
	}
	var out bytes.Buffer
	writer := multipart.NewWriter(&out)
	writer.WriteField("purpose", "batch")
	part, _ := writer.CreateFormFile("file", "translations.jsonl")
	lines.WriteTo(part)
	writer.Close()
	return out.Bytes(), writer.FormDataContentType()
}
