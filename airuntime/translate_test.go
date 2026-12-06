package airuntime

import (
	"encoding/json"
	"testing"
)

func testDeployments() []Deployment {
	return []Deployment{
		{Alias: "mw-auto", Provider: "openai", Model: "gpt-4o-mini"},
		{Alias: "mw-auto", Provider: "groq", Model: "llama-3.1-8b-instant"},
	}
}

func TestBuildChatRequestTranslatesMessages(t *testing.T) {
	body := []byte(`{
		"model": "mw-auto",
		"messages": [
			{"role": "system", "content": "be terse"},
			{"role": "user", "content": [{"type": "text", "text": "hello"}]}
		],
		"temperature": 0.2,
		"max_tokens": 64,
		"response_format": {"type": "json_object"}
	}`)

	request, berr := buildChatRequest(body, testDeployments())
	if berr != nil {
		t.Fatalf("buildChatRequest: %v", berr.GetErrorString())
	}
	if request.Provider != "openai" || request.Model != "gpt-4o-mini" {
		t.Fatalf("unexpected primary deployment: %s/%s", request.Provider, request.Model)
	}
	if len(request.Input) != 2 {
		t.Fatalf("messages = %d, want 2", len(request.Input))
	}
	if request.Input[0].Role != "system" {
		t.Fatalf("first role = %q", request.Input[0].Role)
	}
	if request.Params == nil || request.Params.Temperature == nil || *request.Params.Temperature != 0.2 {
		t.Fatal("temperature must survive translation")
	}
	if request.Params.ResponseFormat == nil {
		t.Fatal("response_format must survive translation")
	}

	// The second deployment becomes a fallback, which is what makes an alias
	// real failover instead of a label.
	if len(request.Fallbacks) != 1 {
		t.Fatalf("fallbacks = %d, want 1", len(request.Fallbacks))
	}
	if request.Fallbacks[0].Provider != "groq" {
		t.Fatalf("fallback provider = %q", request.Fallbacks[0].Provider)
	}
}

func TestBuildChatRequestKeepsUnknownParameters(t *testing.T) {
	body := []byte(`{
		"model": "mw-auto",
		"messages": [{"role": "user", "content": "hi"}],
		"mw_trace": "abc",
		"provider_specific": {"mode": "fast"}
	}`)

	request, berr := buildChatRequest(body, testDeployments())
	if berr != nil {
		t.Fatalf("buildChatRequest: %v", berr.GetErrorString())
	}
	if request.Params == nil || request.Params.ExtraParams == nil {
		t.Fatal("unknown parameters must be preserved for the provider")
	}
	if request.Params.ExtraParams["mw_trace"] != "abc" {
		t.Fatalf("extra params = %v", request.Params.ExtraParams)
	}
}

func TestBuildChatRequestDoesNotDuplicateKnownParameters(t *testing.T) {
	body := []byte(`{
		"model": "mw-auto",
		"messages": [{"role": "user", "content": "hi"}],
		"temperature": 0.5
	}`)

	request, berr := buildChatRequest(body, testDeployments())
	if berr != nil {
		t.Fatalf("buildChatRequest: %v", berr.GetErrorString())
	}
	if request.Params.ExtraParams != nil {
		if _, dup := request.Params.ExtraParams["temperature"]; dup {
			t.Fatal("temperature must not also be echoed into ExtraParams")
		}
	}
}

func TestBuildChatRequestRejectsMessageWithoutRole(t *testing.T) {
	body := []byte(`{"model":"mw-auto","messages":[{"content":"hi"}]}`)
	if _, berr := buildChatRequest(body, testDeployments()); berr == nil {
		t.Fatal("expected an error for a message without a role")
	}
}

func TestBuildChatRequestRejectsInvalidJSON(t *testing.T) {
	if _, berr := buildChatRequest([]byte(`{`), testDeployments()); berr == nil {
		t.Fatal("expected an error for invalid JSON")
	}
}

func TestBuildEmbeddingRequestAcceptsStringAndArray(t *testing.T) {
	for name, input := range map[string]string{
		"string": `"hello"`,
		"array":  `["a","b"]`,
	} {
		body := []byte(`{"model":"mw-auto","input":` + input + `}`)
		request, berr := buildEmbeddingRequest(body, testDeployments())
		if berr != nil {
			t.Fatalf("%s: buildEmbeddingRequest: %v", name, berr.GetErrorString())
		}
		if len(request.Input) == 0 {
			t.Fatalf("%s: no embedding input built", name)
		}
		for i, item := range request.Input {
			if len(item.Content) != 1 || item.Content[0].Text == nil {
				t.Fatalf("%s: input[%d] is not a single text part: %+v", name, i, item.Content)
			}
		}
	}
}

func TestBuildEmbeddingRequestRejectsTokenArray(t *testing.T) {
	body := []byte(`{"model":"mw-auto","input":[[1,2,3]]}`)
	if _, berr := buildEmbeddingRequest(body, testDeployments()); berr == nil {
		t.Fatal("expected an error for token-array input")
	}
}

// The wire body must stay untouched: Bifrost's extra params are forwarded
// verbatim, so a re-encode that reorders keys would change provider caching.
func TestBuildChatRequestDoesNotMutateBody(t *testing.T) {
	body := []byte(`{"model":"mw-auto","messages":[{"role":"user","content":"hi"}],"z_last":1}`)
	original := string(body)
	if _, berr := buildChatRequest(body, testDeployments()); berr != nil {
		t.Fatalf("buildChatRequest: %v", berr.GetErrorString())
	}
	if string(body) != original {
		t.Fatal("buildChatRequest must not mutate the caller's body")
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(body, &probe); err != nil {
		t.Fatalf("body is no longer valid JSON: %v", err)
	}
}
