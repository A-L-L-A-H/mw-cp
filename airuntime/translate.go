package airuntime

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/maximhq/bifrost/core/schemas"
)

// The runtime accepts the OpenAI wire format because that is what every client
// and SDK already speaks. Bifrost's own request types are close but not
// identical, so this file is the single translation point.
//
// The translation is deliberately mechanical: it moves values between two
// shapes and never rewrites a prompt, drops a parameter it does not recognise,
// or invents a default. Anything the typed fields do not cover is carried in
// ExtraParams, which Bifrost forwards verbatim to the provider.

// buildChatRequest translates an OpenAI chat body into a Bifrost chat request.
//
// deployments is the resolution of the requested alias, in priority order. The
// first deployment is attempted; the rest become Bifrost fallbacks, which is how
// an alias becomes real failover rather than a static label.
func buildChatRequest(body []byte, deployments []Deployment) (*schemas.BifrostChatRequest, *schemas.BifrostError) {
	// Guard rather than index: an empty resolution means every provider for
	// this name is unconfigured, which the caller reports as a 503.
	if len(deployments) == 0 {
		return nil, badRequest("no configured provider can serve this model")
	}

	var wire struct {
		Messages []json.RawMessage `json:"messages"`
		Stream   bool              `json:"stream"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		return nil, badRequest("request body must be JSON")
	}

	messages := make([]schemas.ChatMessage, 0, len(wire.Messages))
	for i, raw := range wire.Messages {
		message, err := decodeChatMessage(raw)
		if err != nil {
			return nil, badRequest(fmt.Sprintf("messages[%d]: %v", i, err))
		}
		messages = append(messages, message)
	}

	// The typed parameters are decoded from the same body so that a client's
	// temperature, tools, or response_format survive the hop unchanged.
	params, err := decodeChatParams(body)
	if err != nil {
		return nil, badRequest(err.Error())
	}

	first := deployments[0]
	return &schemas.BifrostChatRequest{
		Provider:  schemas.ModelProvider(first.Provider),
		Model:     first.Model,
		Input:     messages,
		Params:    params,
		Fallbacks: fallbacksFor(deployments[1:]),
	}, nil
}

// fallbacksFor converts remaining deployments into Bifrost fallbacks.
func fallbacksFor(rest []Deployment) []schemas.Fallback {
	if len(rest) == 0 {
		return nil
	}
	out := make([]schemas.Fallback, 0, len(rest))
	for _, deployment := range rest {
		out = append(out, schemas.Fallback{
			Provider: schemas.ModelProvider(deployment.Provider),
			Model:    deployment.Model,
		})
	}
	return out
}

// decodeChatMessage converts one OpenAI message.
//
// Content is decoded through Bifrost's own content type so a string, a parts
// array, or a tool-result array all land in the shape the provider layer
// expects. The embedded assistant/tool fields are only populated when the wire
// message actually carries them.
func decodeChatMessage(raw json.RawMessage) (schemas.ChatMessage, error) {
	var envelope struct {
		Role       string          `json:"role"`
		Content    json.RawMessage `json:"content"`
		Name       *string         `json:"name"`
		ToolCalls  json.RawMessage `json:"tool_calls"`
		ToolCallID *string         `json:"tool_call_id"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return schemas.ChatMessage{}, fmt.Errorf("invalid message: %w", err)
	}
	if envelope.Role == "" {
		return schemas.ChatMessage{}, fmt.Errorf("role is required")
	}

	message := schemas.ChatMessage{
		Role: schemas.ChatMessageRole(envelope.Role),
		Name: envelope.Name,
	}

	if len(envelope.Content) > 0 && string(envelope.Content) != "null" {
		var content schemas.ChatMessageContent
		if err := json.Unmarshal(envelope.Content, &content); err != nil {
			return schemas.ChatMessage{}, fmt.Errorf("invalid content: %w", err)
		}
		message.Content = &content
	}

	// Re-decode the whole message into the assistant/tool extensions so tool
	// calls and tool call IDs keep their provider-specific detail.
	if len(envelope.ToolCalls) > 0 && string(envelope.ToolCalls) != "null" {
		var assistant schemas.ChatAssistantMessage
		if err := json.Unmarshal(raw, &assistant); err == nil {
			message.ChatAssistantMessage = &assistant
		}
	}
	if envelope.ToolCallID != nil {
		var tool schemas.ChatToolMessage
		if err := json.Unmarshal(raw, &tool); err == nil {
			message.ChatToolMessage = &tool
		}
	}

	return message, nil
}

// decodeChatParams lifts the OpenAI parameters into Bifrost's typed params.
//
// Unknown keys are preserved in ExtraParams rather than dropped: a provider
// extension a client relies on (reasoning_effort, provider-specific knobs)
// must reach the provider even though the neutral type does not name it.
func decodeChatParams(body []byte) (*schemas.ChatParameters, error) {
	var params schemas.ChatParameters
	if err := json.Unmarshal(body, &params); err != nil {
		return nil, fmt.Errorf("invalid chat parameters: %w", err)
	}

	var everything map[string]json.RawMessage
	if err := json.Unmarshal(body, &everything); err != nil {
		return nil, fmt.Errorf("invalid chat parameters: %w", err)
	}
	// Fields the runtime owns, or that Bifrost already decoded into typed
	// params, must not be echoed back as extra parameters.
	for _, key := range []string{"model", "messages", "stream", "provider", "fallbacks"} {
		delete(everything, key)
	}
	known := knownChatParamKeys()
	extra := map[string]any{}
	for key, value := range everything {
		if known[key] {
			continue
		}
		var decoded any
		if err := json.Unmarshal(value, &decoded); err != nil {
			continue
		}
		extra[key] = decoded
	}
	if len(extra) > 0 {
		params.ExtraParams = extra
	}
	return &params, nil
}

// knownChatParamKeys lists the keys decodeChatParams already maps onto typed
// fields, so they are not duplicated into ExtraParams.
//
// This is an explicit list rather than a reflection over the struct's tags: a
// zero-valued field is omitted by `omitempty`, so tags alone cannot tell us
// which keys the decoder consumed. Missing a key here would duplicate it in the
// provider payload, which some providers reject, so the list is spelled out and
// pinned by a test.
func knownChatParamKeys() map[string]bool {
	known := map[string]bool{}
	for _, key := range []string{
		"audio", "frequency_penalty", "logit_bias", "logprobs",
		"max_completion_tokens", "max_tokens", "metadata", "modalities", "n",
		"parallel_tool_calls", "prediction", "presence_penalty",
		"prompt_cache_key", "prompt_cache_retention", "prompt_cache_options",
		"reasoning", "reasoning_effort", "thinking", "enable_thinking",
		"response_format", "safety_identifier", "seed", "service_tier",
		"stop", "store", "stream_options", "temperature", "top_logprobs",
		"top_p", "top_k", "tool_choice", "tools", "functions", "function_call",
		"user", "verbosity", "web_search_options", "speed", "inference_geo",
		"mcp_servers", "container", "cache_control", "task_budget",
		"context_management", "include_server_side_tool_invocations",
	} {
		known[key] = true
	}
	return known
}

// buildEmbeddingRequest translates an OpenAI embeddings body.
func buildEmbeddingRequest(body []byte, deployments []Deployment) (*schemas.BifrostEmbeddingRequest, *schemas.BifrostError) {
	if len(deployments) == 0 {
		return nil, badRequest("no configured provider can serve this model")
	}

	var wire struct {
		Input json.RawMessage `json:"input"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		return nil, badRequest("request body must be JSON")
	}

	items, err := decodeEmbeddingInput(wire.Input)
	if err != nil {
		return nil, badRequest(err.Error())
	}

	var params schemas.EmbeddingParameters
	// Decoding the whole body into params picks up encoding_format, dimensions
	// and user; a decode failure means the body is not the shape we expect.
	if err := json.Unmarshal(body, &params); err != nil {
		return nil, badRequest(fmt.Sprintf("invalid embedding parameters: %v", err))
	}

	first := deployments[0]
	return &schemas.BifrostEmbeddingRequest{
		Provider:  schemas.ModelProvider(first.Provider),
		Model:     first.Model,
		Input:     items,
		Params:    &params,
		Fallbacks: fallbacksFor(deployments[1:]),
	}, nil
}

// decodeEmbeddingInput accepts both OpenAI input shapes: a bare string and an
// array of strings. Token arrays are rejected rather than guessed at.
func decodeEmbeddingInput(raw json.RawMessage) ([]schemas.EmbeddingInputItem, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("input is required")
	}

	switch trimmed[0] {
	case '"':
		var text string
		if err := json.Unmarshal(trimmed, &text); err != nil {
			return nil, fmt.Errorf("invalid input: %w", err)
		}
		return []schemas.EmbeddingInputItem{textInputItem(text)}, nil
	case '[':
		var parts []json.RawMessage
		if err := json.Unmarshal(trimmed, &parts); err != nil {
			return nil, fmt.Errorf("invalid input: %w", err)
		}
		items := make([]schemas.EmbeddingInputItem, 0, len(parts))
		for i, part := range parts {
			var text string
			if err := json.Unmarshal(part, &text); err != nil {
				return nil, fmt.Errorf("input[%d] must be a string", i)
			}
			items = append(items, textInputItem(text))
		}
		if len(items) == 0 {
			return nil, fmt.Errorf("input must not be empty")
		}
		return items, nil
	default:
		return nil, fmt.Errorf("input must be a string or an array of strings")
	}
}

// textInputItem wraps a plain string as one text part, which is the shape the
// provider layer expects for a classic embedding input.
func textInputItem(text string) schemas.EmbeddingInputItem {
	value := text
	return schemas.EmbeddingInputItem{
		Content: schemas.EmbeddingContent{{
			Type: schemas.EmbeddingContentPartTypeText,
			Text: &value,
		}},
	}
}

// badRequest builds a client-side Bifrost error with a 400 status.
func badRequest(message string) *schemas.BifrostError {
	status := 400
	return &schemas.BifrostError{
		IsBifrostError: false,
		StatusCode:     &status,
		Error:          &schemas.ErrorField{Message: message},
	}
}
