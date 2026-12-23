package common

import (
	"errors"
	"math"
	"strconv"
	"strings"

	"github.com/MoeForge/moego/ojson"
	"github.com/QuantumNous/new-api/common"
)

const (
	ProductUsageStored   = "stored"
	ProductUsageAbsent   = "absent"
	ProductUsageTooLarge = "too_large"
	ProductUsageInvalid  = "invalid"

	maxProductUsageBytes     = 16 << 10
	maxProductUsageKeyLength = 64
	// Real usage objects nest three or four levels. The limit bounds the work a
	// hostile upstream can cause.
	maxProductUsageDepth = 16
)

var errProductUsageTooDeep = errors.New("product usage is nested too deeply")

// ProductProviderEvidence is what one candidate's raw response declared about
// itself. It is recorded for reconciliation only: ProductRelayAttempt.Usage
// alone decides retries and the state of the call.
type ProductProviderEvidence struct {
	Usage            string
	UsageStatus      string
	ResponseModel    string
	CacheReadTokens  *int64
	CacheWriteTokens *int64

	claudeStart common.RawMessage
	claudeDelta common.RawMessage
	claudeCache claudeCacheCounts
}

// claudeCacheCounts holds reported values before range checks. Nil means the
// field was never reported and -1 that it was not an integer.
type claudeCacheCounts struct {
	read, creation, creation5m, creation1h *int64
}

// ObserveChatResponse records the evidence in a Chat Completions body or stream
// chunk. Call it before typed decoding, which rejects a malformed usage.
func (attempt *ProductRelayAttempt) ObserveChatResponse(raw []byte, stream bool) {
	if attempt == nil || attempt.Usage != nil {
		return
	}
	var response struct {
		Model   common.RawMessage `json:"model"`
		Choices common.RawMessage `json:"choices"`
		Usage   common.RawMessage `json:"usage"`
	}
	evidence := &attempt.Evidence
	if err := common.Unmarshal(raw, &response); err != nil {
		evidence.rejectUsage()
		return
	}
	evidence.observeModel(response.Model)
	if stream {
		var choices []struct {
			FinishReason string `json:"finish_reason"`
		}
		if err := common.Unmarshal(response.Choices, &choices); err != nil || choices == nil ||
			len(choices) > 1 || (len(choices) == 1 && choices[0].FinishReason == "") {
			return
		}
	}
	if !evidence.observeUsage(response.Usage) {
		return
	}
	details := ojson.GetBytes(response.Usage, "prompt_tokens_details")
	read := reportedTokens(details.Get("cached_tokens"))
	if read == nil {
		read = reportedTokens(ojson.GetBytes(response.Usage, "prompt_cache_hit_tokens"))
	}
	evidence.CacheReadTokens = validTokens(read)
	evidence.CacheWriteTokens = openAICacheWriteTokens(details)
}

// ObserveResponsesResponse records the evidence in a Responses body or stream event.
func (attempt *ProductRelayAttempt) ObserveResponsesResponse(raw []byte, stream bool) {
	if attempt == nil || attempt.Usage != nil {
		return
	}
	type responseBody struct {
		Model common.RawMessage `json:"model"`
		Usage common.RawMessage `json:"usage"`
	}
	var response responseBody
	terminal := true
	var err error
	if stream {
		var event struct {
			Type     string       `json:"type"`
			Response responseBody `json:"response"`
		}
		err = common.Unmarshal(raw, &event)
		response = event.Response
		terminal = IsTerminalResponsesEvent(event.Type)
	} else {
		err = common.Unmarshal(raw, &response)
	}
	if err != nil {
		attempt.Evidence.rejectUsage()
		return
	}
	attempt.Evidence.observeModel(response.Model)
	if terminal {
		attempt.Evidence.observeInputTokensUsage(response.Usage)
	}
}

// ObserveImageResponse records the evidence in an image generation or edit body.
func (attempt *ProductRelayAttempt) ObserveImageResponse(raw []byte) {
	attempt.ObserveResponsesResponse(raw, false)
}

// IsTerminalResponsesEvent reports whether a Responses stream event ends the response.
func IsTerminalResponsesEvent(eventType string) bool {
	switch eventType {
	case "response.completed", "response.done", "response.incomplete", "response.failed", "response.cancelled", "response.canceled":
		return true
	default:
		return false
	}
}

// ObserveClaudeResponse records the evidence in a Claude Messages body.
func (attempt *ProductRelayAttempt) ObserveClaudeResponse(raw []byte) {
	if attempt == nil || attempt.Usage != nil {
		return
	}
	var response struct {
		Model common.RawMessage `json:"model"`
		Usage common.RawMessage `json:"usage"`
	}
	evidence := &attempt.Evidence
	if err := common.Unmarshal(raw, &response); err != nil {
		evidence.rejectUsage()
		return
	}
	evidence.observeModel(response.Model)
	if evidence.observeUsage(response.Usage) {
		evidence.mergeClaudeCache(response.Usage)
	}
}

// ObserveClaudeStreamEvent records the evidence in message_start and
// message_delta. Pass the event as received, before any usage patching.
func (attempt *ProductRelayAttempt) ObserveClaudeStreamEvent(raw []byte) {
	if attempt == nil || attempt.Usage != nil {
		return
	}
	var event struct {
		Type    string `json:"type"`
		Message struct {
			Model common.RawMessage `json:"model"`
			Usage common.RawMessage `json:"usage"`
		} `json:"message"`
		Usage common.RawMessage `json:"usage"`
	}
	evidence := &attempt.Evidence
	if err := common.Unmarshal(raw, &event); err != nil {
		evidence.rejectUsage()
		return
	}
	var usage common.RawMessage
	switch event.Type {
	case "message_start":
		evidence.observeModel(event.Message.Model)
		usage = event.Message.Usage
	case "message_delta":
		usage = event.Usage
	default:
		return
	}
	switch common.GetJsonType(usage) {
	case "null", "unknown":
		return
	case "object":
	default:
		evidence.rejectUsage()
		return
	}
	evidence.mergeClaudeCache(usage)
	sanitized, err := sanitizeProductUsage(usage, maxProductUsageDepth)
	if err != nil {
		evidence.rejectUsage()
		return
	}
	if event.Type == "message_start" {
		evidence.claudeStart = sanitized
	} else {
		evidence.claudeDelta = sanitized
	}
	parts := make(map[string]common.RawMessage, 2)
	if evidence.claudeStart != nil {
		parts["message_start"] = evidence.claudeStart
	}
	if evidence.claudeDelta != nil {
		parts["message_delta"] = evidence.claudeDelta
	}
	combined, err := common.Marshal(parts)
	evidence.storeUsage(combined, err)
}

func (evidence *ProductProviderEvidence) observeModel(raw common.RawMessage) {
	if common.GetJsonType(raw) != "string" {
		return
	}
	if model := strings.TrimSpace(common.JsonRawMessageToString(raw)); model != "" {
		evidence.ResponseModel = model
	}
}

// observeUsage reports whether raw is a usage object, whose counts can be read
// even when the object itself is too large or too deep to store.
func (evidence *ProductProviderEvidence) observeUsage(raw common.RawMessage) bool {
	switch common.GetJsonType(raw) {
	case "null", "unknown":
		return false
	case "object":
		sanitized, err := sanitizeProductUsage(raw, maxProductUsageDepth)
		evidence.storeUsage(sanitized, err)
		return true
	default:
		evidence.rejectUsage()
		return false
	}
}

func (evidence *ProductProviderEvidence) observeInputTokensUsage(raw common.RawMessage) {
	if !evidence.observeUsage(raw) {
		return
	}
	details := ojson.GetBytes(raw, "input_tokens_details")
	evidence.CacheReadTokens = validTokens(reportedTokens(details.Get("cached_tokens")))
	evidence.CacheWriteTokens = openAICacheWriteTokens(details)
}

func (evidence *ProductProviderEvidence) storeUsage(sanitized common.RawMessage, err error) {
	evidence.Usage = ""
	switch {
	case err != nil:
		evidence.UsageStatus = ProductUsageInvalid
	case len(sanitized) > maxProductUsageBytes:
		evidence.UsageStatus = ProductUsageTooLarge
	default:
		evidence.Usage, evidence.UsageStatus = string(sanitized), ProductUsageStored
	}
}

// rejectUsage marks unreadable usage without discarding what an earlier event reported.
func (evidence *ProductProviderEvidence) rejectUsage() {
	if evidence.UsageStatus == "" {
		evidence.UsageStatus = ProductUsageInvalid
	}
}

// mergeClaudeCache follows FormatClaudeResponseInfo: later positive values
// replace earlier ones field by field, and a zero only fills a missing field.
func (evidence *ProductProviderEvidence) mergeClaudeCache(usage common.RawMessage) {
	cache := &evidence.claudeCache
	for path, target := range map[string]**int64{
		"cache_read_input_tokens":                  &cache.read,
		"cache_creation_input_tokens":              &cache.creation,
		"cache_creation.ephemeral_5m_input_tokens": &cache.creation5m,
		"cache_creation.ephemeral_1h_input_tokens": &cache.creation1h,
	} {
		if value := reportedTokens(ojson.GetBytes(usage, path)); value != nil && (*target == nil || *value > 0) {
			*target = value
		}
	}
	evidence.CacheReadTokens = validTokens(cache.read)
	evidence.CacheWriteTokens = largerTokens(validTokens(cache.creation), cache.creationSplitTotal())
}

func (cache claudeCacheCounts) creationSplitTotal() *int64 {
	if cache.creation5m == nil && cache.creation1h == nil {
		return nil
	}
	var total int64
	for _, tier := range []*int64{cache.creation5m, cache.creation1h} {
		if tier == nil {
			continue
		}
		if validTokens(tier) == nil {
			return nil
		}
		total += *tier
	}
	return validTokens(&total)
}

// openAICacheWriteTokens takes the largest of the names providers use for the
// same count; see dto.InputTokenDetails.
func openAICacheWriteTokens(details ojson.Result) *int64 {
	var largest *int64
	for _, name := range []string{"cache_write_tokens", "cached_creation_tokens", "cache_creation_input_tokens"} {
		largest = largerTokens(largest, validTokens(reportedTokens(details.Get(name))))
	}
	return largest
}

func largerTokens(a, b *int64) *int64 {
	if a == nil || (b != nil && *b > *a) {
		return b
	}
	return a
}

// reportedTokens returns nil for a missing or null field and -1 for a value
// that is not an integer.
func reportedTokens(field ojson.Result) *int64 {
	if !field.Exists() || field.Type == ojson.Null {
		return nil
	}
	value, err := strconv.ParseInt(field.Raw, 10, 64)
	if err != nil {
		value = -1
	}
	return &value
}

func validTokens(value *int64) *int64 {
	if value == nil || *value < 0 || *value > math.MaxInt32 {
		return nil
	}
	return value
}

// sanitizeProductUsage keeps keys, nesting, numbers, booleans and nulls. An
// upstream can put any text in a string, so strings are dropped and return nil.
func sanitizeProductUsage(raw common.RawMessage, depth int) (common.RawMessage, error) {
	kind := common.GetJsonType(raw)
	if depth == 0 && (kind == "object" || kind == "array") {
		return nil, errProductUsageTooDeep
	}
	switch kind {
	case "string":
		return nil, nil
	case "null", "unknown":
		return common.RawMessage("null"), nil
	case "object":
		var fields map[string]common.RawMessage
		if err := common.Unmarshal(raw, &fields); err != nil {
			return nil, err
		}
		kept := make(map[string]common.RawMessage, len(fields))
		for key, value := range fields {
			if !validProductUsageKey(key) {
				continue
			}
			sanitized, err := sanitizeProductUsage(value, depth-1)
			if err != nil {
				return nil, err
			}
			if sanitized != nil {
				kept[key] = sanitized
			}
		}
		return common.Marshal(kept)
	case "array":
		var items []common.RawMessage
		if err := common.Unmarshal(raw, &items); err != nil {
			return nil, err
		}
		kept := make([]common.RawMessage, 0, len(items))
		for _, item := range items {
			sanitized, err := sanitizeProductUsage(item, depth-1)
			if err != nil {
				return nil, err
			}
			if sanitized != nil {
				kept = append(kept, sanitized)
			}
		}
		return common.Marshal(kept)
	default:
		return raw, nil
	}
}

func validProductUsageKey(key string) bool {
	if key == "" || len(key) > maxProductUsageKeyLength {
		return false
	}
	for _, char := range key {
		if char != '_' && (char < '0' || char > '9') && (char < 'A' || char > 'Z') && (char < 'a' || char > 'z') {
			return false
		}
	}
	return true
}
