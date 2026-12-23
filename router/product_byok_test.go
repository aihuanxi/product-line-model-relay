package router

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/controller"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testByokSyncToken     = "test-byok-sync-token-0001"
	testByokEncryptionKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func setupByokTestEnv(t *testing.T) {
	t.Helper()
	t.Setenv("PRODUCT_RELAY_BYOK_SYNC_TOKEN", testByokSyncToken)
	t.Setenv("PRODUCT_BYOK_ENCRYPTION_KEY", testByokEncryptionKey)
	model.InvalidateProductByokCache("")
	t.Cleanup(func() {
		model.InvalidateProductByokCache("")
	})
}

func newByokRouterAndProduct(t *testing.T, fixture productRouteFixture) (*gin.Engine, *controller.ProductRelay) {
	t.Helper()
	product, err := controller.LoadProductRelay(fixture.configPath, "fixture-metering-key")
	require.NoError(t, err)
	product.SetAllowTestLoopbackByok(true)
	product.SetByokHostLookupForTest(func(host string) ([]net.IP, error) {
		switch strings.ToLower(host) {
		case "evil-rebind.example.com":
			return []net.IP{net.ParseIP("169.254.169.254")}, nil
		default:
			return []net.IP{net.ParseIP("93.184.216.34")}, nil
		}
	})
	t.Cleanup(product.WaitBackgroundRenewals)
	engine := gin.New()
	SetRelayRouter(engine)
	SetProductRelayRouter(engine, product)
	return engine, product
}

func putByokRequest(t *testing.T, engine *gin.Engine, billingAccountID, provider, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := common.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPut, "/internal/v1/product-relay/byok/"+billingAccountID+"/"+provider, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	return rec
}

func deleteByokRequest(t *testing.T, engine *gin.Engine, billingAccountID, provider, query, token string) *httptest.ResponseRecorder {
	t.Helper()
	target := "/internal/v1/product-relay/byok/" + billingAccountID + "/" + provider
	if query != "" {
		target += "?" + query
	}
	req := httptest.NewRequest(http.MethodDelete, target, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	return rec
}

func TestProductByokSyncAuthValidationAndSSRF(t *testing.T) {
	h := newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))
	channel := h.install(t, h.newChannel(constant.ChannelTypeOpenAI, "platform-key"))
	fixture := newProductRouteFixture(t, channel.Id, "http://127.0.0.1:1", 10)
	engine, product := newByokRouterAndProduct(t, fixture)

	validPayload := map[string]any{
		"productId":      "sample-product",
		"environment":    "test",
		"credentialId":   "cred-openai-1",
		"baseUrl":        "https://api.openai.com/v1",
		"apiKey":         "sk-byok-secret-plaintext",
		"defaultModel":   "gpt-4o",
		"keyVersion":     1,
		"keyFingerprint": "sha256:abcd",
		"status":         "active",
		"fallbackPolicy": "platform_pool",
	}

	// 1. Fail-closed when PRODUCT_RELAY_BYOK_SYNC_TOKEN is unset.
	t.Setenv("PRODUCT_RELAY_BYOK_SYNC_TOKEN", "")
	t.Setenv("PRODUCT_BYOK_ENCRYPTION_KEY", testByokEncryptionKey)
	rec := putByokRequest(t, engine, "sample-payer", "openai", "anything", validPayload)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Contains(t, rec.Body.String(), "byok_sync_unavailable")

	// 2. 401 on missing or mismatched token.
	setupByokTestEnv(t)
	assert.Equal(t, http.StatusUnauthorized, putByokRequest(t, engine, "sample-payer", "openai", "", validPayload).Code)
	assert.Equal(t, http.StatusUnauthorized, putByokRequest(t, engine, "sample-payer", "openai", "wrong-token", validPayload).Code)
	assert.Equal(t, http.StatusUnauthorized, deleteByokRequest(t, engine, "sample-payer", "openai", "", "wrong-token").Code)

	// 3. Fail-closed 503 when PRODUCT_BYOK_ENCRYPTION_KEY is unset.
	t.Setenv("PRODUCT_BYOK_ENCRYPTION_KEY", "")
	rec = putByokRequest(t, engine, "sample-payer", "openai", testByokSyncToken, validPayload)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Contains(t, rec.Body.String(), "byok_encryption_unavailable")
	t.Setenv("PRODUCT_BYOK_ENCRYPTION_KEY", testByokEncryptionKey)

	// 4. Validation errors (mismatched product/env, bad provider, bad status, bad fallbackPolicy, missing apiKey on create).
	for _, tc := range []struct {
		name     string
		provider string
		mutate   func(map[string]any)
	}{
		{"wrong productId", "openai", func(m map[string]any) { m["productId"] = "other-product" }},
		{"wrong environment", "openai", func(m map[string]any) { m["environment"] = "prod" }},
		{"invalid provider", "gemini", func(m map[string]any) {}},
		{"invalid status", "openai", func(m map[string]any) { m["status"] = "pending" }},
		{"invalid fallbackPolicy", "openai", func(m map[string]any) { m["fallbackPolicy"] = "ignore" }},
		{"missing apiKey on create", "openai", func(m map[string]any) { delete(m, "apiKey") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := make(map[string]any, len(validPayload))
			for k, v := range validPayload {
				p[k] = v
			}
			tc.mutate(p)
			r := putByokRequest(t, engine, "sample-payer", tc.provider, testByokSyncToken, p)
			assert.Equal(t, http.StatusBadRequest, r.Code, r.Body.String())
			assert.Contains(t, r.Body.String(), "invalid_byok_request")
		})
	}

	// 5. SSRF guard rejects non-https, userinfo, query/fragment, private/loopback/metadata IPs, and DNS rebind.
	product.SetAllowTestLoopbackByok(false)
	for _, badURL := range []string{
		"http://api.openai.com/v1",
		"https://user:pass@api.openai.com/v1",
		"https://api.openai.com/v1?foo=bar",
		"https://api.openai.com/v1#frag",
		"https://127.0.0.1/v1",
		"https://10.0.0.5/v1",
		"https://169.254.169.254/latest/meta-data",
		"https://localhost/v1",
		"https://metadata.google.internal/v1",
		"https://evil-rebind.example.com/v1",
	} {
		p := make(map[string]any, len(validPayload))
		for k, v := range validPayload {
			p[k] = v
		}
		p["baseUrl"] = badURL
		r := putByokRequest(t, engine, "sample-payer", "openai", testByokSyncToken, p)
		assert.Equal(t, http.StatusBadRequest, r.Code, "expected SSRF reject for %s, got %s", badURL, r.Body.String())
	}

	// 6. Valid PUT succeeds, never echoes apiKey, encrypts at rest, supports rotation & status toggle & delete.
	okRec := putByokRequest(t, engine, "sample-payer", "openai", testByokSyncToken, validPayload)
	require.Equal(t, http.StatusOK, okRec.Code, okRec.Body.String())
	assert.NotContains(t, okRec.Body.String(), "sk-byok-secret-plaintext")
	assert.Contains(t, okRec.Body.String(), `"relaySyncStatus":"active"`)

	var stored model.ProductByokBinding
	require.NoError(t, model.DB.Take(&stored, "billing_account_id = ? AND provider = ?", "sample-payer", "openai").Error)
	assert.NotEqual(t, "sk-byok-secret-plaintext", stored.EncryptedAPIKey)
	assert.NotContains(t, stored.EncryptedAPIKey, "sk-byok-secret-plaintext")
	plain, err := stored.DecryptAPIKey()
	require.NoError(t, err)
	assert.Equal(t, "sk-byok-secret-plaintext", plain)

	// Status toggle without apiKey preserves encrypted key.
	togglePayload := map[string]any{
		"productId":      "sample-product",
		"environment":    "test",
		"credentialId":   "cred-openai-1",
		"baseUrl":        "https://api.openai.com/v1",
		"defaultModel":   "gpt-4o",
		"keyVersion":     1,
		"keyFingerprint": "sha256:abcd",
		"status":         "disabled",
		"fallbackPolicy": "reject",
	}
	toggleRec := putByokRequest(t, engine, "sample-payer", "openai", testByokSyncToken, togglePayload)
	require.Equal(t, http.StatusOK, toggleRec.Code, toggleRec.Body.String())
	assert.Contains(t, toggleRec.Body.String(), `"relaySyncStatus":"disabled"`)

	// Delete with mismatched credentialId -> 404, then valid delete -> 200.
	assert.Equal(t, http.StatusNotFound, deleteByokRequest(t, engine, "sample-payer", "openai", "credentialId=wrong", testByokSyncToken).Code)
	delRec := deleteByokRequest(t, engine, "sample-payer", "openai", "credentialId=cred-openai-1", testByokSyncToken)
	require.Equal(t, http.StatusOK, delRec.Code, delRec.Body.String())
	assert.Contains(t, delRec.Body.String(), `"deleted":true`)
	assert.Equal(t, http.StatusNotFound, deleteByokRequest(t, engine, "sample-payer", "openai", "", testByokSyncToken).Code)
}

func TestProductByokRoutingProvidersURLsMappingAndNoFallback(t *testing.T) {
	setupByokTestEnv(t)
	h := newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))
	platformCh := h.install(t, h.newChannel(constant.ChannelTypeOpenAI, "platform-secret-key"))
	platformCh.Models = relayTestModel + ",claude-3-5-sonnet-20241022,deepseek/deepseek-chat"
	require.NoError(t, model.DB.Save(platformCh).Error)
	model.InitChannelCache()

	var ingestedMu sync.Mutex
	var ingestedEvents []map[string]any
	billingPeer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/v1/allocations" {
			var allocReq struct {
				BillingAccountID string `json:"billingAccountId"`
				PartitionID      string `json:"partitionId"`
			}
			_ = common.DecodeJsonBody(r.Body, &allocReq)
			w.Header().Set("X-Huanxi-Contract-Version", service.ProductResourceContract)
			payload, _ := common.Marshal(map[string]any{
				"allocationId":     "alloc-" + allocReq.BillingAccountID,
				"billingAccountId": allocReq.BillingAccountID,
				"audience":         service.ProductResourceAudience,
				"partitionId":      allocReq.PartitionID,
				"admissionLimit":   20,
			})
			_, _ = w.Write(payload)
			return
		}
		var batch struct{ Events []map[string]any }
		if !assert.NoError(t, common.DecodeJsonBody(r.Body, &batch)) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ingestedMu.Lock()
		ingestedEvents = append(ingestedEvents, batch.Events...)
		ingestedMu.Unlock()
		results := make([]map[string]string, 0, len(batch.Events))
		for _, event := range batch.Events {
			results = append(results, map[string]string{"eventId": event["eventId"].(string), "status": "posted"})
		}
		w.Header().Set("X-Huanxi-Contract-Version", service.ProductResourceContract)
		ack, _ := common.Marshal(map[string]any{"results": results})
		_, _ = w.Write(ack)
	}))
	t.Cleanup(billingPeer.Close)

	// Separate fake upstreams for OpenAI, Anthropic, OpenRouter, Novita.
	openAIUp := newFakeUpstream(t)
	anthropicUp := newFakeUpstream(t)
	openRouterUp := newFakeUpstream(t)
	novitaUp := newFakeUpstream(t)

	anthropicUp.respond = func(w http.ResponseWriter, _ int, req capturedRequest) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", "req-anth-1")
		if strings.Contains(req.Body, `"stream":true`) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_anth_stream\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-3-5-sonnet-20241022\",\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\n")
			_, _ = io.WriteString(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n")
			_, _ = io.WriteString(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"claude-hi\"}}\n\n")
			_, _ = io.WriteString(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":7}}\n\n")
			_, _ = io.WriteString(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
			return
		}
		_, _ = io.WriteString(w, `{"id":"msg_anth_1","type":"message","role":"assistant","model":"claude-3-5-sonnet-20241022","content":[{"type":"text","text":"claude-ok"}],"stop_reason":"end_turn","usage":{"input_tokens":15,"output_tokens":9}}`)
	}

	fixture := newProductRouteFixture(t, platformCh.Id, billingPeer.URL, 50)
	cfgData, err := common.Marshal(map[string]any{
		"issuer": "test-resource", "product_id": "sample-product", "environment": "test",
		"models":     []string{relayTestModel, "claude-3-5-sonnet-20241022", "deepseek/deepseek-chat"},
		"channel_id": platformCh.Id, "max_output_tokens": 64, "trust_file": fixture.trustPath,
		"billing_url": billingPeer.URL, "partition_id": "relay-test", "billing_account_ids": []string{"sample-payer"},
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(fixture.configPath, cfgData, 0600))
	engine, _ := newByokRouterAndProduct(t, fixture)

	// Upsert all 4 providers for the SAME billingAccountId ("sample-payer").
	require.Equal(t, http.StatusOK, putByokRequest(t, engine, "sample-payer", "openai", testByokSyncToken, map[string]any{
		"productId": "sample-product", "environment": "test", "credentialId": "cred-oai",
		"baseUrl": openAIUp.URL + "/v1/", "apiKey": "sk-oai-byok",
		"keyVersion": 1, "status": "active", "fallbackPolicy": "platform_pool",
	}).Code)
	require.Equal(t, http.StatusOK, putByokRequest(t, engine, "sample-payer", "anthropic", testByokSyncToken, map[string]any{
		"productId": "sample-product", "environment": "test", "credentialId": "cred-anth",
		"baseUrl": anthropicUp.URL + "/v1", "apiKey": "sk-ant-byok",
		"defaultModel": "claude-3-5-sonnet-20241022",
		"keyVersion":   1, "status": "active", "fallbackPolicy": "platform_pool",
	}).Code)
	require.Equal(t, http.StatusOK, putByokRequest(t, engine, "sample-payer", "openrouter", testByokSyncToken, map[string]any{
		"productId": "sample-product", "environment": "test", "credentialId": "cred-or",
		"baseUrl": openRouterUp.URL + "/api/v1", "apiKey": "sk-or-byok",
		"keyVersion": 1, "status": "active", "fallbackPolicy": "platform_pool",
	}).Code)
	require.Equal(t, http.StatusOK, putByokRequest(t, engine, "sample-payer", "novita", testByokSyncToken, map[string]any{
		"productId": "sample-product", "environment": "test", "credentialId": "cred-nov",
		"baseUrl": novitaUp.URL + "/v3/openai/", "apiKey": "sk-nov-byok",
		"defaultModel": "deepseek/deepseek-r1",
		"keyVersion":   1, "status": "active", "fallbackPolicy": "platform_pool",
	}).Code)

	claimsAll := fixture.claims()
	claimsAll["scope"] = []string{relayTestModel, "claude-3-5-sonnet-20241022", "deepseek/deepseek-chat"}

	// 1. OpenAI affinity ("gpt-4o-mini") -> OpenAI BYOK with /v1/ stripped to /v1/chat/completions.
	recOAI := httptest.NewRecorder()
	engine.ServeHTTP(recOAI, fixture.request(t, "byok-oai-1", relayTestBody, claimsAll))
	require.Equal(t, http.StatusOK, recOAI.Code, recOAI.Body.String())
	require.Len(t, openAIUp.captured(), 1)
	assert.Equal(t, "/v1/chat/completions", openAIUp.captured()[0].URL)
	assert.Equal(t, "Bearer sk-oai-byok", openAIUp.captured()[0].Header.Get("Authorization"))
	assert.Empty(t, h.upstream.captured(), "platform channel must not be called")

	// 2. Anthropic affinity ("claude-3-5-sonnet-20241022") -> Anthropic BYOK /v1/messages (non-stream + stream).
	claudeBody := strings.Replace(relayTestBody, relayTestModel, "claude-3-5-sonnet-20241022", 1)
	recAnth := httptest.NewRecorder()
	engine.ServeHTTP(recAnth, fixture.request(t, "byok-anth-1", claudeBody, claimsAll))
	require.Equal(t, http.StatusOK, recAnth.Code, recAnth.Body.String())
	assert.Contains(t, recAnth.Body.String(), "claude-ok")

	claudeStreamBody := strings.TrimSuffix(claudeBody, "}") + `,"stream":true}`
	recAnthStream := httptest.NewRecorder()
	engine.ServeHTTP(recAnthStream, fixture.request(t, "byok-anth-stream", claudeStreamBody, claimsAll))
	require.Equal(t, http.StatusOK, recAnthStream.Code, recAnthStream.Body.String())
	assert.Contains(t, recAnthStream.Body.String(), "claude-hi")
	assert.Contains(t, recAnthStream.Body.String(), "data: [DONE]")

	require.Len(t, anthropicUp.captured(), 2)
	assert.Equal(t, "/v1/messages", anthropicUp.captured()[0].URL)
	assert.Equal(t, "sk-ant-byok", anthropicUp.captured()[0].Header.Get("X-Api-Key"))

	var anthCall model.ProductModelCall
	require.NoError(t, model.DB.Take(&anthCall, "call_id = ?", recAnth.Header().Get("X-Product-Call-Id")).Error)
	assert.Equal(t, model.ProductCallConfirmed, anthCall.State)
	assert.Equal(t, "byok", anthCall.BillingMode)
	assert.Equal(t, "anthropic", anthCall.ByokProvider)
	assert.Equal(t, "cred-anth", anthCall.ByokCredentialID)
	assert.Equal(t, 0, anthCall.ChannelID)
	require.NotNil(t, anthCall.InputTokens)
	assert.EqualValues(t, 15, *anthCall.InputTokens)

	// 3. OpenRouter affinity ("deepseek/deepseek-chat") -> OpenRouter /api/v1/chat/completions.
	orBody := strings.Replace(relayTestBody, relayTestModel, "deepseek/deepseek-chat", 1)
	recOR := httptest.NewRecorder()
	engine.ServeHTTP(recOR, fixture.request(t, "byok-or-1", orBody, claimsAll))
	require.Equal(t, http.StatusOK, recOR.Code, recOR.Body.String())
	require.Len(t, openRouterUp.captured(), 1)
	assert.Equal(t, "/api/v1/chat/completions", openRouterUp.captured()[0].URL)
	assert.Equal(t, "Bearer sk-or-byok", openRouterUp.captured()[0].Header.Get("Authorization"))

	// 4. Disable OpenAI, Anthropic, OpenRouter -> only Novita active; verifies ModelMapping & /v3/openai/chat/completions + /v3/openai/responses!
	for _, prov := range []string{"openai", "anthropic", "openrouter"} {
		require.Equal(t, http.StatusOK, deleteByokRequest(t, engine, "sample-payer", prov, "", testByokSyncToken).Code)
	}
	recNov := httptest.NewRecorder()
	engine.ServeHTTP(recNov, fixture.request(t, "byok-nov-1", relayTestBody, claimsAll))
	require.Equal(t, http.StatusOK, recNov.Code, recNov.Body.String())
	recNovResp := httptest.NewRecorder()
	engine.ServeHTTP(recNovResp, fixture.requestPath(t, controller.ProductResponsesPath, "byok-nov-resp", responsesTestBody, claimsAll))
	require.Equal(t, http.StatusOK, recNovResp.Code, recNovResp.Body.String())

	require.Len(t, novitaUp.captured(), 2)
	assert.Equal(t, "/v3/openai/chat/completions", novitaUp.captured()[0].URL)
	assert.Equal(t, "/v3/openai/responses", novitaUp.captured()[1].URL)
	assert.Equal(t, "Bearer sk-nov-byok", novitaUp.captured()[0].Header.Get("Authorization"))
	assert.Contains(t, novitaUp.captured()[0].Body, `"model":"deepseek/deepseek-r1"`)

	var novCall model.ProductModelCall
	require.NoError(t, model.DB.Take(&novCall, "call_id = ?", recNov.Header().Get("X-Product-Call-Id")).Error)
	assert.Equal(t, relayTestModel, novCall.Model, "call.Model must preserve requested model for 02 scope")
	assert.Equal(t, "deepseek/deepseek-r1", novCall.UpstreamModel)
	assert.Equal(t, "byok", novCall.BillingMode)
	assert.Equal(t, "novita", novCall.ByokProvider)

	// 5. Active BYOK upstream error MUST NOT fall back to platform channel.
	novitaUp.respond = func(w http.ResponseWriter, _ int, _ capturedRequest) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":{"type":"authentication_error","message":"invalid user key"}}`)
	}
	recNovErr := httptest.NewRecorder()
	engine.ServeHTTP(recNovErr, fixture.request(t, "byok-nov-err", relayTestBody, claimsAll))
	assert.Equal(t, http.StatusUnauthorized, recNovErr.Code)
	assert.Empty(t, h.upstream.captured(), "active BYOK error must never fall back to platform channel")

	// 6. Anthropic active -> ImagesGenerations & ImagesEdits reject upfront with 400 invalid_request_error.
	require.Equal(t, http.StatusOK, deleteByokRequest(t, engine, "sample-payer", "novita", "", testByokSyncToken).Code)
	require.Equal(t, http.StatusOK, putByokRequest(t, engine, "sample-payer", "anthropic", testByokSyncToken, map[string]any{
		"productId": "sample-product", "environment": "test", "credentialId": "cred-anth-img",
		"baseUrl": anthropicUp.URL, "apiKey": "sk-ant-byok",
		"keyVersion": 1, "status": "active", "fallbackPolicy": "platform_pool",
	}).Code)
	imgGenRec := httptest.NewRecorder()
	engine.ServeHTTP(imgGenRec, fixture.requestPath(t, controller.ProductImagesGenerationsPath, "byok-anth-img-gen", `{"model":"`+relayTestModel+`","prompt":"cat"}`, claimsAll))
	assert.Equal(t, http.StatusBadRequest, imgGenRec.Code)
	assert.Contains(t, imgGenRec.Body.String(), "invalid_request_error")

	editBody, editCT := buildMultipartImageBody(t, [][2]string{{"model", relayTestModel}, {"prompt", "cat"}}, []multipartFilePart{{fieldName: "image", filename: "a.png", contentType: "image/png", data: []byte("\x89PNG\r\n\x1a\n")}})
	imgEditRec := httptest.NewRecorder()
	engine.ServeHTTP(imgEditRec, fixture.requestRaw(t, controller.ProductImagesEditsPath, "byok-anth-img-edit", editCT, editBody, claimsAll))
	assert.Equal(t, http.StatusBadRequest, imgEditRec.Code)
	assert.Contains(t, imgEditRec.Body.String(), "invalid_request_error")
	require.Len(t, anthropicUp.captured(), 2, "Anthropic image guard must reject before calling upstream")

	// 7. Disabled with fallbackPolicy=reject -> 403 product_byok_disabled; platform_pool -> falls back; deleted -> falls back.
	require.Equal(t, http.StatusOK, putByokRequest(t, engine, "sample-payer", "anthropic", testByokSyncToken, map[string]any{
		"productId": "sample-product", "environment": "test", "credentialId": "cred-anth-img",
		"baseUrl": anthropicUp.URL, "keyVersion": 1, "status": "disabled", "fallbackPolicy": "reject",
	}).Code)
	recDisabledReject := httptest.NewRecorder()
	engine.ServeHTTP(recDisabledReject, fixture.request(t, "byok-disabled-reject", relayTestBody, claimsAll))
	assert.Equal(t, http.StatusForbidden, recDisabledReject.Code)
	assert.Contains(t, recDisabledReject.Body.String(), "product_byok_disabled")
	assert.Empty(t, h.upstream.captured())

	require.Equal(t, http.StatusOK, putByokRequest(t, engine, "sample-payer", "anthropic", testByokSyncToken, map[string]any{
		"productId": "sample-product", "environment": "test", "credentialId": "cred-anth-img",
		"baseUrl": anthropicUp.URL, "keyVersion": 1, "status": "disabled", "fallbackPolicy": "platform_pool",
	}).Code)
	recFallback := httptest.NewRecorder()
	engine.ServeHTTP(recFallback, fixture.request(t, "byok-disabled-fallback", relayTestBody, claimsAll))
	require.Equal(t, http.StatusOK, recFallback.Code, recFallback.Body.String())
	require.Len(t, h.upstream.captured(), 1)
	assert.Equal(t, "Bearer platform-secret-key", h.upstream.captured()[0].Header.Get("Authorization"))

	// 8. Non-BYOK billing account ("melly-payer") routes 100% untouched through platform channels even while another account has BYOK.
	require.Equal(t, http.StatusOK, putByokRequest(t, engine, "sample-payer", "anthropic", testByokSyncToken, map[string]any{
		"productId": "sample-product", "environment": "test", "credentialId": "cred-anth-img",
		"baseUrl": anthropicUp.URL, "apiKey": "sk-ant-byok", "keyVersion": 2, "status": "active", "fallbackPolicy": "reject",
	}).Code)
	mellyClaims := fixture.claims()
	mellyClaims["billingAccountId"] = "melly-payer"
	recMelly := httptest.NewRecorder()
	engine.ServeHTTP(recMelly, fixture.request(t, "melly-isolated-1", relayTestBody, mellyClaims))
	require.Equal(t, http.StatusOK, recMelly.Code, recMelly.Body.String())
	require.Len(t, h.upstream.captured(), 2)
	assert.Equal(t, "Bearer platform-secret-key", h.upstream.captured()[1].Header.Get("Authorization"))

	// 9. Flush ProductUsageReporter and verify BYOK vs non-BYOK measurement payloads.
	scope := model.ProductCallScope{ProductID: "sample-product", Environment: "test", PartitionID: "relay-test"}
	reporter, err := service.NewProductUsageReporter(billingPeer.URL, "fixture-metering-key", scope)
	require.NoError(t, err)
	require.NoError(t, reporter.Flush(t.Context()))

	ingestedMu.Lock()
	defer ingestedMu.Unlock()
	byObjectID := make(map[string]map[string]any, len(ingestedEvents))
	for _, ev := range ingestedEvents {
		byObjectID[ev["objectId"].(string)] = ev
	}
	anthEv := byObjectID[recAnth.Header().Get("X-Product-Call-Id")]
	require.NotNil(t, anthEv)
	assert.Equal(t, map[string]any{
		"status": "confirmed", "evidenceRef": "req-anth-1",
		"inputTokens": float64(15), "outputTokens": float64(9),
		"billingMode": "byok", "byokProvider": "anthropic", "byokCredentialId": "cred-anth",
	}, anthEv["measurement"])

	mellyEv := byObjectID[recMelly.Header().Get("X-Product-Call-Id")]
	require.NotNil(t, mellyEv)
	mellyMeas := mellyEv["measurement"].(map[string]any)
	assert.NotContains(t, mellyMeas, "billingMode")
	assert.NotContains(t, mellyMeas, "byokProvider")
	assert.NotContains(t, mellyMeas, "byokCredentialId")
}

func TestProductByokDeterministicSelection(t *testing.T) {
	setupByokTestEnv(t)
	h := newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))
	ch := h.install(t, h.newChannel(constant.ChannelTypeOpenAI, "platform-secret-key"))
	ch.Models = relayTestModel + ",claude-sonnet-4-5,deepseek/r1,custom-alias"
	require.NoError(t, model.DB.Save(ch).Error)
	model.InitChannelCache()

	oaiUp := newFakeUpstream(t)
	anthUp := newFakeUpstream(t)
	orUp := newFakeUpstream(t)
	novUp := newFakeUpstream(t)

	anthUp.respond = func(w http.ResponseWriter, _ int, _ capturedRequest) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-4-5","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":5,"output_tokens":3}}`)
	}

	fixture := newProductRouteFixture(t, ch.Id, "http://127.0.0.1:1", 20)
	cfgData, err := common.Marshal(map[string]any{
		"issuer": "test-resource", "product_id": "sample-product", "environment": "test",
		"models":     []string{relayTestModel, "claude-sonnet-4-5", "deepseek/r1", "custom-alias"},
		"channel_id": ch.Id, "max_output_tokens": 64, "trust_file": fixture.trustPath,
		"billing_url": "http://127.0.0.1:1", "partition_id": "relay-test", "billing_account_ids": []string{"sample-payer"},
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(fixture.configPath, cfgData, 0600))
	engine, _ := newByokRouterAndProduct(t, fixture)

	// OpenRouter sets defaultModel="custom-alias"; OpenAI has no defaultModel.
	require.Equal(t, http.StatusOK, putByokRequest(t, engine, "sample-payer", "openai", testByokSyncToken, map[string]any{
		"productId": "sample-product", "environment": "test", "credentialId": "cred-oai",
		"baseUrl": oaiUp.URL + "/v1", "apiKey": "sk-oai", "keyVersion": 1, "status": "active",
	}).Code)
	require.Equal(t, http.StatusOK, putByokRequest(t, engine, "sample-payer", "anthropic", testByokSyncToken, map[string]any{
		"productId": "sample-product", "environment": "test", "credentialId": "cred-anth",
		"baseUrl": anthUp.URL, "apiKey": "sk-anth", "keyVersion": 1, "status": "active",
	}).Code)
	require.Equal(t, http.StatusOK, putByokRequest(t, engine, "sample-payer", "openrouter", testByokSyncToken, map[string]any{
		"productId": "sample-product", "environment": "test", "credentialId": "cred-or",
		"baseUrl": orUp.URL + "/api/v1", "apiKey": "sk-or", "defaultModel": "custom-alias", "keyVersion": 1, "status": "active",
	}).Code)
	require.Equal(t, http.StatusOK, putByokRequest(t, engine, "sample-payer", "novita", testByokSyncToken, map[string]any{
		"productId": "sample-product", "environment": "test", "credentialId": "cred-nov",
		"baseUrl": novUp.URL + "/v3/openai", "apiKey": "sk-nov", "keyVersion": 1, "status": "active",
	}).Code)

	claims := fixture.claims()
	claims["scope"] = []string{relayTestModel, "claude-sonnet-4-5", "deepseek/r1", "custom-alias"}

	// Exact DefaultModel match wins over fixed precedence ("custom-alias" -> openrouter).
	customBody := strings.Replace(relayTestBody, relayTestModel, "custom-alias", 1)
	recCustom := httptest.NewRecorder()
	engine.ServeHTTP(recCustom, fixture.request(t, "sel-custom", customBody, claims))
	require.Equal(t, http.StatusOK, recCustom.Code, recCustom.Body.String())
	require.Len(t, orUp.captured(), 1)

	// Unmatched model falls back to fixed precedence (openai first).
	require.Equal(t, http.StatusOK, deleteByokRequest(t, engine, "sample-payer", "openrouter", "", testByokSyncToken).Code)
	recUnmatched := httptest.NewRecorder()
	engine.ServeHTTP(recUnmatched, fixture.request(t, "sel-prec", customBody, claims))
	require.Equal(t, http.StatusOK, recUnmatched.Code, recUnmatched.Body.String())
	require.Len(t, oaiUp.captured(), 1)

	// Delete openai -> anthropic is next in precedence (even for non-claude model).
	require.Equal(t, http.StatusOK, deleteByokRequest(t, engine, "sample-payer", "openai", "", testByokSyncToken).Code)
	recAnth := httptest.NewRecorder()
	engine.ServeHTTP(recAnth, fixture.request(t, "sel-anth", customBody, claims))
	require.Equal(t, http.StatusOK, recAnth.Code, recAnth.Body.String())
	require.Len(t, anthUp.captured(), 1)
}

func TestProductByokResponsesAnthropicAndFailClosedDecrypt(t *testing.T) {
	setupByokTestEnv(t)
	h := newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))
	platformCh := h.install(t, h.newChannel(constant.ChannelTypeOpenAI, "platform-secret-key"))
	platformCh.Models = relayTestModel + ",claude-3-5-sonnet-20241022"
	require.NoError(t, model.DB.Save(platformCh).Error)
	model.InitChannelCache()

	anthUp := newFakeUpstream(t)
	anthUp.respond = func(w http.ResponseWriter, _ int, req capturedRequest) {
		w.Header().Set("X-Request-Id", "req-anth-resp")
		if strings.Contains(req.Body, `"stream":true`) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_resp_stream\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-3-5-sonnet-20241022\",\"usage\":{\"input_tokens\":12,\"output_tokens\":1}}}\n\n")
			_, _ = io.WriteString(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n")
			_, _ = io.WriteString(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"resp-hi\"}}\n\n")
			_, _ = io.WriteString(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":6}}\n\n")
			_, _ = io.WriteString(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"msg_resp_1","type":"message","role":"assistant","model":"claude-3-5-sonnet-20241022","content":[{"type":"text","text":"resp-ok"}],"stop_reason":"end_turn","usage":{"input_tokens":14,"output_tokens":8}}`)
	}

	fixture := newProductRouteFixture(t, platformCh.Id, "http://127.0.0.1:1", 20)
	cfgData, err := common.Marshal(map[string]any{
		"issuer": "test-resource", "product_id": "sample-product", "environment": "test",
		"models":     []string{relayTestModel, "claude-3-5-sonnet-20241022"},
		"channel_id": platformCh.Id, "max_output_tokens": 64, "trust_file": fixture.trustPath,
		"billing_url": "http://127.0.0.1:1", "partition_id": "relay-test", "billing_account_ids": []string{"sample-payer"},
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(fixture.configPath, cfgData, 0600))
	engine, _ := newByokRouterAndProduct(t, fixture)

	require.Equal(t, http.StatusOK, putByokRequest(t, engine, "sample-payer", "anthropic", testByokSyncToken, map[string]any{
		"productId": "sample-product", "environment": "test", "credentialId": "cred-anth-resp",
		"baseUrl": anthUp.URL, "apiKey": "sk-ant-resp", "defaultModel": "claude-3-5-sonnet-20241022",
		"keyVersion": 1, "status": "active",
	}).Code)

	// Non-stream /product/v1/responses -> Anthropic /v1/messages -> confirmed usage.
	recResp := httptest.NewRecorder()
	engine.ServeHTTP(recResp, fixture.requestPath(t, controller.ProductResponsesPath, "anth-resp-1", responsesTestBody, fixture.claims()))
	require.Equal(t, http.StatusOK, recResp.Code, recResp.Body.String())
	assert.Contains(t, recResp.Body.String(), "resp-ok")
	var callResp model.ProductModelCall
	require.NoError(t, model.DB.Take(&callResp, "call_id = ?", recResp.Header().Get("X-Product-Call-Id")).Error)
	assert.Equal(t, model.ProductCallConfirmed, callResp.State)
	assert.Equal(t, "byok", callResp.BillingMode)
	assert.EqualValues(t, 14, *callResp.InputTokens)
	assert.EqualValues(t, 8, *callResp.OutputTokens)

	// Stream /product/v1/responses -> Anthropic /v1/messages -> confirmed usage.
	streamRespBody := strings.TrimSuffix(responsesTestBody, "}") + `,"stream":true}`
	recStreamResp := httptest.NewRecorder()
	engine.ServeHTTP(recStreamResp, fixture.requestPath(t, controller.ProductResponsesPath, "anth-resp-stream", streamRespBody, fixture.claims()))
	require.Equal(t, http.StatusOK, recStreamResp.Code, recStreamResp.Body.String())
	assert.Contains(t, recStreamResp.Body.String(), "response.completed")
	var callStreamResp model.ProductModelCall
	require.NoError(t, model.DB.Take(&callStreamResp, "call_id = ?", recStreamResp.Header().Get("X-Product-Call-Id")).Error)
	assert.Equal(t, model.ProductCallConfirmed, callStreamResp.State)
	assert.EqualValues(t, 12, *callStreamResp.InputTokens)
	assert.EqualValues(t, 6, *callStreamResp.OutputTokens)

	// Missing encryption key at runtime fails closed (503) and NEVER falls back to platform channel.
	t.Setenv("PRODUCT_BYOK_ENCRYPTION_KEY", "")
	recNoKey := httptest.NewRecorder()
	engine.ServeHTTP(recNoKey, fixture.request(t, "anth-no-key", relayTestBody, fixture.claims()))
	assert.Equal(t, http.StatusServiceUnavailable, recNoKey.Code)
	assert.Contains(t, recNoKey.Body.String(), "byok_encryption_unavailable")
	assert.Empty(t, h.upstream.captured())
}

func TestProductByokDisabledCreationWithoutAPIKey(t *testing.T) {
	setupByokTestEnv(t)
	h := newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))
	ch := h.install(t, h.newChannel(constant.ChannelTypeOpenAI, "platform-key"))
	fixture := newProductRouteFixture(t, ch.Id, "http://127.0.0.1:1", 10)
	engine, _ := newByokRouterAndProduct(t, fixture)

	// 1. Creating a brand-new disabled binding without apiKey succeeds.
	disabledCreate := map[string]any{
		"productId":      "sample-product",
		"environment":    "test",
		"credentialId":   "cred-disabled-init",
		"baseUrl":        "https://openrouter.ai/api/v1",
		"defaultModel":   "openai/gpt-4o-mini",
		"keyVersion":     1,
		"keyFingerprint": "",
		"status":         "disabled",
		"fallbackPolicy": "platform_pool",
	}
	recCreate := putByokRequest(t, engine, "sample-payer", "openrouter", testByokSyncToken, disabledCreate)
	require.Equal(t, http.StatusOK, recCreate.Code, recCreate.Body.String())
	assert.Contains(t, recCreate.Body.String(), `"relaySyncStatus":"disabled"`)

	var stored model.ProductByokBinding
	require.NoError(t, model.DB.Take(&stored, "billing_account_id = ? AND provider = ?", "sample-payer", "openrouter").Error)
	assert.Equal(t, model.ProductByokStatusDisabled, stored.Status)
	assert.Empty(t, stored.EncryptedAPIKey)

	// 2. Activating without apiKey must fail 400 invalid_byok_request.
	activateNoKey := map[string]any{
		"productId":      "sample-product",
		"environment":    "test",
		"credentialId":   "cred-disabled-init",
		"baseUrl":        "https://openrouter.ai/api/v1",
		"defaultModel":   "openai/gpt-4o-mini",
		"keyVersion":     1,
		"keyFingerprint": "",
		"status":         "active",
		"fallbackPolicy": "platform_pool",
	}
	recActivateNoKey := putByokRequest(t, engine, "sample-payer", "openrouter", testByokSyncToken, activateNoKey)
	assert.Equal(t, http.StatusBadRequest, recActivateNoKey.Code, recActivateNoKey.Body.String())
	assert.Contains(t, recActivateNoKey.Body.String(), "invalid_byok_request")

	// 3. Activating with apiKey succeeds and encrypts key at rest.
	activateNoKey["apiKey"] = "sk-or-activated"
	activateNoKey["keyFingerprint"] = "sha256:or1"
	recActivateWithKey := putByokRequest(t, engine, "sample-payer", "openrouter", testByokSyncToken, activateNoKey)
	require.Equal(t, http.StatusOK, recActivateWithKey.Code, recActivateWithKey.Body.String())
	assert.Contains(t, recActivateWithKey.Body.String(), `"relaySyncStatus":"active"`)
	require.NoError(t, model.DB.Take(&stored, "billing_account_id = ? AND provider = ?", "sample-payer", "openrouter").Error)
	plain, err := stored.DecryptAPIKey()
	require.NoError(t, err)
	assert.Equal(t, "sk-or-activated", plain)
}

func TestProductByokDNSRebindingBlockedAtDialTime(t *testing.T) {
	setupByokTestEnv(t)
	h := newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))
	platformCh := h.install(t, h.newChannel(constant.ChannelTypeOpenAI, "platform-secret-key"))
	fixture := newProductRouteFixture(t, platformCh.Id, "http://127.0.0.1:1", 10)
	engine, product := newByokRouterAndProduct(t, fixture)

	// Production SSRF posture: loopback test override OFF.
	product.SetAllowTestLoopbackByok(false)

	// At PUT sync time, rebind.example.com resolves to a public IP so sync passes.
	product.SetByokHostLookupForTest(func(host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	})
	recPut := putByokRequest(t, engine, "sample-payer", "openai", testByokSyncToken, map[string]any{
		"productId":      "sample-product",
		"environment":    "test",
		"credentialId":   "cred-rebind-1",
		"baseUrl":        "https://rebind.example.com:8443/v1",
		"apiKey":         "sk-rebind-secret",
		"keyVersion":     1,
		"keyFingerprint": "sha256:rb1",
		"status":         "active",
		"fallbackPolicy": "platform_pool",
	})
	require.Equal(t, http.StatusOK, recPut.Code, recPut.Body.String())

	// Spin up a local TLS server on loopback to prove the dialer blocks BEFORE connecting.
	var loopbackHits atomic.Int32
	loopbackSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		loopbackHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(loopbackSrv.Close)

	for _, rebindIP := range []string{"127.0.0.1", "169.254.169.254"} {
		t.Run("rebind_"+rebindIP, func(t *testing.T) {
			var dialLookupCalled atomic.Bool
			product.SetByokDialResolverForTest(func(_ context.Context, host string) ([]net.IPAddr, error) {
				dialLookupCalled.Store(true)
				return []net.IPAddr{{IP: net.ParseIP(rebindIP)}}, nil
			})
			rec := httptest.NewRecorder()
			engine.ServeHTTP(rec, fixture.request(t, "rebind-"+rebindIP, relayTestBody, fixture.claims()))
			assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
			assert.True(t, dialLookupCalled.Load(), "dial-time resolver must be invoked")
			assert.Zero(t, loopbackHits.Load(), "rebound private IP must never be dialed")
			assert.Empty(t, h.upstream.captured(), "SSRF-blocked BYOK must never fall back to platform channel")
		})
	}
}

func TestProductByokClaudeProviderUsageEvidence(t *testing.T) {
	setupByokTestEnv(t)
	h := newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))
	platform := h.install(t, h.newChannel(constant.ChannelTypeOpenAI, "platform-secret-key"))
	fixture := newProductRouteFixture(t, platform.Id, "http://127.0.0.1:1", 100)
	engine, _ := newByokRouterAndProduct(t, fixture)
	claude := newFakeUpstream(t)
	const requested, served = "claude-3-5-sonnet-latest", "claude-3-5-sonnet-20241022"
	require.Equal(t, http.StatusOK, putByokRequest(t, engine, "sample-payer", "anthropic", testByokSyncToken, map[string]any{
		"productId": "sample-product", "environment": "test", "credentialId": "cred-evidence",
		"baseUrl": claude.URL, "apiKey": "sk-ant-evidence", "defaultModel": requested, "keyVersion": 1, "status": "active",
	}).Code)
	n := common.GetPointer[int64]

	for name, tc := range map[string]struct {
		usage       string // non-stream usage; empty means a stream of start and deltas
		start       string
		deltas      []string
		want        string
		read, write *int64
		input       int64
	}{
		"json with ttl split": {
			usage: `{"input_tokens":10,"output_tokens":6,"cache_read_input_tokens":100,"cache_creation_input_tokens":30,"cache_creation":{"ephemeral_5m_input_tokens":10,"ephemeral_1h_input_tokens":20},"service_tier":"standard"}`,
			want:  `{"input_tokens":10,"output_tokens":6,"cache_read_input_tokens":100,"cache_creation_input_tokens":30,"cache_creation":{"ephemeral_5m_input_tokens":10,"ephemeral_1h_input_tokens":20}}`,
			read:  n(100), write: n(30), input: 140,
		},
		"json with only the split": {
			usage: `{"input_tokens":10,"output_tokens":6,"cache_creation":{"ephemeral_5m_input_tokens":10,"ephemeral_1h_input_tokens":20}}`,
			want:  `{"input_tokens":10,"output_tokens":6,"cache_creation":{"ephemeral_5m_input_tokens":10,"ephemeral_1h_input_tokens":20}}`,
			write: n(30), input: 40,
		},
		"stream keeps the start when a delta reports zero": {
			start:  `{"input_tokens":10,"output_tokens":1,"cache_read_input_tokens":100,"cache_creation_input_tokens":0}`,
			deltas: []string{`{"output_tokens":3}`, `{"output_tokens":6,"cache_read_input_tokens":0}`},
			want:   `{"message_start":{"input_tokens":10,"output_tokens":1,"cache_read_input_tokens":100,"cache_creation_input_tokens":0},"message_delta":{"output_tokens":6,"cache_read_input_tokens":0}}`,
			read:   n(100), write: n(0), input: 110,
		},
		"stream reports cache only in the delta": {
			deltas: []string{`{"input_tokens":10,"output_tokens":6,"cache_read_input_tokens":70,"cache_creation":{"ephemeral_1h_input_tokens":5}}`},
			want:   `{"message_delta":{"input_tokens":10,"output_tokens":6,"cache_read_input_tokens":70,"cache_creation":{"ephemeral_1h_input_tokens":5}}}`,
			read:   n(70), write: n(5), input: 85,
		},
	} {
		for path, body := range map[string]string{controller.ProductChatPath: relayTestBody, controller.ProductResponsesPath: responsesTestBody} {
			t.Run(name+path, func(t *testing.T) {
				claude.respond = func(w http.ResponseWriter, _ int, _ capturedRequest) {
					if tc.usage != "" {
						w.Header().Set("Content-Type", "application/json")
						_, _ = io.WriteString(w, `{"id":"msg_e","type":"message","role":"assistant","model":"`+served+`","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":`+tc.usage+`}`)
						return
					}
					w.Header().Set("Content-Type", "text/event-stream")
					usage := ""
					if tc.start != "" {
						usage = `,"usage":` + tc.start
					}
					_, _ = io.WriteString(w, `data: {"type":"message_start","message":{"id":"msg_e","type":"message","role":"assistant","model":"`+served+`"`+usage+"}}\n\n"+
						`data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`+"\n\n"+
						`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}`+"\n\n"+
						`data: {"type":"content_block_stop","index":0}`+"\n\n")
					for _, delta := range tc.deltas {
						_, _ = io.WriteString(w, `data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":`+delta+"}\n\n")
					}
					_, _ = io.WriteString(w, `data: {"type":"message_stop"}`+"\n\n")
				}
				if tc.usage == "" {
					body = strings.TrimSuffix(body, "}") + `,"stream":true}`
				}
				call := storedProductCall(t, fixture.postPath(t, engine, path, strings.ReplaceAll(name+path, " ", "-"), body))

				assert.Equal(t, model.ProductCallConfirmed, call.State)
				assertProductEvidence(t, call, productEvidenceWant{usage: tc.want, status: "stored", model: served, cacheRead: tc.read, cacheWrite: tc.write})
				assert.Equal(t, requested, call.UpstreamModel)
				assert.Equal(t, &tc.input, call.InputTokens)
				assert.Nil(t, call.ChannelKeyIndex)
				assertProductSends(t, call, 1, 0)
			})
		}
	}
}
