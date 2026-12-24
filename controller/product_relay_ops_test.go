package controller

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/model"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

const testOpsSyncToken = "test-ops-sync-token-0001"

func setupOpsTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	prevDB := model.DB
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&model.ProductModelCall{}, &model.Channel{}))
	model.DB = db
	t.Cleanup(func() {
		model.DB = prevDB
		if sqlDB, sqlErr := db.DB(); sqlErr == nil {
			_ = sqlDB.Close()
		}
	})
	return db
}

func newOpsTestEngine() *gin.Engine {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	var relay *ProductRelay
	engine.GET(ProductRelayCallsPath, relay.ListCalls)
	engine.GET(ProductRelayChannelsPath, relay.ListChannels)
	return engine
}

func doOpsGet(engine *gin.Engine, target, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	return rec
}

func int64Ptr(v int64) *int64 { return &v }

func strPtr(v string) *string { return &v }

func TestProductRelayOpsAuth(t *testing.T) {
	setupOpsTestDB(t)
	engine := newOpsTestEngine()

	// Unconfigured token -> 503
	t.Setenv("PRODUCT_RELAY_BYOK_SYNC_TOKEN", "")
	assert.Equal(t, http.StatusServiceUnavailable, doOpsGet(engine, ProductRelayCallsPath+"?productIds=prod-1", "any").Code)
	assert.Equal(t, http.StatusServiceUnavailable, doOpsGet(engine, ProductRelayChannelsPath, "any").Code)

	// Missing or wrong token -> 401
	t.Setenv("PRODUCT_RELAY_BYOK_SYNC_TOKEN", testOpsSyncToken)
	assert.Equal(t, http.StatusUnauthorized, doOpsGet(engine, ProductRelayCallsPath+"?productIds=prod-1", "").Code)
	assert.Equal(t, http.StatusUnauthorized, doOpsGet(engine, ProductRelayCallsPath+"?productIds=prod-1", "wrong-token").Code)
	assert.Equal(t, http.StatusUnauthorized, doOpsGet(engine, ProductRelayChannelsPath, "").Code)
	assert.Equal(t, http.StatusUnauthorized, doOpsGet(engine, ProductRelayChannelsPath, "wrong-token").Code)
}

func TestProductRelayListCallsValidation(t *testing.T) {
	setupOpsTestDB(t)
	t.Setenv("PRODUCT_RELAY_BYOK_SYNC_TOKEN", testOpsSyncToken)
	engine := newOpsTestEngine()

	// Missing productIds -> 400
	assert.Equal(t, http.StatusBadRequest, doOpsGet(engine, ProductRelayCallsPath, testOpsSyncToken).Code)
	assert.Equal(t, http.StatusBadRequest, doOpsGet(engine, ProductRelayCallsPath+"?productIds=", testOpsSyncToken).Code)
	assert.Equal(t, http.StatusBadRequest, doOpsGet(engine, ProductRelayCallsPath+"?productIds=%20,%20", testOpsSyncToken).Code)

	// Invalid productId characters -> 400
	assert.Equal(t, http.StatusBadRequest, doOpsGet(engine, ProductRelayCallsPath+"?productIds=prod-1,bad%20id", testOpsSyncToken).Code)

	// More than 50 distinct productIds -> 400
	tooMany := make([]string, 0, 51)
	for i := 1; i <= 51; i++ {
		tooMany = append(tooMany, fmt.Sprintf("prod-%d", i))
	}
	assert.Equal(t, http.StatusBadRequest, doOpsGet(engine, ProductRelayCallsPath+"?productIds="+strings.Join(tooMany, ","), testOpsSyncToken).Code)

	// Exactly 50 distinct productIds (even with duplicates making 52 raw entries) -> 200
	fifty := append(tooMany[:50], "prod-1", "prod-2")
	rec := doOpsGet(engine, ProductRelayCallsPath+"?productIds="+strings.Join(fifty, ","), testOpsSyncToken)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	// Invalid source -> 400
	assert.Equal(t, http.StatusBadRequest, doOpsGet(engine, ProductRelayCallsPath+"?productIds=prod-1&source=invalid", testOpsSyncToken).Code)

	// Invalid limit -> 400
	for _, badLimit := range []string{"0", "-1", "201", "abc"} {
		assert.Equal(t, http.StatusBadRequest, doOpsGet(engine, ProductRelayCallsPath+"?productIds=prod-1&limit="+badLimit, testOpsSyncToken).Code, "limit=%s", badLimit)
	}
}

func TestProductRelayListCallsFilteringLatencyAndStatus(t *testing.T) {
	db := setupOpsTestDB(t)
	t.Setenv("PRODUCT_RELAY_BYOK_SYNC_TOKEN", testOpsSyncToken)
	engine := newOpsTestEngine()

	// Seed calls across hosted (empty billing_mode), byok, multiple states, and latency edge cases.
	// Note: CreatedAt is milliseconds, FinishedAt is seconds.
	calls := []model.ProductModelCall{
		{
			CallID:        "call-hosted-ok",
			AttemptID:     "att-1",
			RequestHash:   "hash-1",
			ProductID:     "prod-a",
			Environment:   "prod",
			ProductUserID: "user-1",
			Model:         "gpt-4o",
			BillingMode:   "", // hosted has empty billing_mode
			ByokProvider:  "",
			State:         "settled",
			InputTokens:   int64Ptr(120),
			OutputTokens:  int64Ptr(45),
			CreatedAt:     1700000000250, // ms
			FinishedAt:    1700000002,    // s -> 1700000002000 ms => latency 1750 ms
		},
		{
			CallID:        "call-byok-fail",
			AttemptID:     "att-2",
			RequestHash:   "hash-2",
			ProductID:     "prod-a",
			Environment:   "prod",
			ProductUserID: "user-2",
			Model:         "claude-3-5-sonnet",
			BillingMode:   "byok",
			ByokProvider:  "anthropic",
			State:         "failed",
			InputTokens:   int64Ptr(80),
			OutputTokens:  int64Ptr(0),
			CreatedAt:     1700000010800, // ms
			FinishedAt:    1700000010,    // s -> 1700000010000 ms < CreatedAt => clamped to 0 ms
		},
		{
			CallID:        "call-hosted-inflight",
			AttemptID:     "att-3",
			RequestHash:   "hash-3",
			ProductID:     "prod-b",
			Environment:   "prod",
			ProductUserID: "user-3",
			Model:         "gpt-4o-mini",
			BillingMode:   "",
			ByokProvider:  "",
			State:         model.ProductCallInFlight,
			CreatedAt:     1700000020000,
			FinishedAt:    0, // unfinished => latency 0
		},
		{
			CallID:        "call-other-product",
			AttemptID:     "att-4",
			RequestHash:   "hash-4",
			ProductID:     "prod-other",
			Environment:   "prod",
			ProductUserID: "user-4",
			Model:         "gpt-4o",
			BillingMode:   "",
			State:         "completed",
			CreatedAt:     1700000030000,
			FinishedAt:    1700000031,
		},
	}
	for i := range calls {
		require.NoError(t, db.Create(&calls[i]).Error)
	}

	// 1. source=all (default) for prod-a,prod-b -> ordered by created_at DESC, excludes prod-other.
	rec := doOpsGet(engine, ProductRelayCallsPath+"?productIds=prod-a,prod-b", testOpsSyncToken)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var allResp struct {
		LogsStatus string           `json:"logsStatus"`
		Items      []map[string]any `json:"items"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &allResp))
	assert.Equal(t, "ok", allResp.LogsStatus)
	require.Len(t, allResp.Items, 3)

	// Newest first: call-hosted-inflight, call-byok-fail, call-hosted-ok
	assert.Equal(t, "call-hosted-inflight", allResp.Items[0]["id"])
	assert.Equal(t, "hosted", allResp.Items[0]["source"])
	assert.Equal(t, float64(0), allResp.Items[0]["latencyMs"])
	assert.Equal(t, float64(202), allResp.Items[0]["httpStatus"])
	_, hasProvider := allResp.Items[0]["provider"]
	assert.False(t, hasProvider, "empty provider must be omitted")
	costVal, hasCost := allResp.Items[0]["costUsd"]
	assert.True(t, hasCost, "costUsd key must be present")
	assert.Nil(t, costVal, "costUsd must be null")

	assert.Equal(t, "call-byok-fail", allResp.Items[1]["id"])
	assert.Equal(t, "byok", allResp.Items[1]["source"])
	assert.Equal(t, "anthropic", allResp.Items[1]["provider"])
	assert.Equal(t, float64(0), allResp.Items[1]["latencyMs"])
	assert.Equal(t, float64(502), allResp.Items[1]["httpStatus"])

	assert.Equal(t, "call-hosted-ok", allResp.Items[2]["id"])
	assert.Equal(t, "prod-a", allResp.Items[2]["externalRcpProductId"])
	assert.Equal(t, "user-1", allResp.Items[2]["productUserId"])
	assert.Equal(t, "gpt-4o", allResp.Items[2]["model"])
	assert.Equal(t, float64(120), allResp.Items[2]["inputTokens"])
	assert.Equal(t, float64(45), allResp.Items[2]["outputTokens"])
	assert.Equal(t, float64(0), allResp.Items[2]["cachedInputTokens"])
	assert.Equal(t, "hosted", allResp.Items[2]["source"])
	assert.Equal(t, float64(1750), allResp.Items[2]["latencyMs"])
	assert.Equal(t, float64(200), allResp.Items[2]["httpStatus"])
	assert.Equal(t, "2023-11-14T22:13:20.25Z", allResp.Items[2]["timestamp"])

	// 2. source=hosted must match empty billing_mode and exclude byok.
	hostedRec := doOpsGet(engine, ProductRelayCallsPath+"?productIds=prod-a,prod-b&source=hosted", testOpsSyncToken)
	require.Equal(t, http.StatusOK, hostedRec.Code, hostedRec.Body.String())
	var hostedResp struct {
		Items []productRelayCallItem `json:"items"`
	}
	require.NoError(t, json.Unmarshal(hostedRec.Body.Bytes(), &hostedResp))
	require.Len(t, hostedResp.Items, 2)
	assert.Equal(t, "call-hosted-inflight", hostedResp.Items[0].ID)
	assert.Equal(t, "call-hosted-ok", hostedResp.Items[1].ID)

	// 3. source=byok must match only billing_mode='byok'.
	byokRec := doOpsGet(engine, ProductRelayCallsPath+"?productIds=prod-a,prod-b&source=byok", testOpsSyncToken)
	require.Equal(t, http.StatusOK, byokRec.Code, byokRec.Body.String())
	var byokResp struct {
		Items []productRelayCallItem `json:"items"`
	}
	require.NoError(t, json.Unmarshal(byokRec.Body.Bytes(), &byokResp))
	require.Len(t, byokResp.Items, 1)
	assert.Equal(t, "call-byok-fail", byokResp.Items[0].ID)
	assert.Equal(t, "byok", byokResp.Items[0].Source)

	// 4. limit is respected.
	limitRec := doOpsGet(engine, ProductRelayCallsPath+"?productIds=prod-a,prod-b&limit=1", testOpsSyncToken)
	require.Equal(t, http.StatusOK, limitRec.Code)
	var limitResp struct {
		Items []productRelayCallItem `json:"items"`
	}
	require.NoError(t, json.Unmarshal(limitRec.Body.Bytes(), &limitResp))
	require.Len(t, limitResp.Items, 1)
	assert.Equal(t, "call-hosted-inflight", limitResp.Items[0].ID)
}

func TestProductRelayCorrelationAndTraceFiltering(t *testing.T) {
	db := setupOpsTestDB(t)
	t.Setenv("PRODUCT_RELAY_BYOK_SYNC_TOKEN", testOpsSyncToken)
	engine := newOpsTestEngine()

	// Helper unit assertions for header extraction and W3C traceparent parsing.
	assert.Equal(t, "corr_abc.123:x-y", parseProductTraceIdentifier(" corr_abc.123:x-y "))
	assert.Equal(t, "", parseProductTraceIdentifier("bad value with space"))
	assert.Equal(t, "", parseProductTraceIdentifier("bad\r\nid"))
	assert.Equal(t, "", parseProductTraceIdentifier(strings.Repeat("a", 129)))
	assert.Equal(t, "0af7651916cd43dd8448eb211c80319c", parseTraceparentTraceID("00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"))
	assert.Equal(t, "", parseTraceparentTraceID("00-00000000000000000000000000000000-b7ad6b7169203331-01"))
	assert.Equal(t, "", parseTraceparentTraceID("ff-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"))
	assert.Equal(t, "", parseTraceparentTraceID("malformed"))

	headers := http.Header{}
	headers.Set("X-Trace-Id", "explicit-trace-1")
	headers.Set("traceparent", "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
	assert.Equal(t, "explicit-trace-1", extractTraceIDFromHeaders(headers))

	// Explicit invalid, empty, or duplicated X-Trace-Id must NOT silently fall back to traceparent.
	headers.Set("X-Trace-Id", "invalid trace id with spaces")
	assert.Equal(t, "", extractTraceIDFromHeaders(headers), "invalid X-Trace-Id must not fall back to traceparent")
	headers.Set("X-Trace-Id", "   ")
	assert.Equal(t, "", extractTraceIDFromHeaders(headers), "explicit blank X-Trace-Id must not fall back to traceparent")
	headers.Del("X-Trace-Id")
	headers.Add("X-Trace-Id", "trace-1")
	headers.Add("X-Trace-Id", "trace-2")
	assert.Equal(t, "", extractTraceIDFromHeaders(headers), "duplicate X-Trace-Id must not fall back to traceparent")

	// When X-Trace-Id header is absent, traceparent is used.
	headers.Del("X-Trace-Id")
	assert.Equal(t, "0af7651916cd43dd8448eb211c80319c", extractTraceIDFromHeaders(headers))
	headers.Add("X-Correlation-Id", "corr-1")
	headers.Add("X-Correlation-Id", "corr-2")
	assert.Equal(t, "", extractSingleHeaderID(headers, productCorrelationIDHeader), "duplicate headers must be rejected")

	calls := []model.ProductModelCall{
		{
			CallID:        "call-corr-1",
			AttemptID:     "att-c1",
			RequestHash:   "hash-c1",
			ProductID:     "prod-a",
			Environment:   "prod",
			CorrelationID: "corr-shared-1",
			TraceID:       "0af7651916cd43dd8448eb211c80319c",
			ProductUserID: "user-1",
			Model:         "gpt-4o",
			State:         "settled",
			InputTokens:   int64Ptr(10),
			OutputTokens:  int64Ptr(5),
			CreatedAt:     1700000050000,
			FinishedAt:    1700000051,
		},
		{
			CallID:        "call-corr-other-tenant",
			AttemptID:     "att-c2",
			RequestHash:   "hash-c2",
			ProductID:     "prod-secret",
			Environment:   "prod",
			CorrelationID: "corr-shared-1",
			TraceID:       "0af7651916cd43dd8448eb211c80319c",
			ProductUserID: "user-9",
			Model:         "gpt-4o",
			State:         "settled",
			CreatedAt:     1700000060000,
			FinishedAt:    1700000061,
		},
		{
			CallID:        "call-corr-staging",
			AttemptID:     "att-c4",
			RequestHash:   "hash-c4",
			ProductID:     "prod-a",
			Environment:   "staging",
			CorrelationID: "corr-shared-1",
			TraceID:       "0af7651916cd43dd8448eb211c80319c",
			ProductUserID: "user-1",
			Model:         "gpt-4o",
			State:         "settled",
			InputTokens:   int64Ptr(12),
			OutputTokens:  int64Ptr(6),
			CreatedAt:     1700000055000,
			FinishedAt:    1700000056,
		},
		{
			CallID:        "call-corr-empty",
			AttemptID:     "att-c3",
			RequestHash:   "hash-c3",
			ProductID:     "prod-a",
			Environment:   "prod",
			ProductUserID: "user-2",
			Model:         "gpt-4o-mini",
			State:         "settled",
			CreatedAt:     1700000040000,
			FinishedAt:    1700000041,
		},
	}
	for i := range calls {
		require.NoError(t, db.Create(&calls[i]).Error)
	}

	// Reject malformed environment / correlationId / traceId query params -> 400
	assert.Equal(t, http.StatusBadRequest, doOpsGet(engine, ProductRelayCallsPath+"?productIds=prod-a&environment=bad%20env", testOpsSyncToken).Code)
	assert.Equal(t, http.StatusBadRequest, doOpsGet(engine, ProductRelayCallsPath+"?productIds=prod-a&correlationId=bad%20id", testOpsSyncToken).Code)
	assert.Equal(t, http.StatusBadRequest, doOpsGet(engine, ProductRelayCallsPath+"?productIds=prod-a&traceId=bad/id", testOpsSyncToken).Code)

	// Filter by environment + correlationId isolates staging vs prod calls even when productId & correlationId match
	prodRec := doOpsGet(engine, ProductRelayCallsPath+"?productIds=prod-a&environment=prod&correlationId=corr-shared-1", testOpsSyncToken)
	require.Equal(t, http.StatusOK, prodRec.Code, prodRec.Body.String())
	var prodResp struct {
		LogsStatus                string                 `json:"logsStatus"`
		CorrelationIndexSupported bool                   `json:"correlationIndexSupported"`
		Items                     []productRelayCallItem `json:"items"`
	}
	require.NoError(t, json.Unmarshal(prodRec.Body.Bytes(), &prodResp))
	assert.Equal(t, "ok", prodResp.LogsStatus)
	assert.True(t, prodResp.CorrelationIndexSupported)
	require.Len(t, prodResp.Items, 1)
	assert.Equal(t, "call-corr-1", prodResp.Items[0].ID)
	assert.Equal(t, "prod", prodResp.Items[0].Environment)
	assert.Equal(t, "corr-shared-1", prodResp.Items[0].CorrelationID)
	assert.Equal(t, "0af7651916cd43dd8448eb211c80319c", prodResp.Items[0].TraceID)

	stagingRec := doOpsGet(engine, ProductRelayCallsPath+"?productIds=prod-a&environment=staging&correlationId=corr-shared-1", testOpsSyncToken)
	require.Equal(t, http.StatusOK, stagingRec.Code, stagingRec.Body.String())
	var stagingResp struct {
		Items []productRelayCallItem `json:"items"`
	}
	require.NoError(t, json.Unmarshal(stagingRec.Body.Bytes(), &stagingResp))
	require.Len(t, stagingResp.Items, 1)
	assert.Equal(t, "call-corr-staging", stagingResp.Items[0].ID)
	assert.Equal(t, "staging", stagingResp.Items[0].Environment)

	// Filter by traceId + environment returns only matching tenant + environment call
	traceRec := doOpsGet(engine, ProductRelayCallsPath+"?productIds=prod-a&environment=prod&traceId=0af7651916cd43dd8448eb211c80319c", testOpsSyncToken)
	require.Equal(t, http.StatusOK, traceRec.Code, traceRec.Body.String())
	var traceResp struct {
		Items []productRelayCallItem `json:"items"`
	}
	require.NoError(t, json.Unmarshal(traceRec.Body.Bytes(), &traceResp))
	require.Len(t, traceResp.Items, 1)
	assert.Equal(t, "call-corr-1", traceResp.Items[0].ID)

	// Empty correlationId/traceId fields are omitted from JSON for backward compatibility
	rawAll := doOpsGet(engine, ProductRelayCallsPath+"?productIds=prod-a&environment=prod", testOpsSyncToken)
	require.Equal(t, http.StatusOK, rawAll.Code)
	var allMap struct {
		CorrelationIndexSupported bool             `json:"correlationIndexSupported"`
		Items                     []map[string]any `json:"items"`
	}
	require.NoError(t, json.Unmarshal(rawAll.Body.Bytes(), &allMap))
	assert.True(t, allMap.CorrelationIndexSupported)
	require.Len(t, allMap.Items, 2)
	_, hasCorr := allMap.Items[1]["correlationId"]
	_, hasTrace := allMap.Items[1]["traceId"]
	assert.False(t, hasCorr)
	assert.False(t, hasTrace)
}

func TestProductRelayListChannelsRedactsSensitiveFieldsAndBuildsRoutes(t *testing.T) {
	db := setupOpsTestDB(t)
	t.Setenv("PRODUCT_RELAY_BYOK_SYNC_TOKEN", testOpsSyncToken)
	engine := newOpsTestEngine()

	ch1 := model.Channel{
		Id:             1,
		Name:           "internal-openai-secret-name",
		Type:           constant.ChannelTypeOpenAI,
		Status:         common.ChannelStatusEnabled,
		Models:         "gpt-4o,gpt-4o-mini",
		ResponseTime:   420,
		Key:            "sk-super-secret-upstream-key-111",
		BaseURL:        strPtr("https://secret-upstream-1.internal.example.com/v1"),
		Other:          "secret-other-value",
		Setting:        strPtr(`{"secret_setting":"do-not-leak"}`),
		HeaderOverride: strPtr(`{"X-Secret-Header":"top-secret"}`),
		ParamOverride:  strPtr(`{"secret_param":"hidden"}`),
		ChannelInfo: model.ChannelInfo{
			IsMultiKey:   true,
			MultiKeySize: 3,
		},
	}
	ch2 := model.Channel{
		Id:           2,
		Name:         "internal-anthropic-degraded",
		Type:         constant.ChannelTypeAnthropic,
		Status:       common.ChannelStatusEnabled,
		Models:       "gpt-4o,claude-3-5-sonnet",
		ResponseTime: 6500, // degraded
		Key:          "sk-ant-secret-key-222",
		BaseURL:      strPtr("https://secret-upstream-2.internal.example.com"),
	}
	ch3 := model.Channel{
		Id:           3,
		Name:         "internal-disabled-gemini",
		Type:         constant.ChannelTypeGemini,
		Status:       common.ChannelStatusManuallyDisabled,
		Models:       "gemini-2.5-pro,gpt-4o",
		ResponseTime: 100,
		Key:          "AIza-secret-key-333",
		BaseURL:      strPtr("https://secret-upstream-3.internal.example.com"),
	}
	require.NoError(t, db.Create(&ch1).Error)
	require.NoError(t, db.Create(&ch2).Error)
	require.NoError(t, db.Create(&ch3).Error)

	rec := doOpsGet(engine, ProductRelayChannelsPath, testOpsSyncToken)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	rawBody := rec.Body.String()
	// Assert no sensitive column names or values appear anywhere in the response.
	for _, forbidden := range []string{
		"sk-super-secret-upstream-key-111",
		"sk-ant-secret-key-222",
		"AIza-secret-key-333",
		"secret-upstream-1.internal.example.com",
		"secret-upstream-2.internal.example.com",
		"secret-upstream-3.internal.example.com",
		"secret-other-value",
		"do-not-leak",
		"top-secret",
		"hidden",
		"internal-openai-secret-name",
		`"key"`,
		`"base_url"`,
		`"other"`,
		`"setting"`,
		`"header_override"`,
		`"param_override"`,
		`"channel_info"`,
	} {
		assert.NotContains(t, rawBody, forbidden, "channels response must not leak %q", forbidden)
	}

	var resp struct {
		ChannelsStatus string                    `json:"channelsStatus"`
		Channels       []productRelayChannelItem `json:"channels"`
		Routes         []productRelayRouteItem   `json:"routes"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "ok", resp.ChannelsStatus)

	require.Len(t, resp.Channels, 3)
	assert.Equal(t, productRelayChannelItem{
		ID:         "ch-1",
		Kind:       "OpenAI",
		ModelCount: 2,
		Health:     "healthy",
		Enabled:    true,
	}, resp.Channels[0])
	assert.Equal(t, productRelayChannelItem{
		ID:         "ch-2",
		Kind:       "Anthropic",
		ModelCount: 2,
		Health:     "degraded",
		Enabled:    true,
	}, resp.Channels[1])
	assert.Equal(t, productRelayChannelItem{
		ID:         "ch-3",
		Kind:       "Gemini",
		ModelCount: 2,
		Health:     "disabled",
		Enabled:    false,
	}, resp.Channels[2])

	// Routes must only include enabled channels (ch-1, ch-2), sorted by model.
	// gemini-2.5-pro is only on disabled ch-3, so it must not appear.
	assert.Equal(t, []productRelayRouteItem{
		{Model: "claude-3-5-sonnet", PrimaryChannelID: "ch-2"},
		{Model: "gpt-4o", PrimaryChannelID: "ch-1", FallbackChannelID: "ch-2"},
		{Model: "gpt-4o-mini", PrimaryChannelID: "ch-1"},
	}, resp.Routes)
}
