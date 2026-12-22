package router

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/controller"
	"github.com/QuantumNous/new-api/model"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestSetProductRelayRouterMountsReadOnlyOpsEndpoints(t *testing.T) {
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

	const syncToken = "router-ops-sync-token"
	t.Setenv("PRODUCT_RELAY_BYOK_SYNC_TOKEN", syncToken)

	inTok := int64(10)
	outTok := int64(20)
	require.NoError(t, db.Create(&model.ProductModelCall{
		CallID:        "router-call-1",
		AttemptID:     "router-att-1",
		RequestHash:   "router-hash-1",
		ProductID:     "creekkit",
		Environment:   "prod",
		ProductUserID: "u-1",
		Model:         "gpt-4o",
		BillingMode:   "",
		State:         "succeeded",
		InputTokens:   &inTok,
		OutputTokens:  &outTok,
		CreatedAt:     1700000100500,
		FinishedAt:    1700000102,
	}).Error)
	baseURL := "https://private-upstream.example.internal"
	require.NoError(t, db.Create(&model.Channel{
		Id:           7,
		Name:         "private-channel",
		Type:         constant.ChannelTypeOpenAI,
		Status:       common.ChannelStatusEnabled,
		Models:       "gpt-4o",
		ResponseTime: 250,
		Key:          "sk-router-secret-key",
		BaseURL:      &baseURL,
	}).Error)

	gin.SetMode(gin.TestMode)
	engine := gin.New()
	SetProductRelayRouter(engine, nil)

	// 1. Unauthorized without token
	unauthReq := httptest.NewRequest(http.MethodGet, controller.ProductRelayCallsPath+"?productIds=creekkit", nil)
	unauthRec := httptest.NewRecorder()
	engine.ServeHTTP(unauthRec, unauthReq)
	assert.Equal(t, http.StatusUnauthorized, unauthRec.Code)

	// 2. GET /internal/v1/product-relay/calls
	callsReq := httptest.NewRequest(http.MethodGet, controller.ProductRelayCallsPath+"?productIds=creekkit&source=hosted", nil)
	callsReq.Header.Set("Authorization", "Bearer "+syncToken)
	callsRec := httptest.NewRecorder()
	engine.ServeHTTP(callsRec, callsReq)
	require.Equal(t, http.StatusOK, callsRec.Code, callsRec.Body.String())

	var callsResp struct {
		LogsStatus string `json:"logsStatus"`
		Items      []struct {
			ID         string `json:"id"`
			Source     string `json:"source"`
			LatencyMs  int64  `json:"latencyMs"`
			HTTPStatus int    `json:"httpStatus"`
		} `json:"items"`
	}
	require.NoError(t, json.Unmarshal(callsRec.Body.Bytes(), &callsResp))
	assert.Equal(t, "ok", callsResp.LogsStatus)
	require.Len(t, callsResp.Items, 1)
	assert.Equal(t, "router-call-1", callsResp.Items[0].ID)
	assert.Equal(t, "hosted", callsResp.Items[0].Source)
	assert.Equal(t, int64(1500), callsResp.Items[0].LatencyMs)
	assert.Equal(t, http.StatusOK, callsResp.Items[0].HTTPStatus)

	// 3. GET /internal/v1/product-relay/channels
	chReq := httptest.NewRequest(http.MethodGet, controller.ProductRelayChannelsPath, nil)
	chReq.Header.Set("Authorization", "Bearer "+syncToken)
	chRec := httptest.NewRecorder()
	engine.ServeHTTP(chRec, chReq)
	require.Equal(t, http.StatusOK, chRec.Code, chRec.Body.String())
	assert.NotContains(t, chRec.Body.String(), "sk-router-secret-key")
	assert.NotContains(t, chRec.Body.String(), "private-upstream.example.internal")
	assert.Contains(t, chRec.Body.String(), `"channelsStatus":"ok"`)
	assert.Contains(t, chRec.Body.String(), `"id":"ch-7"`)
}
