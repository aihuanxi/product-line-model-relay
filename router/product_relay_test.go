package router

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/controller"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/relaykit/dto"
	"github.com/QuantumNous/new-api/service"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/samber/lo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProductModelRoute(t *testing.T) {
	h := newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))
	channel := h.newChannel(constant.ChannelTypeOpenAI, "fake-upstream-key")
	channel.HeaderOverride = common.GetPointer(`{"*":""}`)
	h.install(t, channel)
	fixture := newProductRouteFixture(t, channel.Id, "http://127.0.0.1:1", 10)
	engine := fixture.router(t)

	jsonReply := fixture.post(t, engine, "json", relayTestBody)
	require.Equal(t, http.StatusOK, jsonReply.Code, jsonReply.Body.String())
	assert.Contains(t, jsonReply.Body.String(), `"content":"hi"`)

	streamBody := strings.TrimSuffix(relayTestBody, "}") + `,"stream":true,"stream_options":{"include_usage":false}}`
	sseReply := fixture.post(t, engine, "sse", streamBody)
	require.Equal(t, http.StatusOK, sseReply.Code, sseReply.Body.String())
	assert.Contains(t, sseReply.Body.String(), `"content":"hi"`)
	assert.Contains(t, sseReply.Body.String(), "data: [DONE]")
	assert.NotContains(t, sseReply.Body.String(), `"total_tokens":3000`)

	captured := h.upstream.captured()
	require.Len(t, captured, 2)
	for _, upstream := range captured {
		assert.Equal(t, http.MethodPost, upstream.Method)
		assert.Equal(t, "/v1/chat/completions", upstream.URL)
		assert.Equal(t, "Bearer fake-upstream-key", upstream.Header.Get("Authorization"))
		for _, header := range []string{"X-Api-Key", "X-Huanxi-Instance-Credential", "Idempotency-Key", "Cookie"} {
			assert.Empty(t, upstream.Header.Get(header))
		}
	}
	assert.Contains(t, captured[1].Body, `"include_usage":true`)

	for _, test := range []struct {
		name   string
		change func(jwt.MapClaims)
	}{
		{"wrong audience", func(claims jwt.MapClaims) { claims["aud"] = "tool-sandbox" }},
		{"multiple audiences", func(claims jwt.MapClaims) { claims["aud"] = []string{"model-relay", "tool-sandbox"} }},
		{"wrong issuer", func(claims jwt.MapClaims) { claims["iss"] = "untrusted" }},
		{"wrong environment", func(claims jwt.MapClaims) { claims["environment"] = "other" }},
		{"wrong product", func(claims jwt.MapClaims) { claims["productId"] = "other" }},
		{"wrong instance credential", func(claims jwt.MapClaims) { claims["runtimeInstanceId"] = "instance-2" }},
		{"expired", func(claims jwt.MapClaims) { claims["exp"] = time.Now().Add(-time.Second).Unix() }},
		{"future issuance outside clock allowance", func(claims jwt.MapClaims) { claims["iat"] = time.Now().Add(10 * time.Second).Unix() }},
		{"future validity", func(claims jwt.MapClaims) { claims["nbf"] = time.Now().Add(time.Minute).Unix() }},
		{"missing payer", func(claims jwt.MapClaims) { delete(claims, "billingAccountId") }},
		{"missing organization workspace", func(claims jwt.MapClaims) { delete(claims, "workspaceId") }},
		{"missing issuance ID", func(claims jwt.MapClaims) { delete(claims, "jti") }},
		{"missing token expiry", func(claims jwt.MapClaims) { delete(claims, "exp") }},
	} {
		t.Run(test.name, func(t *testing.T) {
			claims := fixture.claims()
			test.change(claims)
			req := fixture.request(t, "denied", relayTestBody, claims)
			response := httptest.NewRecorder()
			engine.ServeHTTP(response, req)
			assert.Equal(t, http.StatusUnauthorized, response.Code, response.Body.String())
		})
	}

	signedRequest := fixture.request(t, "missing-instance-credential", relayTestBody, fixture.claims())
	signedRequest.Header.Del("X-Huanxi-Instance-Credential")
	response := httptest.NewRecorder()
	engine.ServeHTTP(response, signedRequest)
	assert.Equal(t, http.StatusUnauthorized, response.Code)

	req := fixture.request(t, "new-api-key", relayTestBody, fixture.claims())
	req.Header.Set("Authorization", "Bearer "+relayTestToken)
	response = httptest.NewRecorder()
	engine.ServeHTTP(response, req)
	assert.Equal(t, http.StatusUnauthorized, response.Code)

	limited := strings.Replace(relayTestBody, `"max_tokens":32`, `"max_tokens":256`, 1)
	assert.Equal(t, http.StatusBadRequest, fixture.post(t, engine, "output-limit", limited).Code)
	otherModel := strings.Replace(relayTestBody, relayTestModel, "other-model", 1)
	assert.Equal(t, http.StatusForbidden, fixture.post(t, engine, "model-scope", otherModel).Code)

	_, nextKey, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	nextSigner := fixture
	nextSigner.signingKey = nextKey
	retiredAt := time.Now().Add(-time.Second)
	fixture.writeTrust(t, 2, nil, fixture.verificationKey("test-key", &retiredAt), nextSigner.verificationKey("next-key", nil))
	rotated := fixture.router(t)
	for _, test := range []struct {
		name   string
		signer productRouteFixture
		change func(*jwt.Token)
	}{
		{"old key past verification deadline", fixture, func(*jwt.Token) {}},
		{"unknown key", nextSigner, func(token *jwt.Token) { token.Header["kid"] = "unknown" }},
		{"wrong signature for active key", fixture, func(token *jwt.Token) { token.Header["kid"] = "next-key" }},
		{"unsupported critical header", nextSigner, func(token *jwt.Token) {
			token.Header["kid"] = "next-key"
			token.Header["crit"] = []string{"extension"}
			token.Header["extension"] = true
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := test.signer.request(t, "denied", relayTestBody, fixture.claims(), test.change)
			response := httptest.NewRecorder()
			rotated.ServeHTTP(response, req)
			assert.Equal(t, http.StatusUnauthorized, response.Code, response.Body.String())
		})
	}
	response = httptest.NewRecorder()
	claims := fixture.claims()
	claims["iat"] = time.Now().Add(3 * time.Second).Unix()
	rotated.ServeHTTP(response, nextSigner.request(t, "json", relayTestBody, claims, func(token *jwt.Token) {
		token.Header["kid"] = "next-key"
	}))
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	assert.Equal(t, jsonReply.Header().Get("X-Product-Attempt-Id"), response.Header().Get("X-Product-Attempt-Id"))

	fixture.writeTrust(t, 3, []string{"sample-access"})
	assert.Equal(t, http.StatusUnauthorized, fixture.post(t, fixture.router(t), "revoked", relayTestBody).Code)
	require.Len(t, h.upstream.captured(), 2)

	ordinary := h.post(t, "/v1/chat/completions", relayTestBody)
	require.Equal(t, http.StatusOK, ordinary.status, ordinary.body)
	assert.Positive(t, ordinary.quota)
}

func TestProductModelUsageOutbox(t *testing.T) {
	h := newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))
	channel := h.install(t, h.newChannel(constant.ChannelTypeOpenAI, "fake-upstream-key"))
	var seenMu sync.Mutex
	seen := make(map[string]map[string]any)
	received := 0
	batches := 0
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/v1/allocations" {
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":"allocation_limit_overflow"}`)
			return
		}
		assert.Equal(t, "/internal/v1/usage:ingest", r.URL.Path)
		assert.Equal(t, "Bearer fixture-metering-key", r.Header.Get("Authorization"))
		var payload struct {
			Events []map[string]any `json:"events"`
		}
		if !assert.NoError(t, common.DecodeJson(r.Body, &payload)) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		seenMu.Lock()
		defer seenMu.Unlock()
		batches++
		var results []map[string]string
		for _, event := range payload.Events {
			id, _ := event["eventId"].(string)
			assert.NotEmpty(t, id)
			assert.Equal(t, fmt.Sprintf("usage-%s", event["attemptId"]), id)
			assert.NotContains(t, event, "requestHash")
			if old, exists := seen[id]; exists {
				assert.Equal(t, old, event)
			}
			seen[id] = event
			received++
			status := "pending"
			if event["measurement"].(map[string]any)["status"] == "confirmed" {
				status = "posted"
			}
			results = append(results, map[string]string{"eventId": id, "status": status})
		}
		if batches == 1 {
			w.WriteHeader(http.StatusServiceUnavailable) // Events were accepted before the acknowledgement was lost.
			return
		}
		w.Header().Set("X-Huanxi-Contract-Version", service.ProductResourceContract)
		ack, _ := common.Marshal(map[string]any{"results": results})
		_, _ = w.Write(ack)
	}))
	t.Cleanup(receiver.Close)

	endpoint := receiver.URL
	fixture := newProductRouteFixture(t, channel.Id, endpoint, 4)
	engine := fixture.router(t)
	h.upstream.respond = func(w http.ResponseWriter, attempt int, request capturedRequest) {
		w.Header().Set("X-Request-Id", fmt.Sprintf("provider-%d", attempt))
		w.Header().Set("X-Product-Call-Id", "provider-call")
		w.Header().Set("X-Product-Attempt-Id", "provider-attempt")
		switch attempt {
		case 3:
			w.Header().Set("Content-Type", "text/event-stream")
			frame, _, _ := strings.Cut(chatStream, "\n\n")
			_, _ = io.WriteString(w, frame+"\n\n")
		case 4:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":{"type":"rate_limit","message":"busy"}}`)
		default:
			writeChat(w, request)
		}
	}

	jsonResponse := fixture.post(t, engine, "json", relayTestBody)
	require.Equal(t, http.StatusOK, jsonResponse.Code, jsonResponse.Body.String())
	callID := jsonResponse.Header().Get("X-Product-Call-Id")
	attemptID := jsonResponse.Header().Get("X-Product-Attempt-Id")
	require.NotEmpty(t, callID)
	require.NotEmpty(t, attemptID)
	assert.NotEqual(t, "provider-call", callID)
	require.Len(t, h.upstream.captured(), 1)
	assert.Equal(t, attemptID, h.upstream.captured()[0].Header.Get("X-Client-Request-Id"))

	duplicate := fixture.post(t, engine, "json", relayTestBody)
	require.Equal(t, http.StatusOK, duplicate.Code, duplicate.Body.String())
	assert.Equal(t, attemptID, duplicate.Header().Get("X-Product-Attempt-Id"))
	assert.Contains(t, duplicate.Body.String(), `"status":"confirmed"`)
	assert.Contains(t, duplicate.Body.String(), `"total_tokens":3000`)
	assert.Equal(t, http.StatusConflict, fixture.post(t, engine, "json", strings.Replace(relayTestBody, "hello", "different", 1)).Code)

	rotated := fixture.claims()
	rotated["billingAccountId"] = "other-payer"
	conflict := httptest.NewRecorder()
	engine.ServeHTTP(conflict, fixture.request(t, "json", relayTestBody, rotated))
	assert.Equal(t, http.StatusConflict, conflict.Code)

	streamBody := strings.TrimSuffix(relayTestBody, "}") + `,"stream":true}`
	stream := fixture.post(t, engine, "sse", streamBody)
	require.Equal(t, http.StatusOK, stream.Code, stream.Body.String())
	assert.Contains(t, stream.Body.String(), "data: [DONE]")
	assert.Contains(t, stream.Body.String(), `"total_tokens":3000`)
	streamAttempt := stream.Header().Get("X-Product-Attempt-Id")

	cut := fixture.post(t, engine, "cut", streamBody)
	assert.Contains(t, cut.Body.String(), "Upstream stream ended before completion")
	cutAttempt := cut.Header().Get("X-Product-Attempt-Id")
	pending := fixture.post(t, engine, "cut", streamBody)
	require.Equal(t, http.StatusOK, pending.Code)
	assert.Equal(t, cutAttempt, pending.Header().Get("X-Product-Attempt-Id"))
	assert.Contains(t, pending.Body.String(), `"status":"pending_review"`)
	assert.NotContains(t, pending.Body.String(), `"usage"`)

	rejected := fixture.post(t, engine, "provider-rejected", relayTestBody)
	require.Equal(t, http.StatusTooManyRequests, rejected.Code)
	assert.Contains(t, fixture.post(t, engine, "provider-rejected", relayTestBody).Body.String(), `"status":"rejected"`)
	exhausted := fixture.post(t, engine, "no-admission", relayTestBody)
	assert.Equal(t, http.StatusTooManyRequests, exhausted.Code)
	assert.Contains(t, exhausted.Body.String(), "product_allocation_exhausted")
	require.Len(t, h.upstream.captured(), 4)

	var token model.Token
	require.NoError(t, model.DB.First(&token, h.tokenID).Error)
	assert.EqualValues(t, 100_000_000, token.RemainQuota)
	var user model.User
	require.NoError(t, model.DB.First(&user, h.userID).Error)
	assert.EqualValues(t, 100_000_000, user.Quota)
	assert.Zero(t, user.UsedQuota)
	seenMu.Lock()
	assert.Zero(t, batches)
	seenMu.Unlock()

	now := time.Now().Unix()
	scope := model.ProductCallScope{ProductID: "sample-product", Environment: "test", PartitionID: "relay-test"}
	_, won, _, err := model.BeginProductModelCall(t.Context(), model.ProductModelCall{
		CallID: "abandoned", AttemptID: "abandoned-attempt", ProductID: scope.ProductID, Environment: scope.Environment, DeliveryScope: scope.Key(),
		ProductUserID: "sample-user", BillingAccountID: "sample-payer", ReviewAfter: now - 1, State: model.ProductCallInFlight,
	}, "recovery-fixture-allocation", 1)
	require.NoError(t, err)
	require.True(t, won)

	reporter, err := service.NewProductUsageReporter(endpoint, "fixture-metering-key", scope)
	require.NoError(t, err)
	require.ErrorContains(t, reporter.Flush(t.Context()), "503")
	require.NoError(t, model.DB.Model(&model.ProductModelCall{}).Where("deliver_after > ?", now).Update("deliver_after", now).Error)
	restartedReporter, err := service.NewProductUsageReporter(endpoint, "fixture-metering-key", scope)
	require.NoError(t, err)
	require.NoError(t, restartedReporter.Flush(t.Context()))
	require.NoError(t, restartedReporter.Flush(t.Context()))

	seenMu.Lock()
	defer seenMu.Unlock()
	assert.Equal(t, 2, batches)
	assert.Equal(t, 8, received)
	require.Len(t, seen, 4)
	require.Contains(t, seen, "usage-"+attemptID)
	jsonUse := seen["usage-"+attemptID]
	assert.Equal(t, callID, jsonUse["objectId"])
	assert.Equal(t, "sample-payer", jsonUse["billingAccountId"])
	assert.Equal(t, "sample-access", jsonUse["accessId"])
	assert.Equal(t, "sample-issuance", jsonUse["issuanceId"])
	assert.Equal(t, "sample-allocation", jsonUse["allocationId"])
	assert.Equal(t, "sample-user", jsonUse["productUserId"])
	assert.Equal(t, "sample-workspace", jsonUse["workspaceId"])
	assert.Equal(t, map[string]any{"status": "confirmed", "evidenceRef": "provider-1", "inputTokens": float64(1000), "outputTokens": float64(2000)}, jsonUse["measurement"])
	require.Contains(t, seen, "usage-"+streamAttempt)
	assert.Equal(t, map[string]any{"status": "confirmed", "evidenceRef": "provider-2", "inputTokens": float64(1000), "outputTokens": float64(2000)}, seen["usage-"+streamAttempt]["measurement"])
	require.Contains(t, seen, "usage-"+cutAttempt)
	assert.Equal(t, map[string]any{"status": "pending", "reason": "provider_usage_unavailable", "evidenceRef": "provider-3"}, seen["usage-"+cutAttempt]["measurement"])
	assert.Equal(t, map[string]any{"status": "pending", "reason": "provider_usage_unavailable", "evidenceRef": "abandoned-attempt"}, seen["usage-abandoned-attempt"]["measurement"])
}

func TestProductModelReplayDuringProviderCall(t *testing.T) {
	h := newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))
	channel := h.install(t, h.newChannel(constant.ChannelTypeOpenAI, "fake-upstream-key"))
	fixture := newProductRouteFixture(t, channel.Id, "http://127.0.0.1:1", 1)
	engine := fixture.router(t)
	started := make(chan struct{})
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	h.upstream.respond = func(w http.ResponseWriter, attempt int, request capturedRequest) {
		if attempt == 1 {
			close(started)
			<-release
		}
		writeChat(w, request)
	}

	firstRequest := fixture.request(t, "same-call", relayTestBody, fixture.claims())
	first := httptest.NewRecorder()
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		engine.ServeHTTP(first, firstRequest)
	}()
	select {
	case <-started:
	case <-finished:
		t.Fatalf("call ended before reaching the provider: %d %s", first.Code, first.Body.String())
	case <-time.After(5 * time.Second):
		t.Fatal("call did not reach the provider")
	}
	replay := fixture.post(t, engine, "same-call", relayTestBody)
	require.Equal(t, http.StatusOK, replay.Code, replay.Body.String())
	assert.Contains(t, replay.Body.String(), `"status":"in_flight"`)
	unblock()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("provider call did not finish")
	}
	require.Equal(t, http.StatusOK, first.Code, first.Body.String())
	assert.Equal(t, first.Header().Get("X-Product-Attempt-Id"), replay.Header().Get("X-Product-Attempt-Id"))
	require.Len(t, h.upstream.captured(), 1)
}

func TestProductModelUsageReview(t *testing.T) {
	h := newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}, &model.UserSession{}, &model.AuditLog{}))
	channel := h.install(t, h.newChannel(constant.ChannelTypeOpenAI, "fake-upstream-key"))
	h.upstream.respond = func(w http.ResponseWriter, _ int, _ capturedRequest) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-Request-Id", "provider-cut")
		frame, _, _ := strings.Cut(chatStream, "\n\n")
		_, _ = io.WriteString(w, frame+"\n\n")
	}
	var seenMu sync.Mutex
	var events []map[string]any
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/v1/allocations" {
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":"allocation_limit_overflow"}`)
			return
		}
		var batch struct{ Events []map[string]any }
		if !assert.NoError(t, common.DecodeJsonBody(r.Body, &batch)) || !assert.Len(t, batch.Events, 1) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		event := batch.Events[0]
		seenMu.Lock()
		defer seenMu.Unlock()
		events = append(events, event)
		if len(events) == 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		status := "pending"
		if len(events) > 1 {
			status = "posted"
		}
		w.Header().Set("X-Huanxi-Contract-Version", service.ProductResourceContract)
		ack, _ := common.Marshal(gin.H{"results": []gin.H{{"eventId": event["eventId"], "status": status}}})
		_, _ = w.Write(ack)
	}))
	t.Cleanup(receiver.Close)
	fixture := newProductRouteFixture(t, channel.Id, receiver.URL, 1)
	engine := fixture.router(t)
	SetApiRouter(engine)
	streamBody := strings.TrimSuffix(relayTestBody, "}") + `,"stream":true}`
	cut := fixture.post(t, engine, "cut", streamBody)
	callID, attemptID := cut.Header().Get("X-Product-Call-Id"), cut.Header().Get("X-Product-Attempt-Id")
	require.NotEmpty(t, callID)
	require.NotEmpty(t, attemptID)
	var pending model.ProductModelCall
	require.NoError(t, model.DB.Take(&pending, "call_id = ?", callID).Error)
	require.Equal(t, model.ProductCallPendingReview, pending.State)

	now := time.Now().Unix()
	scope := model.ProductCallScope{ProductID: "sample-product", Environment: "test", PartitionID: "relay-test"}
	otherEnvironment := model.ProductCallScope{ProductID: scope.ProductID, Environment: "Test", PartitionID: scope.PartitionID}
	otherPartition := model.ProductCallScope{ProductID: scope.ProductID, Environment: scope.Environment, PartitionID: "another-relay"}
	require.NoError(t, model.DB.Create(&[]model.ProductModelCall{
		{CallID: "other-env", AttemptID: "other-env-attempt", ProductID: otherEnvironment.ProductID, Environment: otherEnvironment.Environment,
			DeliveryScope: otherEnvironment.Key(), State: model.ProductCallPendingReview, DeliverAfter: now},
		{CallID: "other-partition", AttemptID: "other-partition-attempt", ProductID: otherPartition.ProductID, Environment: otherPartition.Environment,
			DeliveryScope: otherPartition.Key(), State: model.ProductCallInFlight, ReviewAfter: now - 1},
	}).Error)
	reporter, err := service.NewProductUsageReporter(receiver.URL, "fixture-metering-key", scope)
	require.NoError(t, err)
	require.NoError(t, reporter.Flush(t.Context()))
	var foreign model.ProductModelCall
	require.NoError(t, model.DB.Take(&foreign, "call_id = ?", "other-partition").Error)
	assert.Equal(t, model.ProductCallInFlight, foreign.State)

	root := model.User{Username: "product-review-root", Role: common.RoleRootUser, Status: common.UserStatusEnabled, AffCode: "root-review"}
	require.NoError(t, model.DB.Create(&root).Error)
	rootSession, err := service.CreateLoginSession(root.Id, "password", "127.0.0.1", "product-review-fixture")
	require.NoError(t, err)
	userSession, err := service.CreateLoginSession(h.userID, "password", "127.0.0.1", "product-review-fixture")
	require.NoError(t, err)
	reviewPath := "/api/product-model/calls/" + callID
	request := func(method, path, token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		engine.ServeHTTP(response, req)
		return response
	}
	confirmation := fmt.Sprintf(`{"attempt_id":%q,"evidence_ref":"provider-usage-record","input_tokens":10,"output_tokens":0}`, attemptID)
	assert.Equal(t, http.StatusUnauthorized, request(http.MethodGet, reviewPath, "", "").Code)
	assert.Equal(t, http.StatusForbidden, request(http.MethodPost, reviewPath+"/confirm", userSession.AccessToken, confirmation).Code)
	read := request(http.MethodGet, reviewPath, rootSession.AccessToken, "")
	require.Equal(t, http.StatusOK, read.Code, read.Body.String())
	assert.Contains(t, read.Body.String(), `"provider_request_id":"provider-cut"`)
	assert.Contains(t, read.Body.String(), `"status":"pending_review"`)
	assert.Equal(t, http.StatusNotFound, request(http.MethodPost, reviewPath+"/confirm", rootSession.AccessToken, strings.Replace(confirmation, attemptID, "other-attempt", 1)).Code)
	assert.Equal(t, http.StatusBadRequest, request(http.MethodPost, reviewPath+"/confirm", rootSession.AccessToken, strings.Replace(confirmation, `,"output_tokens":0`, "", 1)).Code)
	confirm := request(http.MethodPost, reviewPath+"/confirm", rootSession.AccessToken, confirmation)
	require.Equal(t, http.StatusOK, confirm.Code, confirm.Body.String())
	assert.Equal(t, http.StatusOK, request(http.MethodPost, reviewPath+"/confirm", rootSession.AccessToken, confirmation).Code)
	assert.Equal(t, http.StatusConflict, request(http.MethodPost, reviewPath+"/confirm", rootSession.AccessToken, strings.Replace(confirmation, `"input_tokens":10`, `"input_tokens":11`, 1)).Code)
	assert.Contains(t, fixture.post(t, engine, "cut", streamBody).Body.String(), `"total_tokens":10`)
	require.Len(t, h.upstream.captured(), 1)

	require.ErrorContains(t, reporter.Flush(t.Context()), "503")
	// A still-running pending delivery must not acknowledge the newer confirmation.
	require.NoError(t, pending.AckDelivery(t.Context(), now))
	var confirmed model.ProductModelCall
	require.NoError(t, model.DB.Take(&confirmed, "call_id = ?", callID).Error)
	require.Zero(t, confirmed.DeliveredAt)
	require.Positive(t, confirmed.DeliverAfter)
	require.NoError(t, model.DB.Model(&confirmed).Update("deliver_after", now).Error)
	restarted, err := service.NewProductUsageReporter(receiver.URL, "fixture-metering-key", scope)
	require.NoError(t, err)
	require.NoError(t, restarted.Flush(t.Context()))
	require.NoError(t, restarted.Flush(t.Context()))

	seenMu.Lock()
	defer seenMu.Unlock()
	require.Len(t, events, 3)
	assert.Equal(t, events[1], events[2])
	assert.NotEqual(t, events[0]["eventId"], events[1]["eventId"])
	for _, field := range []string{"objectId", "attemptId", "productId", "environment", "productUserId", "workspaceId", "billingAccountId", "allocationId", "issuanceId", "admittedAt"} {
		assert.Equal(t, events[0][field], events[1][field], field)
	}
	assert.Equal(t, map[string]any{"status": "pending", "reason": "provider_usage_unavailable", "evidenceRef": "provider-cut"}, events[0]["measurement"])
	assert.Equal(t, map[string]any{"status": "confirmed", "inputTokens": float64(10), "outputTokens": float64(0), "evidenceRef": "provider-usage-record"}, events[1]["measurement"])
}

func TestProductModelRevocationPublishesDuringProvisioning(t *testing.T) {
	newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))
	var snapshot map[string]any
	allocationStarted := make(chan struct{})
	finishAllocation := make(chan struct{})
	release := sync.OnceFunc(func() { close(finishAllocation) })
	allocationAttempt := sync.OnceFunc(func() { close(allocationStarted) })
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Huanxi-Contract-Version", service.ProductResourceContract)
		switch r.URL.Path {
		case "/internal/v1/resource-verification/snapshot":
			payload, _ := common.Marshal(snapshot["snapshot"])
			_, _ = w.Write(payload)
		case "/internal/v1/allocations":
			allocationAttempt()
			select {
			case <-finishAllocation:
				_, _ = io.WriteString(w, `{"allocationId":"malformed-allocation-for-payer","admissionLimit":1}`)
			case <-r.Context().Done():
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(peer.Close)
	t.Cleanup(release)
	fixture := newProductRouteFixture(t, 1, peer.URL, 1)
	fixture.writeTrust(t, 2, []string{"sample-access"})
	data, err := os.ReadFile(fixture.trustPath)
	require.NoError(t, err)
	require.NoError(t, common.Unmarshal(data, &snapshot))
	fixture.writeTrust(t, 1, nil)
	data, err = os.ReadFile(fixture.configPath)
	require.NoError(t, err)
	var config map[string]any
	require.NoError(t, common.Unmarshal(data, &config))
	config["billing_account_ids"] = []string{"sample-payer", "another-payer"}
	data, err = common.Marshal(config)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(fixture.configPath, data, 0600))

	product, err := controller.LoadProductRelay(fixture.configPath, "fixture-metering-key")
	require.NoError(t, err)
	engine := gin.New()
	SetRelayRouter(engine)
	SetProductRelayRouter(engine, product)
	before := fixture.post(t, engine, "before", "{")
	require.Equal(t, http.StatusBadRequest, before.Code, before.Body.String())
	ctx, stop := context.WithCancel(t.Context())
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		product.Run(ctx)
	}()
	t.Cleanup(func() {
		release()
		stop()
		<-finished
	})
	select {
	case <-allocationStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("background allocation did not start")
	}
	assert.Equal(t, http.StatusUnauthorized, fixture.post(t, engine, "while-allocating", "{").Code)
	assert.Equal(t, http.StatusUnauthorized, fixture.post(t, fixture.router(t), "after-restart", "{").Code)
}

const testInstanceCredential = "fixture-only-instance-credential-00000001"

type productRouteFixture struct {
	configPath string
	trustPath  string
	signingKey ed25519.PrivateKey
	maxCalls   int64
}

func newProductRouteFixture(t *testing.T, channelID int, billingURL string, maxCalls int64) productRouteFixture {
	t.Helper()
	_, signingKey, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	dir := t.TempDir()
	f := productRouteFixture{
		configPath: filepath.Join(dir, "route.json"), trustPath: filepath.Join(dir, "trust.json"),
		signingKey: signingKey, maxCalls: maxCalls,
	}
	config, err := common.Marshal(map[string]any{
		"issuer": "test-resource", "product_id": "sample-product", "environment": "test", "model": relayTestModel,
		"channel_id": channelID, "max_output_tokens": 64, "trust_file": f.trustPath,
		"billing_url": billingURL, "partition_id": "relay-test", "billing_account_ids": []string{"sample-payer"},
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(f.configPath, config, 0600))
	f.writeTrust(t, 1, nil)
	return f
}

func (f productRouteFixture) verificationKey(kid string, until *time.Time) map[string]any {
	return map[string]any{
		"kid": kid, "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "verifyUntil": until,
		"x": base64.RawURLEncoding.EncodeToString(f.signingKey.Public().(ed25519.PublicKey)),
	}
}

func (f productRouteFixture) writeTrust(t *testing.T, version int, revoked []string, keys ...map[string]any) {
	t.Helper()
	revocations := make([]map[string]any, 0, len(revoked))
	for _, id := range revoked {
		revocations = append(revocations, map[string]any{"accessId": id, "revokedAt": time.Now().UTC()})
	}
	if len(keys) == 0 {
		keys = []map[string]any{f.verificationKey("test-key", nil)}
	}
	data, err := common.Marshal(map[string]any{
		"snapshot": map[string]any{
			"version": version, "contractVersion": service.ProductResourceContract, "productId": "sample-product", "environment": "test", "audience": "model-relay",
			"keys": keys,
			"instances": []map[string]any{
				{"runtimeInstanceId": "instance-1", "generation": 1, "credentialSha256": fmt.Sprintf("%x", sha256.Sum256([]byte(testInstanceCredential)))},
				{"runtimeInstanceId": "instance-2", "generation": 1, "credentialSha256": fmt.Sprintf("%x", sha256.Sum256([]byte("fixture-only-different-instance-credential")))},
			},
			"revocations": revocations,
		},
		"allocations": map[string]any{"sample-payer": map[string]any{
			"allocationId": "sample-allocation", "billingAccountId": "sample-payer", "partitionId": "relay-test", "audience": "model-relay", "admissionLimit": f.maxCalls,
		}},
	})
	require.NoError(t, err)
	temp := f.trustPath + ".tmp"
	require.NoError(t, os.WriteFile(temp, data, 0600))
	require.NoError(t, os.Rename(temp, f.trustPath))
}

func (f productRouteFixture) claims() jwt.MapClaims {
	now := time.Now()
	return jwt.MapClaims{
		"iss": "test-resource", "aud": "model-relay", "iat": now.Add(-time.Minute).Unix(), "exp": now.Add(time.Minute).Unix(),
		"sub": "sample-user", "accessId": "sample-access", "productId": "sample-product", "jti": "sample-issuance",
		"environment": "test", "runtimeInstanceId": "instance-1", "billingAccountId": "sample-payer",
		"organizationId": "sample-organization", "workspaceId": "sample-workspace", "scope": []string{relayTestModel},
	}
}

func (f productRouteFixture) request(t *testing.T, key, body string, claims jwt.MapClaims, changes ...func(*jwt.Token)) *http.Request {
	return f.requestPath(t, controller.ProductChatPath, key, body, claims, changes...)
}

func (f productRouteFixture) requestPath(t *testing.T, path, key, body string, claims jwt.MapClaims, changes ...func(*jwt.Token)) *http.Request {
	return f.requestRaw(t, path, key, "application/json", []byte(body), claims, changes...)
}

func (f productRouteFixture) requestRaw(t *testing.T, path, key, contentType string, body []byte, claims jwt.MapClaims, changes ...func(*jwt.Token)) *http.Request {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	token.Header["kid"] = "test-key"
	token.Header["typ"] = "resource+jwt"
	for _, change := range changes {
		change(token)
	}
	signed, err := token.SignedString(f.signingKey)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, path+"?key=fixture-query", bytes.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Authorization", "Bearer "+signed)
	req.Header.Set("Idempotency-Key", key)
	req.Header.Set("X-Huanxi-Instance-Credential", testInstanceCredential)
	req.Header.Set("X-Api-Key", "other-credential")
	req.Header.Set("Cookie", "session=fixture-cookie")
	return req
}

func (f productRouteFixture) router(t *testing.T) *gin.Engine {
	t.Helper()
	product, err := controller.LoadProductRelay(f.configPath, "fixture-metering-key")
	require.NoError(t, err)
	engine := gin.New()
	SetRelayRouter(engine)
	SetProductRelayRouter(engine, product)
	return engine
}

func (f productRouteFixture) post(t *testing.T, engine *gin.Engine, key, body string) *httptest.ResponseRecorder {
	t.Helper()
	return f.postPath(t, engine, controller.ProductChatPath, key, body)
}

func (f productRouteFixture) postPath(t *testing.T, engine *gin.Engine, path, key, body string) *httptest.ResponseRecorder {
	t.Helper()
	response := httptest.NewRecorder()
	engine.ServeHTTP(response, f.requestPath(t, path, key, body, f.claims()))
	return response
}

func TestProductModelDynamicAllocationSingleflightAndPending(t *testing.T) {
	h := newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))
	channel := h.install(t, h.newChannel(constant.ChannelTypeOpenAI, "fake-upstream-key"))

	var allocCalls atomic.Int32
	gateEntered := make(chan struct{})
	releaseGate := make(chan struct{})
	slowEntered := make(chan struct{})
	releaseSlow := make(chan struct{})
	unblockGate := sync.OnceFunc(func() { close(releaseGate) })
	unblockSlow := sync.OnceFunc(func() { close(releaseSlow) })
	t.Cleanup(unblockGate)
	t.Cleanup(unblockSlow)

	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/v1/allocations" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var req struct {
			BillingAccountID string `json:"billingAccountId"`
			PartitionID      string `json:"partitionId"`
		}
		if !assert.NoError(t, common.DecodeJsonBody(r.Body, &req)) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch req.BillingAccountID {
		case "personal-new-1":
			if allocCalls.Add(1) == 1 {
				close(gateEntered)
			}
			select {
			case <-releaseGate:
			case <-r.Context().Done():
				return
			}
			w.Header().Set("X-Huanxi-Contract-Version", service.ProductResourceContract)
			payload, _ := common.Marshal(map[string]any{
				"allocationId": "alloc-personal-new-1", "billingAccountId": req.BillingAccountID,
				"partitionId": req.PartitionID, "audience": service.ProductResourceAudience, "admissionLimit": 10,
			})
			_, _ = w.Write(payload)
		case "personal-unavailable":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "personal-slow":
			select {
			case <-slowEntered:
			default:
				close(slowEntered)
			}
			select {
			case <-releaseSlow:
			case <-r.Context().Done():
				return
			}
			w.Header().Set("X-Huanxi-Contract-Version", service.ProductResourceContract)
			payload, _ := common.Marshal(map[string]any{
				"allocationId": "alloc-personal-slow", "billingAccountId": req.BillingAccountID,
				"partitionId": req.PartitionID, "audience": service.ProductResourceAudience, "admissionLimit": 10,
			})
			_, _ = w.Write(payload)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(peer.Close)

	fixture := newProductRouteFixture(t, channel.Id, peer.URL, 10)
	// Remove static billing_account_ids completely to verify dynamic-only configuration.
	cfgData, err := common.Marshal(map[string]any{
		"issuer": "test-resource", "product_id": "sample-product", "environment": "test", "model": relayTestModel,
		"channel_id": channel.Id, "max_output_tokens": 64, "trust_file": fixture.trustPath,
		"billing_url": peer.URL, "partition_id": "relay-test",
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(fixture.configPath, cfgData, 0600))
	engine := fixture.router(t)

	// Two concurrent requests for the same unknown personal billingAccountId must share one singleflight call.
	var wg sync.WaitGroup
	responses := make([]*httptest.ResponseRecorder, 2)
	for i := range 2 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			claims := fixture.claims()
			claims["billingAccountId"] = "personal-new-1"
			claims["organizationId"] = ""
			claims["workspaceId"] = ""
			rec := httptest.NewRecorder()
			engine.ServeHTTP(rec, fixture.request(t, fmt.Sprintf("dyn-key-%d", idx), relayTestBody, claims))
			responses[idx] = rec
		}(i)
	}
	select {
	case <-gateEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("on-demand allocation was not invoked")
	}
	// Release after a brief yield so the second goroutine joins singleflight.
	time.Sleep(25 * time.Millisecond)
	unblockGate()
	wg.Wait()
	for i, rec := range responses {
		require.Equal(t, http.StatusOK, rec.Code, "request %d: %s", i, rec.Body.String())
	}
	assert.Equal(t, int32(1), allocCalls.Load(), "singleflight must issue only one allocation call")

	// Subsequent call for the same dynamic account must hit the persisted local cache.
	claims := fixture.claims()
	claims["billingAccountId"] = "personal-new-1"
	claims["organizationId"] = ""
	claims["workspaceId"] = ""
	cachedRec := httptest.NewRecorder()
	engine.ServeHTTP(cachedRec, fixture.request(t, "dyn-key-cached", relayTestBody, claims))
	require.Equal(t, http.StatusOK, cachedRec.Code, cachedRec.Body.String())
	assert.Equal(t, int32(1), allocCalls.Load())

	// Reload from disk trust file without static billing_account_ids and verify dynamic allocation persists.
	reloaded := fixture.router(t)
	reloadedRec := httptest.NewRecorder()
	reloaded.ServeHTTP(reloadedRec, fixture.request(t, "dyn-key-reloaded", relayTestBody, claims))
	require.Equal(t, http.StatusOK, reloadedRec.Code, reloadedRec.Body.String())
	assert.Equal(t, int32(1), allocCalls.Load())

	// Unavailable billing service returns 503 allocation_pending with Retry-After.
	unavailClaims := fixture.claims()
	unavailClaims["billingAccountId"] = "personal-unavailable"
	unavailRec := httptest.NewRecorder()
	engine.ServeHTTP(unavailRec, fixture.request(t, "dyn-unavailable", relayTestBody, unavailClaims))
	assert.Equal(t, http.StatusServiceUnavailable, unavailRec.Code)
	assert.Contains(t, unavailRec.Body.String(), `"allocation_pending"`)
	assert.NotEmpty(t, unavailRec.Header().Get("Retry-After"))

	// In-flight allocation exceeding caller wait returns 503 allocation_pending with Retry-After.
	slowClaims := fixture.claims()
	slowClaims["billingAccountId"] = "personal-slow"
	slowCtx, cancelSlow := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancelSlow()
	slowReq := fixture.request(t, "dyn-slow", relayTestBody, slowClaims).WithContext(slowCtx)
	slowRec := httptest.NewRecorder()
	engine.ServeHTTP(slowRec, slowReq)
	assert.Equal(t, http.StatusServiceUnavailable, slowRec.Code)
	assert.Contains(t, slowRec.Body.String(), `"allocation_pending"`)
	assert.NotEmpty(t, slowRec.Header().Get("Retry-After"))
	// Once the in-flight singleflight finishes, a subsequent retry succeeds from cache.
	unblockSlow()
	require.Eventually(t, func() bool {
		retryRec := httptest.NewRecorder()
		engine.ServeHTTP(retryRec, fixture.request(t, "dyn-slow-retry", relayTestBody, slowClaims))
		return retryRec.Code == http.StatusOK
	}, 2*time.Second, 10*time.Millisecond)
}

func TestProductModelHealthAndStrictRoutePruning(t *testing.T) {
	h := newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))
	channel := h.install(t, h.newChannel(constant.ChannelTypeOpenAI, "fake-upstream-key"))
	fixture := newProductRouteFixture(t, channel.Id, "http://127.0.0.1:1", 10)
	product, err := controller.LoadProductRelay(fixture.configPath, "fixture-metering-key")
	require.NoError(t, err)

	// Unloaded trust file must make /readyz return 503 while /healthz stays 200.
	unloadedDir := t.TempDir()
	unloadedCfgPath := filepath.Join(unloadedDir, "route.json")
	unloadedCfg, err := common.Marshal(map[string]any{
		"issuer": "test-resource", "product_id": "sample-product", "environment": "test", "model": relayTestModel,
		"channel_id": channel.Id, "max_output_tokens": 64, "trust_file": filepath.Join(unloadedDir, "missing-trust.json"),
		"billing_url": "http://127.0.0.1:1", "partition_id": "relay-test",
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(unloadedCfgPath, unloadedCfg, 0600))
	unloadedProduct, err := controller.LoadProductRelay(unloadedCfgPath, "fixture-metering-key")
	require.NoError(t, err)
	unloadedEngine := gin.New()
	SetHealthRouter(unloadedEngine, unloadedProduct)
	reqHealth := httptest.NewRecorder()
	unloadedEngine.ServeHTTP(reqHealth, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	assert.Equal(t, http.StatusOK, reqHealth.Code)
	reqReadyUnloaded := httptest.NewRecorder()
	unloadedEngine.ServeHTTP(reqReadyUnloaded, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	assert.Equal(t, http.StatusServiceUnavailable, reqReadyUnloaded.Code)
	assert.Contains(t, reqReadyUnloaded.Body.String(), "verification_snapshot_not_loaded")

	// Strict routes mode without channel admin toggle.
	t.Setenv("PRODUCT_RELAY_STRICT_ROUTES", "true")
	t.Setenv("PRODUCT_RELAY_ALLOW_CHANNEL_ADMIN", "")
	strictEngine := gin.New()
	SetRouterWithProductRelay(strictEngine, WebAssets{}, product)
	SetProductRelayRouter(strictEngine, product)

	for _, tc := range []struct {
		method string
		path   string
		status int
	}{
		{http.MethodGet, "/healthz", http.StatusOK},
		{http.MethodGet, "/readyz", http.StatusOK},
		{http.MethodGet, "/api/status", http.StatusOK},
		// Product review & dispatch routes must remain mounted (401 without credentials, never 404).
		{http.MethodGet, "/api/product-model/calls/call-1", http.StatusUnauthorized},
		{http.MethodPost, "/api/product-model/calls/call-1/confirm", http.StatusUnauthorized},
		{http.MethodPost, controller.ProductChatPath, http.StatusUnauthorized},
		{http.MethodPost, controller.ProductResponsesPath, http.StatusUnauthorized},
		{http.MethodPost, controller.ProductImagesGenerationsPath, http.StatusUnauthorized},
		{http.MethodPost, controller.ProductImagesEditsPath, http.StatusUnauthorized},
		// Unmanaged public relay & self-service routes must be pruned (404).
		{http.MethodPost, "/v1/chat/completions", http.StatusNotFound},
		{http.MethodPost, "/v1/responses", http.StatusNotFound},
		{http.MethodPost, "/v1/images/generations", http.StatusNotFound},
		{http.MethodPost, "/v1/images/edits", http.StatusNotFound},
		{http.MethodGet, "/v1/models", http.StatusNotFound},
		{http.MethodPost, "/v1/messages", http.StatusNotFound},
		{http.MethodPost, "/v1beta/models/gemini-2.0-flash:generateContent", http.StatusNotFound},
		{http.MethodPost, "/pg/chat/completions", http.StatusNotFound},
		{http.MethodPost, "/api/user/register", http.StatusNotFound},
		{http.MethodGet, "/api/oauth/github", http.StatusNotFound},
		{http.MethodPost, "/api/oauth/state", http.StatusNotFound},
		{http.MethodPost, "/api/stripe/webhook", http.StatusNotFound},
		{http.MethodPost, "/api/creem/webhook", http.StatusNotFound},
		{http.MethodPost, "/api/waffo/webhook", http.StatusNotFound},
		{http.MethodPost, "/api/waffo-pancake/webhook/test", http.StatusNotFound},
		{http.MethodPost, "/api/user/epay/notify", http.StatusNotFound},
		{http.MethodPost, "/api/subscription/epay/notify", http.StatusNotFound},
		// Channel admin routes remain pruned when toggle is off.
		{http.MethodGet, "/api/setup", http.StatusNotFound},
		{http.MethodPost, "/api/user/login", http.StatusNotFound},
		{http.MethodGet, "/api/channel/", http.StatusNotFound},
	} {
		rec := httptest.NewRecorder()
		strictEngine.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		assert.Equal(t, tc.status, rec.Code, "%s %s", tc.method, tc.path)
	}

	// Verify /readyz returns 503 when DB is unavailable.
	savedDB := model.DB
	model.DB = nil
	t.Cleanup(func() { model.DB = savedDB })
	dbDownRec := httptest.NewRecorder()
	strictEngine.ServeHTTP(dbDownRec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	assert.Equal(t, http.StatusServiceUnavailable, dbDownRec.Code)
	assert.Contains(t, dbDownRec.Body.String(), "database_unavailable")
	model.DB = savedDB

	// Controlled internal ops toggle keeps /api/setup, /api/user/login, /api/channel/* mounted.
	t.Setenv("PRODUCT_RELAY_ALLOW_CHANNEL_ADMIN", "true")
	opsEngine := gin.New()
	SetRouterWithProductRelay(opsEngine, WebAssets{}, product)
	SetProductRelayRouter(opsEngine, product)

	setupRec := httptest.NewRecorder()
	opsEngine.ServeHTTP(setupRec, httptest.NewRequest(http.MethodGet, "/api/setup", nil))
	assert.Equal(t, http.StatusOK, setupRec.Code, "GET /api/setup should be mounted when PRODUCT_RELAY_ALLOW_CHANNEL_ADMIN=true")

	loginRec := httptest.NewRecorder()
	opsEngine.ServeHTTP(loginRec, httptest.NewRequest(http.MethodPost, "/api/user/login", strings.NewReader(`{}`)))
	assert.NotEqual(t, http.StatusNotFound, loginRec.Code, "POST /api/user/login should be mounted when PRODUCT_RELAY_ALLOW_CHANNEL_ADMIN=true")

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/channel/"},
		{http.MethodPost, "/api/channel/"},
	} {
		rec := httptest.NewRecorder()
		opsEngine.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{}`)))
		assert.Equal(t, http.StatusUnauthorized, rec.Code, "unauthenticated %s %s must reach AdminAuth when PRODUCT_RELAY_ALLOW_CHANNEL_ADMIN=true", tc.method, tc.path)
	}
	// Public relay, SPA fallback, and self-service routes stay pruned even with channel admin toggle enabled.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/"},
		{http.MethodPost, "/v1/chat/completions"},
		{http.MethodPost, "/api/user/register"},
		{http.MethodGet, "/api/oauth/github"},
		{http.MethodPost, "/api/stripe/webhook"},
	} {
		rec := httptest.NewRecorder()
		opsEngine.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		assert.Equal(t, http.StatusNotFound, rec.Code, "%s %s should stay pruned", tc.method, tc.path)
	}

	// Non-strict mode preserves legacy router behavior while exposing /healthz and /readyz.
	t.Setenv("PRODUCT_RELAY_STRICT_ROUTES", "")
	t.Setenv("PRODUCT_RELAY_CONFIG_FILE", "")
	t.Setenv("PRODUCT_RELAY_ALLOW_CHANNEL_ADMIN", "")
	legacyEngine := gin.New()
	SetRouterWithProductRelay(legacyEngine, WebAssets{}, nil)
	recLegacyHealth := httptest.NewRecorder()
	legacyEngine.ServeHTTP(recLegacyHealth, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	assert.Equal(t, http.StatusOK, recLegacyHealth.Code)
	recLegacyV1 := httptest.NewRecorder()
	legacyEngine.ServeHTTP(recLegacyV1, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil))
	assert.Equal(t, http.StatusUnauthorized, recLegacyV1.Code, "legacy /v1 route must stay mounted when strict mode is off")
}

func TestProductModelMissingIdempotencyKeyReturnsBadRequest(t *testing.T) {
	h := newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))
	channel := h.install(t, h.newChannel(constant.ChannelTypeOpenAI, "fake-upstream-key"))
	fixture := newProductRouteFixture(t, channel.Id, "http://127.0.0.1:1", 10)
	engine := fixture.router(t)

	// Authenticated request missing Idempotency-Key returns 400 invalid_request.
	missingKeyReq := fixture.request(t, "ignored", relayTestBody, fixture.claims())
	missingKeyReq.Header.Del("Idempotency-Key")
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, missingKeyReq)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), `"invalid_request"`)

	// Authenticated request with invalid Idempotency-Key returns 400 invalid_request.
	invalidKeyReq := fixture.request(t, "bad key with spaces", relayTestBody, fixture.claims())
	rec = httptest.NewRecorder()
	engine.ServeHTTP(rec, invalidKeyReq)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), `"invalid_request"`)

	// Unauthenticated request missing both Authorization and Idempotency-Key still returns 401.
	unauthReq := fixture.request(t, "ignored", relayTestBody, fixture.claims())
	unauthReq.Header.Del("Authorization")
	unauthReq.Header.Del("Idempotency-Key")
	rec = httptest.NewRecorder()
	engine.ServeHTTP(rec, unauthReq)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Contains(t, rec.Body.String(), `"invalid_resource_credential"`)
}

func TestProductModelIncrementalVerificationSyncAndSnapshotFallback(t *testing.T) {
	newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))

	const instance3Cred = "fixture-only-instance-credential-00000003"
	var mu sync.Mutex
	var mode string
	var changesAfter []string
	var snapshotCalls int
	synced := make(chan struct{}, 4)

	var fixture productRouteFixture
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Huanxi-Contract-Version", service.ProductResourceContract)
		mu.Lock()
		currentMode := mode
		mu.Unlock()
		switch r.URL.Path {
		case "/internal/v1/resource-verification/changes":
			after := r.URL.Query().Get("after")
			mu.Lock()
			changesAfter = append(changesAfter, after)
			mu.Unlock()
			switch currentMode {
			case "incremental":
				switch after {
				case "1":
					// Page 1 of 2: add instance-3 and revoke sample-access.
					payload, _ := common.Marshal(map[string]any{
						"contractVersion": service.ProductResourceContract,
						"productId":       "sample-product", "environment": "test", "audience": "model-relay",
						"fromVersion": 1, "toVersion": 2, "latestVersion": 3,
						"changes": []map[string]any{
							{
								"version": 2, "kind": "instance_upsert",
								"instance": map[string]any{
									"runtimeInstanceId": "instance-3", "generation": 1,
									"credentialSha256": fmt.Sprintf("%x", sha256.Sum256([]byte(instance3Cred))),
								},
							},
						},
					})
					_, _ = w.Write(payload)
				case "2":
					// Page 2 of 2: revoke sample-access.
					payload, _ := common.Marshal(map[string]any{
						"contractVersion": service.ProductResourceContract,
						"productId":       "sample-product", "environment": "test", "audience": "model-relay",
						"fromVersion": 2, "toVersion": 3, "latestVersion": 3,
						"changes": []map[string]any{
							{
								"version": 3, "kind": "access_revoke",
								"revocation": map[string]any{"accessId": "sample-access", "revokedAt": time.Now().UTC()},
							},
						},
					})
					_, _ = w.Write(payload)
					select {
					case synced <- struct{}{}:
					default:
					}
				default:
					payload, _ := common.Marshal(map[string]any{
						"contractVersion": service.ProductResourceContract,
						"productId":       "sample-product", "environment": "test", "audience": "model-relay",
						"fromVersion": 3, "toVersion": 3, "latestVersion": 3, "changes": []any{},
					})
					_, _ = w.Write(payload)
				}
			case "snapshot_required":
				w.WriteHeader(http.StatusConflict)
				_, _ = io.WriteString(w, `{"error":"snapshot_required"}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		case "/internal/v1/resource-verification/snapshot":
			mu.Lock()
			snapshotCalls++
			mu.Unlock()
			payload, _ := common.Marshal(map[string]any{
				"version": 5, "contractVersion": service.ProductResourceContract,
				"productId": "sample-product", "environment": "test", "audience": "model-relay",
				"keys": []map[string]any{fixture.verificationKey("test-key", nil)},
				"instances": []map[string]any{
					{"runtimeInstanceId": "instance-1", "generation": 1, "credentialSha256": fmt.Sprintf("%x", sha256.Sum256([]byte(testInstanceCredential)))},
				},
				"revocations": []map[string]any{
					{"accessId": "revoked-in-snapshot", "revokedAt": time.Now().UTC()},
				},
			})
			_, _ = w.Write(payload)
			select {
			case synced <- struct{}{}:
			default:
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(peer.Close)

	fixture = newProductRouteFixture(t, 1, peer.URL, 10)
	// Phase 1: Incremental changes?after=1 -> page 1 (v2) + page 2 (v3), zero /snapshot calls.
	mu.Lock()
	mode = "incremental"
	mu.Unlock()
	product, err := controller.LoadProductRelay(fixture.configPath, "fixture-metering-key")
	require.NoError(t, err)
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		product.Run(ctx)
	}()
	select {
	case <-synced:
	case <-time.After(3 * time.Second):
		t.Fatal("incremental sync did not complete")
	}
	// Wait briefly for storeTrustLocked to finish updating in-memory atomic pointer.
	engine := gin.New()
	SetRelayRouter(engine)
	SetProductRelayRouter(engine, product)
	require.Eventually(t, func() bool {
		return fixture.post(t, engine, "revoked-after-changes", "{").Code == http.StatusUnauthorized
	}, 2*time.Second, 10*time.Millisecond)
	stop()
	<-done

	// Verify instance-3 added by incremental change is authorized (reaches body check -> 400, not 401).
	claims3 := fixture.claims()
	claims3["accessId"] = "fresh-access"
	claims3["runtimeInstanceId"] = "instance-3"
	req3 := fixture.request(t, "inst3", "{", claims3)
	req3.Header.Set("X-Huanxi-Instance-Credential", instance3Cred)
	rec3 := httptest.NewRecorder()
	engine.ServeHTTP(rec3, req3)
	assert.Equal(t, http.StatusBadRequest, rec3.Code)

	mu.Lock()
	assert.Equal(t, []string{"1", "2"}, changesAfter)
	assert.Equal(t, 0, snapshotCalls, "incremental sync must not fetch full snapshot")
	mode = "snapshot_required"
	mu.Unlock()

	// Phase 2: 409 snapshot_required on /changes?after=3 must fall back to /snapshot (v5).
	product2, err := controller.LoadProductRelay(fixture.configPath, "fixture-metering-key")
	require.NoError(t, err)
	ctx2, stop2 := context.WithCancel(t.Context())
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		product2.Run(ctx2)
	}()
	select {
	case <-synced:
	case <-time.After(3 * time.Second):
		t.Fatal("snapshot fallback sync did not complete")
	}
	engine2 := gin.New()
	SetRelayRouter(engine2)
	SetProductRelayRouter(engine2, product2)
	require.Eventually(t, func() bool {
		revokedClaims := fixture.claims()
		revokedClaims["accessId"] = "revoked-in-snapshot"
		rec := httptest.NewRecorder()
		engine2.ServeHTTP(rec, fixture.request(t, "revoked-v5", "{", revokedClaims))
		return rec.Code == http.StatusUnauthorized
	}, 2*time.Second, 10*time.Millisecond)
	stop2()
	<-done2

	mu.Lock()
	assert.Equal(t, 1, snapshotCalls, "409 snapshot_required must fall back to full snapshot")
	assert.Contains(t, changesAfter, "3")
	mu.Unlock()
}

func TestProductModelMultiModelConfigCompatibility(t *testing.T) {
	h := newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))
	channel := h.newChannel(constant.ChannelTypeOpenAI, "fake-upstream-key")
	channel.Models = relayTestModel + ",gpt-4o"
	h.install(t, channel)
	fixture := newProductRouteFixture(t, channel.Id, "http://127.0.0.1:1", 10)

	// Models-only config (without legacy single model field).
	cfgModelsOnly, err := common.Marshal(map[string]any{
		"issuer": "test-resource", "product_id": "sample-product", "environment": "test",
		"models": []string{relayTestModel, "gpt-4o"}, "channel_id": channel.Id,
		"max_output_tokens": 64, "trust_file": fixture.trustPath,
		"billing_url": "http://127.0.0.1:1", "partition_id": "relay-test",
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(fixture.configPath, cfgModelsOnly, 0600))
	engine := fixture.router(t)

	claimsBoth := fixture.claims()
	claimsBoth["scope"] = []string{relayTestModel, "gpt-4o", "unconfigured-model"}

	rec1 := httptest.NewRecorder()
	engine.ServeHTTP(rec1, fixture.request(t, "mm-1", relayTestBody, claimsBoth))
	require.Equal(t, http.StatusOK, rec1.Code, rec1.Body.String())

	bodyGpt4o := strings.Replace(relayTestBody, relayTestModel, "gpt-4o", 1)
	rec2 := httptest.NewRecorder()
	engine.ServeHTTP(rec2, fixture.request(t, "mm-2", bodyGpt4o, claimsBoth))
	require.Equal(t, http.StatusOK, rec2.Code, rec2.Body.String())

	bodyUnconfigured := strings.Replace(relayTestBody, relayTestModel, "unconfigured-model", 1)
	rec3 := httptest.NewRecorder()
	engine.ServeHTTP(rec3, fixture.request(t, "mm-3", bodyUnconfigured, claimsBoth))
	assert.Equal(t, http.StatusForbidden, rec3.Code)

	// Combined model + models config normalizes cleanly without duplicates.
	cfgCombined, err := common.Marshal(map[string]any{
		"issuer": "test-resource", "product_id": "sample-product", "environment": "test",
		"model": relayTestModel, "models": []string{relayTestModel, "gpt-4o"}, "channel_id": channel.Id,
		"max_output_tokens": 64, "trust_file": fixture.trustPath,
		"billing_url": "http://127.0.0.1:1", "partition_id": "relay-test",
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(fixture.configPath, cfgCombined, 0600))
	combinedEngine := fixture.router(t)
	rec4 := httptest.NewRecorder()
	combinedEngine.ServeHTTP(rec4, fixture.request(t, "mm-4", bodyGpt4o, claimsBoth))
	require.Equal(t, http.StatusOK, rec4.Code, rec4.Body.String())

	// Missing both model and models must be rejected.
	cfgEmptyModels, err := common.Marshal(map[string]any{
		"issuer": "test-resource", "product_id": "sample-product", "environment": "test",
		"channel_id": channel.Id, "max_output_tokens": 64, "trust_file": fixture.trustPath,
		"billing_url": "http://127.0.0.1:1", "partition_id": "relay-test",
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(fixture.configPath, cfgEmptyModels, 0600))
	_, err = controller.LoadProductRelay(fixture.configPath, "fixture-metering-key")
	assert.Error(t, err)
}

type flushNotifyRecorder struct {
	*httptest.ResponseRecorder
	onFlush func()
}

func (r *flushNotifyRecorder) Flush() {
	r.ResponseRecorder.Flush()
	if r.onFlush != nil {
		r.onFlush()
	}
}

func TestProductModelStreamClientDisconnectPersistsTrailingUsage(t *testing.T) {
	h := newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))
	channel := h.install(t, h.newChannel(constant.ChannelTypeOpenAI, "fake-upstream-key"))

	var ingested []map[string]any
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/v1/allocations" {
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":"allocation_limit_overflow"}`)
			return
		}
		var batch struct{ Events []map[string]any }
		if !assert.NoError(t, common.DecodeJsonBody(r.Body, &batch)) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ingested = append(ingested, batch.Events...)
		var results []map[string]string
		for _, event := range batch.Events {
			results = append(results, map[string]string{"eventId": event["eventId"].(string), "status": "posted"})
		}
		w.Header().Set("X-Huanxi-Contract-Version", service.ProductResourceContract)
		ack, _ := common.Marshal(map[string]any{"results": results})
		_, _ = w.Write(ack)
	}))
	t.Cleanup(receiver.Close)

	firstChunkWritten := make(chan struct{})
	clientDisconnected := make(chan struct{})
	var upstreamTrailingWriteErr atomic.Pointer[error]

	h.upstream.respond = func(w http.ResponseWriter, _ int, _ capturedRequest) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-Request-Id", "provider-disconnect-1")
		flusher, _ := w.(http.Flusher)
		// Send two content chunks so the first chunk flushes downstream before disconnect.
		_, _ = io.WriteString(w, "data: {\"id\":\"chatcmpl-disc\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"gpt-4o-mini\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"}}]}\n\n")
		_, _ = io.WriteString(w, "data: {\"id\":\"chatcmpl-disc\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"gpt-4o-mini\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\" there\"}}]}\n\n")
		if flusher != nil {
			flusher.Flush()
		}
		<-clientDisconnected
		// Send trailing finish + usage chunks AFTER downstream client disconnected.
		_, err1 := io.WriteString(w, "data: {\"id\":\"chatcmpl-disc\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"gpt-4o-mini\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n")
		_, err2 := io.WriteString(w, "data: {\"id\":\"chatcmpl-disc\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"gpt-4o-mini\",\"choices\":[],\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":2000,\"total_tokens\":3000}}\n\n")
		_, err3 := io.WriteString(w, "data: [DONE]\n\n")
		if flusher != nil {
			flusher.Flush()
		}
		for _, writeErr := range []error{err1, err2, err3} {
			if writeErr != nil {
				upstreamTrailingWriteErr.Store(&writeErr)
				break
			}
		}
	}

	fixture := newProductRouteFixture(t, channel.Id, receiver.URL, 5)
	engine := fixture.router(t)

	reqCtx, cancelClient := context.WithCancel(t.Context())
	defer cancelClient()
	streamBody := strings.TrimSuffix(relayTestBody, "}") + `,"stream":true}`
	req := fixture.request(t, "stream-disconnect", streamBody, fixture.claims()).WithContext(reqCtx)
	notifyOnce := sync.OnceFunc(func() { close(firstChunkWritten) })
	rawRecorder := httptest.NewRecorder()
	recorder := &flushNotifyRecorder{
		ResponseRecorder: rawRecorder,
		onFlush: func() {
			if strings.Contains(rawRecorder.Body.String(), `"content":"hi"`) {
				notifyOnce()
			}
		},
	}

	finished := make(chan struct{})
	go func() {
		defer close(finished)
		engine.ServeHTTP(recorder, req)
	}()

	select {
	case <-firstChunkWritten:
	case <-time.After(3 * time.Second):
		t.Fatal("first SSE chunk was not flushed to client")
	}
	// Simulate client disconnecting mid-stream before trailing usage arrives.
	cancelClient()
	time.Sleep(20 * time.Millisecond)
	close(clientDisconnected)

	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		t.Fatal("stream handler did not finish after client disconnect")
	}

	assert.Nil(t, upstreamTrailingWriteErr.Load(), "upstream stream must stay open for trailing usage after client disconnect")
	callID := recorder.Header().Get("X-Product-Call-Id")
	require.NotEmpty(t, callID)
	var stored model.ProductModelCall
	require.NoError(t, model.DB.Take(&stored, "call_id = ?", callID).Error)
	require.Equal(t, model.ProductCallConfirmed, stored.State, "trailing usage must be persisted as confirmed even after client disconnect")
	require.NotNil(t, stored.InputTokens)
	require.NotNil(t, stored.OutputTokens)
	require.NotNil(t, stored.TotalTokens)
	assert.EqualValues(t, 1000, *stored.InputTokens)
	assert.EqualValues(t, 2000, *stored.OutputTokens)
	assert.EqualValues(t, 3000, *stored.TotalTokens)

	// Flush outbox and confirm the confirmed usage reaches 02 billing.
	scope := model.ProductCallScope{ProductID: "sample-product", Environment: "test", PartitionID: "relay-test"}
	reporter, err := service.NewProductUsageReporter(receiver.URL, "fixture-metering-key", scope)
	require.NoError(t, err)
	require.NoError(t, reporter.Flush(t.Context()))
	require.Len(t, ingested, 1)
	assert.Equal(t, map[string]any{
		"status": "confirmed", "evidenceRef": "provider-disconnect-1",
		"inputTokens": float64(1000), "outputTokens": float64(2000),
	}, ingested[0]["measurement"])
}

const (
	responsesTestBody  = `{"model":"` + relayTestModel + `","input":"hello there"}`
	responsesReplyJSON = `{"id":"resp_1","object":"response","created_at":1730000000,"status":"completed","model":"gpt-4o-mini","output":[{"id":"msg_1","type":"message","status":"completed","role":"assistant","content":[{"type":"output_text","text":"hi from responses"}]}],"usage":{"input_tokens":120,"output_tokens":45,"total_tokens":165}}`
	responsesStreamSSE = "event: response.created\n" +
		"data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_stream_1\",\"object\":\"response\",\"status\":\"in_progress\",\"model\":\"gpt-4o-mini\"}}\n\n" +
		"event: response.output_text.delta\n" +
		"data: {\"type\":\"response.output_text.delta\",\"delta\":\"hi\"}\n\n" +
		"event: response.completed\n" +
		"data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_stream_1\",\"object\":\"response\",\"status\":\"completed\",\"model\":\"gpt-4o-mini\",\"usage\":{\"input_tokens\":80,\"output_tokens\":25,\"total_tokens\":105}}}\n\n"
	responsesIncompleteSSE = "event: response.created\n" +
		"data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_inc_1\",\"object\":\"response\",\"status\":\"in_progress\",\"model\":\"gpt-4o-mini\"}}\n\n" +
		"event: response.output_text.delta\n" +
		"data: {\"type\":\"response.output_text.delta\",\"delta\":\"partial\"}\n\n" +
		"event: response.incomplete\n" +
		"data: {\"type\":\"response.incomplete\",\"response\":{\"id\":\"resp_inc_1\",\"object\":\"response\",\"status\":\"incomplete\",\"incomplete_details\":{\"reason\":\"max_output_tokens\"},\"model\":\"gpt-4o-mini\",\"usage\":{\"input_tokens\":50,\"output_tokens\":64,\"total_tokens\":114}}}\n\n"
)

func TestProductModelResponsesEndToEndAndValidation(t *testing.T) {
	h := newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))
	channel := h.newChannel(constant.ChannelTypeOpenAI, "fake-upstream-key")
	// Enable channel-level passthrough to prove product Responses disables passthrough and enforces max_output_tokens.
	channel.SetSetting(dto.ChannelSettings{PassThroughBodyEnabled: true})
	h.install(t, channel)

	var seenMu sync.Mutex
	seen := make(map[string]map[string]any)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/v1/allocations" {
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":"allocation_limit_overflow"}`)
			return
		}
		assert.Equal(t, "/internal/v1/usage:ingest", r.URL.Path)
		var batch struct{ Events []map[string]any }
		if !assert.NoError(t, common.DecodeJsonBody(r.Body, &batch)) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		seenMu.Lock()
		defer seenMu.Unlock()
		var results []map[string]string
		for _, event := range batch.Events {
			id := event["eventId"].(string)
			seen[id] = event
			status := "pending"
			if event["measurement"].(map[string]any)["status"] == "confirmed" {
				status = "posted"
			}
			results = append(results, map[string]string{"eventId": id, "status": status})
		}
		w.Header().Set("X-Huanxi-Contract-Version", service.ProductResourceContract)
		ack, _ := common.Marshal(map[string]any{"results": results})
		_, _ = w.Write(ack)
	}))
	t.Cleanup(receiver.Close)

	h.upstream.respond = func(w http.ResponseWriter, attempt int, request capturedRequest) {
		w.Header().Set("X-Request-Id", fmt.Sprintf("resp-provider-%d", attempt))
		w.Header().Set("X-Product-Call-Id", "spoofed-call")
		w.Header().Set("X-Product-Attempt-Id", "spoofed-attempt")
		switch attempt {
		case 1:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, responsesReplyJSON)
		case 2:
			// Non-streaming without total_tokens (valid when input+output <= MaxInt32).
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"resp_nototal","object":"response","status":"completed","model":"gpt-4o-mini","output":[],"usage":{"input_tokens":30,"output_tokens":12}}`)
		case 3:
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, responsesStreamSSE)
		case 4:
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, responsesIncompleteSSE)
		case 5:
			// Truncated stream: emits delta then EOF without terminal event or usage.
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_cut_1\",\"status\":\"in_progress\",\"model\":\"gpt-4o-mini\"}}\n\n")
			_, _ = io.WriteString(w, "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"half\"}\n\n")
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, responsesReplyJSON)
		}
	}

	fixture := newProductRouteFixture(t, channel.Id, receiver.URL, 10)
	engine := fixture.router(t)

	// 1. Validation rejections (must not hit upstream).
	bgTrue := fixture.postPath(t, engine, controller.ProductResponsesPath, "bg-true", `{"model":"`+relayTestModel+`","input":"hi","background":true}`)
	assert.Equal(t, http.StatusBadRequest, bgTrue.Code, bgTrue.Body.String())
	assert.Contains(t, bgTrue.Body.String(), `"invalid_request_error"`)

	bgStr := fixture.postPath(t, engine, controller.ProductResponsesPath, "bg-str", `{"model":"`+relayTestModel+`","input":"hi","background":"yes"}`)
	assert.Equal(t, http.StatusBadRequest, bgStr.Code, bgStr.Body.String())

	disallowedModel := fixture.postPath(t, engine, controller.ProductResponsesPath, "bad-model", `{"model":"other-model","input":"hi"}`)
	assert.Equal(t, http.StatusForbidden, disallowedModel.Code, disallowedModel.Body.String())
	assert.Contains(t, disallowedModel.Body.String(), `"model_not_allowed"`)

	oversizedTokens := fixture.postPath(t, engine, controller.ProductResponsesPath, "too-big", `{"model":"`+relayTestModel+`","input":"hi","max_output_tokens":256}`)
	assert.Equal(t, http.StatusBadRequest, oversizedTokens.Code, oversizedTokens.Body.String())

	zeroTokens := fixture.postPath(t, engine, controller.ProductResponsesPath, "zero-tokens", `{"model":"`+relayTestModel+`","input":"hi","max_output_tokens":0}`)
	assert.Equal(t, http.StatusBadRequest, zeroTokens.Code, zeroTokens.Body.String())
	require.Empty(t, h.upstream.captured())

	// 2. Non-streaming success with background:false, default max_output_tokens enforced (64), and idempotent replay.
	jsonBody := `{"model":"` + relayTestModel + `","input":"hello there","background":false}`
	jsonResp := fixture.postPath(t, engine, controller.ProductResponsesPath, "resp-json", jsonBody)
	require.Equal(t, http.StatusOK, jsonResp.Code, jsonResp.Body.String())
	assert.Contains(t, jsonResp.Body.String(), `"hi from responses"`)
	jsonCallID := jsonResp.Header().Get("X-Product-Call-Id")
	jsonAttemptID := jsonResp.Header().Get("X-Product-Attempt-Id")
	require.NotEmpty(t, jsonCallID)
	assert.NotEqual(t, "spoofed-call", jsonCallID)
	assert.NotEqual(t, "spoofed-attempt", jsonAttemptID)

	replay := fixture.postPath(t, engine, controller.ProductResponsesPath, "resp-json", jsonBody)
	require.Equal(t, http.StatusOK, replay.Code, replay.Body.String())
	assert.Equal(t, jsonAttemptID, replay.Header().Get("X-Product-Attempt-Id"))
	assert.Contains(t, replay.Body.String(), `"status":"confirmed"`)
	assert.Contains(t, replay.Body.String(), `"total_tokens":165`)

	// 3. Non-streaming with background:null and omitted total_tokens in upstream usage.
	bgNullResp := fixture.postPath(t, engine, controller.ProductResponsesPath, "resp-bg-null", `{"model":"`+relayTestModel+`","input":"hi","background":null,"max_output_tokens":32}`)
	require.Equal(t, http.StatusOK, bgNullResp.Code, bgNullResp.Body.String())
	bgNullAttempt := bgNullResp.Header().Get("X-Product-Attempt-Id")

	// 4. Streaming response.completed.
	streamResp := fixture.postPath(t, engine, controller.ProductResponsesPath, "resp-sse", `{"model":"`+relayTestModel+`","input":"stream me","stream":true}`)
	require.Equal(t, http.StatusOK, streamResp.Code, streamResp.Body.String())
	assert.Contains(t, streamResp.Body.String(), "event: response.completed")
	assert.Contains(t, streamResp.Body.String(), `"delta":"hi"`)
	streamAttempt := streamResp.Header().Get("X-Product-Attempt-Id")

	// 5. Streaming response.incomplete on max_output_tokens (must NOT be turned into spurious 502).
	incResp := fixture.postPath(t, engine, controller.ProductResponsesPath, "resp-inc", `{"model":"`+relayTestModel+`","input":"long","stream":true,"max_output_tokens":64}`)
	require.Equal(t, http.StatusOK, incResp.Code, incResp.Body.String())
	assert.Contains(t, incResp.Body.String(), "event: response.incomplete")
	assert.NotContains(t, incResp.Body.String(), "Upstream stream ended before completion")
	incAttempt := incResp.Header().Get("X-Product-Attempt-Id")

	// 6. Truncated SSE stream -> 502 error frame + pending_review.
	cutResp := fixture.postPath(t, engine, controller.ProductResponsesPath, "resp-cut", `{"model":"`+relayTestModel+`","input":"cut","stream":true}`)
	assert.Contains(t, cutResp.Body.String(), "Upstream stream ended before completion")
	cutAttempt := cutResp.Header().Get("X-Product-Attempt-Id")
	cutReplay := fixture.postPath(t, engine, controller.ProductResponsesPath, "resp-cut", `{"model":"`+relayTestModel+`","input":"cut","stream":true}`)
	require.Equal(t, http.StatusOK, cutReplay.Code, cutReplay.Body.String())
	assert.Contains(t, cutReplay.Body.String(), `"status":"pending_review"`)
	assert.NotContains(t, cutReplay.Body.String(), `"usage"`)

	// Verify upstream requests hit /v1/responses, stripped client secrets, and enforced max_output_tokens=64 when omitted.
	captured := h.upstream.captured()
	require.Len(t, captured, 5)
	for _, req := range captured {
		assert.Equal(t, "/v1/responses", req.URL)
		assert.Equal(t, "Bearer fake-upstream-key", req.Header.Get("Authorization"))
		for _, hName := range []string{"X-Api-Key", "X-Huanxi-Instance-Credential", "Idempotency-Key", "Cookie"} {
			assert.Empty(t, req.Header.Get(hName))
		}
	}
	assert.Contains(t, captured[0].Body, `"max_output_tokens":64`)
	assert.NotContains(t, captured[0].Body, `"background"`)
	assert.Contains(t, captured[1].Body, `"max_output_tokens":32`)

	// Flush outbox to 02 /internal/v1/usage:ingest and verify every measurement.
	scope := model.ProductCallScope{ProductID: "sample-product", Environment: "test", PartitionID: "relay-test"}
	reporter, err := service.NewProductUsageReporter(receiver.URL, "fixture-metering-key", scope)
	require.NoError(t, err)
	require.NoError(t, reporter.Flush(t.Context()))

	seenMu.Lock()
	defer seenMu.Unlock()
	require.Len(t, seen, 5)
	assert.Equal(t, map[string]any{"status": "confirmed", "evidenceRef": "resp-provider-1", "inputTokens": float64(120), "outputTokens": float64(45)}, seen["usage-"+jsonAttemptID]["measurement"])
	assert.Equal(t, map[string]any{"status": "confirmed", "evidenceRef": "resp-provider-2", "inputTokens": float64(30), "outputTokens": float64(12)}, seen["usage-"+bgNullAttempt]["measurement"])
	assert.Equal(t, map[string]any{"status": "confirmed", "evidenceRef": "resp-provider-3", "inputTokens": float64(80), "outputTokens": float64(25)}, seen["usage-"+streamAttempt]["measurement"])
	assert.Equal(t, map[string]any{"status": "confirmed", "evidenceRef": "resp-provider-4", "inputTokens": float64(50), "outputTokens": float64(64)}, seen["usage-"+incAttempt]["measurement"])
	assert.Equal(t, map[string]any{"status": "pending", "reason": "provider_usage_unavailable", "evidenceRef": "resp-provider-5"}, seen["usage-"+cutAttempt]["measurement"])
}

func TestProductModelResponsesStreamClientDisconnectPersistsTrailingUsage(t *testing.T) {
	h := newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))
	channel := h.install(t, h.newChannel(constant.ChannelTypeOpenAI, "fake-upstream-key"))

	var ingested []map[string]any
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/v1/allocations" {
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":"allocation_limit_overflow"}`)
			return
		}
		var batch struct{ Events []map[string]any }
		if !assert.NoError(t, common.DecodeJsonBody(r.Body, &batch)) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ingested = append(ingested, batch.Events...)
		var results []map[string]string
		for _, event := range batch.Events {
			results = append(results, map[string]string{"eventId": event["eventId"].(string), "status": "posted"})
		}
		w.Header().Set("X-Huanxi-Contract-Version", service.ProductResourceContract)
		ack, _ := common.Marshal(map[string]any{"results": results})
		_, _ = w.Write(ack)
	}))
	t.Cleanup(receiver.Close)

	firstChunkWritten := make(chan struct{})
	clientDisconnected := make(chan struct{})
	var upstreamTrailingWriteErr atomic.Pointer[error]

	h.upstream.respond = func(w http.ResponseWriter, _ int, _ capturedRequest) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-Request-Id", "resp-disconnect-1")
		flusher, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_disc_1\",\"status\":\"in_progress\",\"model\":\"gpt-4o-mini\"}}\n\n")
		_, _ = io.WriteString(w, "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"hi\"}\n\n")
		if flusher != nil {
			flusher.Flush()
		}
		<-clientDisconnected
		_, err1 := io.WriteString(w, "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\" there\"}\n\n")
		_, err2 := io.WriteString(w, "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_disc_1\",\"status\":\"completed\",\"model\":\"gpt-4o-mini\",\"usage\":{\"input_tokens\":210,\"output_tokens\":90,\"total_tokens\":300}}}\n\n")
		if flusher != nil {
			flusher.Flush()
		}
		for _, writeErr := range []error{err1, err2} {
			if writeErr != nil {
				upstreamTrailingWriteErr.Store(&writeErr)
				break
			}
		}
	}

	fixture := newProductRouteFixture(t, channel.Id, receiver.URL, 5)
	engine := fixture.router(t)

	reqCtx, cancelClient := context.WithCancel(t.Context())
	defer cancelClient()
	req := fixture.requestPath(t, controller.ProductResponsesPath, "resp-stream-disc", `{"model":"`+relayTestModel+`","input":"hi","stream":true}`, fixture.claims()).WithContext(reqCtx)
	notifyOnce := sync.OnceFunc(func() { close(firstChunkWritten) })
	rawRecorder := httptest.NewRecorder()
	recorder := &flushNotifyRecorder{
		ResponseRecorder: rawRecorder,
		onFlush: func() {
			if strings.Contains(rawRecorder.Body.String(), `"delta":"hi"`) {
				notifyOnce()
			}
		},
	}

	finished := make(chan struct{})
	go func() {
		defer close(finished)
		engine.ServeHTTP(recorder, req)
	}()

	select {
	case <-firstChunkWritten:
	case <-time.After(3 * time.Second):
		t.Fatal("first Responses SSE chunk was not flushed to client")
	}
	cancelClient()
	time.Sleep(20 * time.Millisecond)
	close(clientDisconnected)

	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		t.Fatal("Responses stream handler did not finish after client disconnect")
	}

	assert.Nil(t, upstreamTrailingWriteErr.Load())
	callID := recorder.Header().Get("X-Product-Call-Id")
	require.NotEmpty(t, callID)
	var stored model.ProductModelCall
	require.NoError(t, model.DB.Take(&stored, "call_id = ?", callID).Error)
	require.Equal(t, model.ProductCallConfirmed, stored.State)
	require.NotNil(t, stored.InputTokens)
	require.NotNil(t, stored.OutputTokens)
	require.NotNil(t, stored.TotalTokens)
	assert.EqualValues(t, 210, *stored.InputTokens)
	assert.EqualValues(t, 90, *stored.OutputTokens)
	assert.EqualValues(t, 300, *stored.TotalTokens)
	assert.Equal(t, "resp_disc_1", stored.ProviderReply)

	scope := model.ProductCallScope{ProductID: "sample-product", Environment: "test", PartitionID: "relay-test"}
	reporter, err := service.NewProductUsageReporter(receiver.URL, "fixture-metering-key", scope)
	require.NoError(t, err)
	require.NoError(t, reporter.Flush(t.Context()))
	require.Len(t, ingested, 1)
	assert.Equal(t, map[string]any{
		"status": "confirmed", "evidenceRef": "resp-disconnect-1",
		"inputTokens": float64(210), "outputTokens": float64(90),
	}, ingested[0]["measurement"])
}

func TestProductModelMultiChannelFailoverAndEvidenceIsolation(t *testing.T) {
	newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))

	primaryUpstream := newFakeUpstream(t)
	backupUpstream := newFakeUpstream(t)
	deadUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadUpstream.URL
	deadUpstream.Close() // Guarantees immediate connection-refused transport error.

	require.NoError(t, model.DB.Where("1 = 1").Delete(&model.Ability{}).Error)
	require.NoError(t, model.DB.Where("1 = 1").Delete(&model.Channel{}).Error)

	primaryBase := primaryUpstream.URL
	primaryOrg := "org-primary-only"
	primaryCh := &model.Channel{
		Type: constant.ChannelTypeOpenAI, Key: "primary-key", Status: common.ChannelStatusEnabled,
		Name: "primary", Models: relayTestModel, Group: "default", BaseURL: &primaryBase,
		OpenAIOrganization: &primaryOrg,
	}
	require.NoError(t, primaryCh.Insert())

	backupBase := backupUpstream.URL
	backupCh := &model.Channel{
		Type: constant.ChannelTypeOpenAI, Key: "backup-key", Status: common.ChannelStatusEnabled,
		Name: "backup", Models: relayTestModel, Group: "default", BaseURL: &backupBase,
	}
	require.NoError(t, backupCh.Insert())

	deadCh := &model.Channel{
		Type: constant.ChannelTypeOpenAI, Key: "dead-key", Status: common.ChannelStatusEnabled,
		Name: "dead", Models: relayTestModel, Group: "default", BaseURL: &deadURL,
	}
	require.NoError(t, deadCh.Insert())
	model.InitChannelCache()

	var ingestedMu sync.Mutex
	ingestedByEvent := make(map[string]map[string]any)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/v1/allocations" {
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":"allocation_limit_overflow"}`)
			return
		}
		var batch struct{ Events []map[string]any }
		if !assert.NoError(t, common.DecodeJsonBody(r.Body, &batch)) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ingestedMu.Lock()
		defer ingestedMu.Unlock()
		var results []map[string]string
		for _, event := range batch.Events {
			id := event["eventId"].(string)
			ingestedByEvent[id] = event
			status := "pending"
			if event["measurement"].(map[string]any)["status"] == "confirmed" {
				status = "posted"
			}
			results = append(results, map[string]string{"eventId": id, "status": status})
		}
		w.Header().Set("X-Huanxi-Contract-Version", service.ProductResourceContract)
		ack, _ := common.Marshal(map[string]any{"results": results})
		_, _ = w.Write(ack)
	}))
	t.Cleanup(receiver.Close)

	fixture := newProductRouteFixture(t, primaryCh.Id, receiver.URL, 20)
	writeConfig := func(cfg map[string]any) {
		t.Helper()
		data, err := common.Marshal(cfg)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(fixture.configPath, data, 0600))
	}

	// Config validation: reject invalid channel_ids entries, negative channel_id, or empty list.
	for _, invalidCfg := range []map[string]any{
		{"issuer": "test-resource", "product_id": "sample-product", "environment": "test", "model": relayTestModel, "channel_ids": []int{0, backupCh.Id}, "max_output_tokens": 64, "trust_file": fixture.trustPath, "billing_url": receiver.URL, "partition_id": "relay-test"},
		{"issuer": "test-resource", "product_id": "sample-product", "environment": "test", "model": relayTestModel, "channel_ids": []int{-1}, "max_output_tokens": 64, "trust_file": fixture.trustPath, "billing_url": receiver.URL, "partition_id": "relay-test"},
		{"issuer": "test-resource", "product_id": "sample-product", "environment": "test", "model": relayTestModel, "channel_id": -2, "channel_ids": []int{backupCh.Id}, "max_output_tokens": 64, "trust_file": fixture.trustPath, "billing_url": receiver.URL, "partition_id": "relay-test"},
		{"issuer": "test-resource", "product_id": "sample-product", "environment": "test", "model": relayTestModel, "max_output_tokens": 64, "trust_file": fixture.trustPath, "billing_url": receiver.URL, "partition_id": "relay-test"},
	} {
		writeConfig(invalidCfg)
		_, err := controller.LoadProductRelay(fixture.configPath, "fixture-metering-key")
		assert.Error(t, err)
	}

	// Configure ordered [primary, backup] with duplicate entry to verify deduplication.
	writeConfig(map[string]any{
		"issuer": "test-resource", "product_id": "sample-product", "environment": "test", "model": relayTestModel,
		"channel_ids": []int{primaryCh.Id, backupCh.Id, primaryCh.Id}, "channel_id": backupCh.Id,
		"max_output_tokens": 64, "trust_file": fixture.trustPath,
		"billing_url": receiver.URL, "partition_id": "relay-test", "billing_account_ids": []string{"sample-payer"},
	})
	engine := fixture.router(t)

	// Case 1: Primary 403 IP_ACCESS_DENIED (with X-Request-Id & OpenAIOrganization) -> Backup 200 (no X-Request-Id).
	// Verifies failover, ChannelID == backup, ZERO OpenAI-Organization bleed, ZERO Candidate 0 X-Request-Id bleed.
	primaryUpstream.respond = func(w http.ResponseWriter, _ int, _ capturedRequest) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", "primary-403-req")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":{"type":"IP_ACCESS_DENIED","message":"ip blocked"}}`)
	}
	backupUpstream.respond = func(w http.ResponseWriter, _ int, _ capturedRequest) {
		w.Header().Set("Content-Type", "application/json")
		// Intentionally omit X-Request-Id to verify Candidate 0's primary-403-req is wiped from DB and evidenceRef.
		_, _ = io.WriteString(w, `{"id":"resp_backup_403","object":"response","status":"completed","model":"gpt-4o-mini","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"backup ok"}]}],"usage":{"input_tokens":11,"output_tokens":7,"total_tokens":18}}`)
	}
	res403 := fixture.postPath(t, engine, controller.ProductResponsesPath, "fo-403", responsesTestBody)
	require.Equal(t, http.StatusOK, res403.Code, res403.Body.String())
	assert.Contains(t, res403.Body.String(), "backup ok")
	var call403 model.ProductModelCall
	require.NoError(t, model.DB.Take(&call403, "call_id = ?", res403.Header().Get("X-Product-Call-Id")).Error)
	assert.Equal(t, model.ProductCallConfirmed, call403.State)
	assert.Equal(t, backupCh.Id, call403.ChannelID)
	assert.Empty(t, call403.ProviderRequest, "Candidate 0 X-Request-Id must not bleed into Candidate 1 evidence")
	assert.Equal(t, "resp_backup_403", call403.ProviderReply)

	require.Len(t, primaryUpstream.captured(), 1)
	assert.Equal(t, "org-primary-only", primaryUpstream.captured()[0].Header.Get("OpenAI-Organization"))
	require.Len(t, backupUpstream.captured(), 1)
	assert.Empty(t, backupUpstream.captured()[0].Header.Get("OpenAI-Organization"), "primary OpenAIOrganization must not leak to backup")

	// Case 2: Primary 503 -> Backup 200 on Chat route.
	primaryUpstream.reset()
	backupUpstream.reset()
	primaryUpstream.respond = func(w http.ResponseWriter, _ int, _ capturedRequest) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", "primary-503-req")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"error":{"type":"server_error","message":"overloaded"}}`)
	}
	backupUpstream.respond = func(w http.ResponseWriter, _ int, request capturedRequest) {
		w.Header().Set("X-Request-Id", "backup-503-ok")
		writeChat(w, request)
	}
	res503 := fixture.post(t, engine, "fo-503-chat", relayTestBody)
	require.Equal(t, http.StatusOK, res503.Code, res503.Body.String())
	var call503 model.ProductModelCall
	require.NoError(t, model.DB.Take(&call503, "call_id = ?", res503.Header().Get("X-Product-Call-Id")).Error)
	assert.Equal(t, model.ProductCallConfirmed, call503.State)
	assert.Equal(t, backupCh.Id, call503.ChannelID)
	assert.Equal(t, "backup-503-ok", call503.ProviderRequest)

	// Case 3: Primary 400 -> NO failover (backup receives 0 calls), rejected.
	primaryUpstream.reset()
	backupUpstream.reset()
	primaryUpstream.respond = func(w http.ResponseWriter, _ int, _ capturedRequest) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", "primary-400-req")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":{"type":"invalid_request_error","message":"bad input"}}`)
	}
	res400 := fixture.postPath(t, engine, controller.ProductResponsesPath, "fo-400", responsesTestBody)
	require.Equal(t, http.StatusBadRequest, res400.Code, res400.Body.String())
	assert.Empty(t, backupUpstream.captured(), "400 must not fail over to backup")
	var call400 model.ProductModelCall
	require.NoError(t, model.DB.Take(&call400, "call_id = ?", res400.Header().Get("X-Product-Call-Id")).Error)
	assert.Equal(t, model.ProductCallRejected, call400.State)
	assert.Equal(t, primaryCh.Id, call400.ChannelID)

	// Case 4: Primary 502 (ambiguous) + Backup 403 -> pending_review pointing to Primary's ChannelID & evidence.
	primaryUpstream.reset()
	backupUpstream.reset()
	primaryUpstream.respond = func(w http.ResponseWriter, _ int, _ capturedRequest) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", "primary-502-ambiguous")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, `{"error":{"type":"server_error","message":"bad gateway"}}`)
	}
	backupUpstream.respond = func(w http.ResponseWriter, _ int, _ capturedRequest) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", "backup-403-denied")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":{"type":"forbidden","message":"denied"}}`)
	}
	resAmbig := fixture.postPath(t, engine, controller.ProductResponsesPath, "fo-502-403", responsesTestBody)
	require.Equal(t, http.StatusForbidden, resAmbig.Code, resAmbig.Body.String())
	require.Len(t, primaryUpstream.captured(), 1)
	require.Len(t, backupUpstream.captured(), 1)
	var callAmbig model.ProductModelCall
	require.NoError(t, model.DB.Take(&callAmbig, "call_id = ?", resAmbig.Header().Get("X-Product-Call-Id")).Error)
	assert.Equal(t, model.ProductCallPendingReview, callAmbig.State)
	assert.Equal(t, primaryCh.Id, callAmbig.ChannelID, "ambiguous primary failure must keep Primary's ChannelID")
	assert.Equal(t, "primary-502-ambiguous", callAmbig.ProviderRequest, "ambiguous primary failure must restore Primary's ProviderRequest")

	// Case 5: Streaming mid-body failure on Primary -> NO failover to Backup.
	primaryUpstream.reset()
	backupUpstream.reset()
	primaryUpstream.respond = func(w http.ResponseWriter, _ int, _ capturedRequest) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-Request-Id", "primary-stream-cut")
		_, _ = io.WriteString(w, "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_stream_cut\",\"status\":\"in_progress\",\"model\":\"gpt-4o-mini\"}}\n\n")
		_, _ = io.WriteString(w, "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"chunk1\"}\n\n")
	}
	resMidStream := fixture.postPath(t, engine, controller.ProductResponsesPath, "fo-mid-stream", `{"model":"`+relayTestModel+`","input":"hi","stream":true}`)
	assert.Contains(t, resMidStream.Body.String(), "Upstream stream ended before completion")
	assert.Empty(t, backupUpstream.captured(), "mid-stream failure after writing bytes must not fail over")
	var callMidStream model.ProductModelCall
	require.NoError(t, model.DB.Take(&callMidStream, "call_id = ?", resMidStream.Header().Get("X-Product-Call-Id")).Error)
	assert.Equal(t, model.ProductCallPendingReview, callMidStream.State)
	assert.Equal(t, primaryCh.Id, callMidStream.ChannelID)

	// Case 6: Streaming request where all candidates fail before writing body -> stale SSE headers cleared before JSON error.
	primaryUpstream.reset()
	backupUpstream.reset()
	primaryUpstream.respond = func(w http.ResponseWriter, _ int, _ capturedRequest) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"error":{"type":"server_error","message":"primary down"}}`)
	}
	backupUpstream.respond = func(w http.ResponseWriter, _ int, _ capturedRequest) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"error":{"type":"server_error","message":"backup down"}}`)
	}
	resAllFailStream := fixture.postPath(t, engine, controller.ProductResponsesPath, "fo-stream-all-fail", `{"model":"`+relayTestModel+`","input":"hi","stream":true}`)
	require.Equal(t, http.StatusServiceUnavailable, resAllFailStream.Code, resAllFailStream.Body.String())
	assert.Equal(t, "application/json; charset=utf-8", resAllFailStream.Header().Get("Content-Type"))
	for _, stale := range []string{"Cache-Control", "Connection", "Transfer-Encoding", "X-Accel-Buffering"} {
		assert.Empty(t, resAllFailStream.Header().Get(stale), "stale SSE header %s must be cleared before JSON error", stale)
	}

	// Case 7: Primary connection-refused transport error -> Backup 200, ChannelID == backup.
	backupUpstream.reset()
	backupUpstream.respond = func(w http.ResponseWriter, _ int, _ capturedRequest) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", "backup-connrefused-ok")
		_, _ = io.WriteString(w, responsesReplyJSON)
	}
	writeConfig(map[string]any{
		"issuer": "test-resource", "product_id": "sample-product", "environment": "test", "model": relayTestModel,
		"channel_ids":       []int{deadCh.Id, backupCh.Id},
		"max_output_tokens": 64, "trust_file": fixture.trustPath,
		"billing_url": receiver.URL, "partition_id": "relay-test", "billing_account_ids": []string{"sample-payer"},
	})
	deadEngine := fixture.router(t)
	resConnRefused := fixture.postPath(t, deadEngine, controller.ProductResponsesPath, "fo-conn-refused", responsesTestBody)
	require.Equal(t, http.StatusOK, resConnRefused.Code, resConnRefused.Body.String())
	var callConnRefused model.ProductModelCall
	require.NoError(t, model.DB.Take(&callConnRefused, "call_id = ?", resConnRefused.Header().Get("X-Product-Call-Id")).Error)
	assert.Equal(t, model.ProductCallConfirmed, callConnRefused.State)
	assert.Equal(t, backupCh.Id, callConnRefused.ChannelID)
	assert.Equal(t, "backup-connrefused-ok", callConnRefused.ProviderRequest)

	// Flush outbox and confirm Case 1's evidenceRef uses backup's reply ID (no Candidate 0 bleed).
	scope := model.ProductCallScope{ProductID: "sample-product", Environment: "test", PartitionID: "relay-test"}
	reporter, err := service.NewProductUsageReporter(receiver.URL, "fixture-metering-key", scope)
	require.NoError(t, err)
	require.NoError(t, reporter.Flush(t.Context()))

	ingestedMu.Lock()
	defer ingestedMu.Unlock()
	require.Contains(t, ingestedByEvent, "usage-"+call403.AttemptID)
	assert.Equal(t, map[string]any{
		"status": "confirmed", "evidenceRef": "resp_backup_403",
		"inputTokens": float64(11), "outputTokens": float64(7),
	}, ingestedByEvent["usage-"+call403.AttemptID]["measurement"])
	require.Contains(t, ingestedByEvent, "usage-"+callAmbig.AttemptID)
	assert.Equal(t, map[string]any{
		"status": "pending", "reason": "provider_usage_unavailable", "evidenceRef": "primary-502-ambiguous",
	}, ingestedByEvent["usage-"+callAmbig.AttemptID]["measurement"])
}

const (
	novitaImageGenReplyJSON = `{"created":1730000001,"data":[{"b64_json":"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=","generation_id":"gen_novita_1"}],"usage":{"input_tokens":14,"output_tokens":196,"total_tokens":210}}`
	novitaImageNoReqIDJSON  = `{"created":1730000002,"data":[{"b64_json":"iVBORw0KGgo=","generation_id":"gen_novita_reply_only"}],"usage":{"input_tokens":10,"output_tokens":90}}`
	novitaImageEditReply    = `{"created":1730000003,"data":[{"b64_json":"iVBORw0KGgo=","generation_id":"gen_edit_1"}],"usage":{"input_tokens":42,"output_tokens":196,"total_tokens":238}}`
)

type multipartFilePart struct {
	fieldName   string
	filename    string
	contentType string
	data        []byte
}

func buildMultipartImageBody(t *testing.T, fields [][2]string, files []multipartFilePart) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	writer := multipart.NewWriter(&buf)
	for _, kv := range fields {
		require.NoError(t, writer.WriteField(kv[0], kv[1]))
	}
	for _, f := range files {
		h := make(textproto.MIMEHeader)
		h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"; filename="%s"`, f.fieldName, f.filename))
		if f.contentType != "" {
			h.Set("Content-Type", f.contentType)
		}
		part, err := writer.CreatePart(h)
		require.NoError(t, err)
		_, err = part.Write(f.data)
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())
	return buf.Bytes(), writer.FormDataContentType()
}

func parseCapturedMultipart(t *testing.T, captured capturedRequest) *multipart.Form {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/images/edits", bytes.NewReader([]byte(captured.Body)))
	req.Header.Set("Content-Type", captured.Header.Get("Content-Type"))
	require.NoError(t, req.ParseMultipartForm(32<<20))
	t.Cleanup(func() { _ = req.MultipartForm.RemoveAll() })
	return req.MultipartForm
}

func readMultipartFileBytes(t *testing.T, fh *multipart.FileHeader) []byte {
	t.Helper()
	f, err := fh.Open()
	require.NoError(t, err)
	defer f.Close()
	data, err := io.ReadAll(f)
	require.NoError(t, err)
	return data
}

func TestProductModelImagesGenerationsEndToEndAndValidation(t *testing.T) {
	h := newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))
	channel := h.newChannel(constant.ChannelTypeOpenAI, "fake-upstream-key")
	// Prove product image route disables channel-level passthrough.
	channel.SetSetting(dto.ChannelSettings{PassThroughBodyEnabled: true})
	h.install(t, channel)

	var seenMu sync.Mutex
	seen := make(map[string]map[string]any)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/v1/allocations" {
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":"allocation_limit_overflow"}`)
			return
		}
		assert.Equal(t, "/internal/v1/usage:ingest", r.URL.Path)
		var batch struct{ Events []map[string]any }
		if !assert.NoError(t, common.DecodeJsonBody(r.Body, &batch)) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		seenMu.Lock()
		defer seenMu.Unlock()
		var results []map[string]string
		for _, event := range batch.Events {
			id := event["eventId"].(string)
			seen[id] = event
			status := "pending"
			if event["measurement"].(map[string]any)["status"] == "confirmed" {
				status = "posted"
			}
			results = append(results, map[string]string{"eventId": id, "status": status})
		}
		w.Header().Set("X-Huanxi-Contract-Version", service.ProductResourceContract)
		ack, _ := common.Marshal(map[string]any{"results": results})
		_, _ = w.Write(ack)
	}))
	t.Cleanup(receiver.Close)

	h.upstream.respond = func(w http.ResponseWriter, attempt int, _ capturedRequest) {
		w.Header().Set("X-Product-Call-Id", "spoofed-call")
		w.Header().Set("X-Product-Attempt-Id", "spoofed-attempt")
		switch attempt {
		case 1:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Request-Id", "req_novita_1")
			_, _ = io.WriteString(w, novitaImageGenReplyJSON)
		case 2:
			// Omit X-Request-Id and total_tokens to verify ProviderReply fallback and sum validation.
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, novitaImageNoReqIDJSON)
		case 3:
			// Unexpected upstream SSE response must be rejected 502 before writing any SSE bytes.
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			w.Header().Set("X-Request-Id", "req_unexpected_sse")
			_, _ = io.WriteString(w, "event: image_generation.completed\ndata: {\"type\":\"image_generation.completed\",\"b64_json\":\"abc\"}\n\n")
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, novitaImageGenReplyJSON)
		}
	}

	fixture := newProductRouteFixture(t, channel.Id, receiver.URL, 10)
	engine := fixture.router(t)

	// 1. Validation rejections (must not hit upstream).
	for idx, tc := range []struct {
		name        string
		contentType string
		body        string
		wantStatus  int
		wantSubstr  string
	}{
		{"n=0", "application/json", `{"model":"` + relayTestModel + `","prompt":"cat","n":0}`, http.StatusBadRequest, `"invalid_request_error"`},
		{"n=5", "application/json", `{"model":"` + relayTestModel + `","prompt":"cat","n":5}`, http.StatusBadRequest, `"invalid_request_error"`},
		{"n=float", "application/json", `{"model":"` + relayTestModel + `","prompt":"cat","n":1.5}`, http.StatusBadRequest, `"invalid_request_error"`},
		{"n=string", "application/json", `{"model":"` + relayTestModel + `","prompt":"cat","n":"1"}`, http.StatusBadRequest, `"invalid_request_error"`},
		{"stream=true", "application/json", `{"model":"` + relayTestModel + `","prompt":"cat","stream":true}`, http.StatusBadRequest, `"invalid_request_error"`},
		{"stream=string", "application/json", `{"model":"` + relayTestModel + `","prompt":"cat","stream":"false"}`, http.StatusBadRequest, `"invalid_request_error"`},
		{"missing model", "application/json", `{"prompt":"cat"}`, http.StatusBadRequest, `"invalid_request_error"`},
		{"whitespace model", "application/json", `{"model":"   ","prompt":"cat"}`, http.StatusBadRequest, `"invalid_request_error"`},
		{"disallowed model", "application/json", `{"model":"other-model","prompt":"cat"}`, http.StatusForbidden, `"model_not_allowed"`},
		{"multipart rejected 415", "multipart/form-data; boundary=abc", "--abc--\r\n", http.StatusUnsupportedMediaType, `"unsupported_media_type"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := fixture.requestRaw(t, controller.ProductImagesGenerationsPath, fmt.Sprintf("img-gen-val-%d", idx), tc.contentType, []byte(tc.body), fixture.claims())
			engine.ServeHTTP(rec, req)
			assert.Equal(t, tc.wantStatus, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), tc.wantSubstr)
		})
	}
	require.Empty(t, h.upstream.captured())

	// 2. Successful Novita-shaped generation (n=1, stream=false), confirmed DB state, idempotent replay + 409 conflict.
	genBody := `{"model":"` + relayTestModel + `","prompt":"a red panda","n":1,"stream":false}`
	genResp := fixture.postPath(t, engine, controller.ProductImagesGenerationsPath, "img-gen-1", genBody)
	require.Equal(t, http.StatusOK, genResp.Code, genResp.Body.String())
	assert.Contains(t, genResp.Body.String(), `"generation_id":"gen_novita_1"`)
	genCallID := genResp.Header().Get("X-Product-Call-Id")
	genAttemptID := genResp.Header().Get("X-Product-Attempt-Id")
	require.NotEmpty(t, genCallID)
	assert.NotEqual(t, "spoofed-call", genCallID)
	assert.NotEqual(t, "spoofed-attempt", genAttemptID)

	var genCall model.ProductModelCall
	require.NoError(t, model.DB.Take(&genCall, "call_id = ?", genCallID).Error)
	assert.Equal(t, model.ProductCallConfirmed, genCall.State)
	assert.Equal(t, "req_novita_1", genCall.ProviderRequest)
	assert.Equal(t, "gen_novita_1", genCall.ProviderReply)
	require.NotNil(t, genCall.InputTokens)
	require.NotNil(t, genCall.OutputTokens)
	require.NotNil(t, genCall.TotalTokens)
	assert.EqualValues(t, 14, *genCall.InputTokens)
	assert.EqualValues(t, 196, *genCall.OutputTokens)
	assert.EqualValues(t, 210, *genCall.TotalTokens)

	replay := fixture.postPath(t, engine, controller.ProductImagesGenerationsPath, "img-gen-1", genBody)
	require.Equal(t, http.StatusOK, replay.Code, replay.Body.String())
	assert.Equal(t, genAttemptID, replay.Header().Get("X-Product-Attempt-Id"))
	assert.Contains(t, replay.Body.String(), `"status":"confirmed"`)
	assert.Contains(t, replay.Body.String(), `"total_tokens":210`)

	conflict := fixture.postPath(t, engine, controller.ProductImagesGenerationsPath, "img-gen-1", `{"model":"`+relayTestModel+`","prompt":"different"}`)
	assert.Equal(t, http.StatusConflict, conflict.Code, conflict.Body.String())

	// 3. Uppercase Application/JSON normalization + ProviderReply evidence fallback when X-Request-Id absent.
	upperRec := httptest.NewRecorder()
	upperReq := fixture.requestRaw(t, controller.ProductImagesGenerationsPath, "img-gen-2", "Application/JSON; charset=utf-8", []byte(`{"model":"`+relayTestModel+`","prompt":"upper ct","n":4}`), fixture.claims())
	engine.ServeHTTP(upperRec, upperReq)
	require.Equal(t, http.StatusOK, upperRec.Code, upperRec.Body.String())
	upperAttemptID := upperRec.Header().Get("X-Product-Attempt-Id")

	// 4. Unexpected upstream text/event-stream -> 502 Bad Gateway JSON without writing SSE bytes; recorded pending_review.
	sseRec := fixture.postPath(t, engine, controller.ProductImagesGenerationsPath, "img-gen-sse", `{"model":"`+relayTestModel+`","prompt":"unexpected sse"}`)
	require.Equal(t, http.StatusBadGateway, sseRec.Code, sseRec.Body.String())
	assert.NotContains(t, sseRec.Body.String(), "image_generation.completed")
	assert.Contains(t, sseRec.Header().Get("Content-Type"), "application/json")
	sseCallID := sseRec.Header().Get("X-Product-Call-Id")
	sseAttemptID := sseRec.Header().Get("X-Product-Attempt-Id")
	var sseCall model.ProductModelCall
	require.NoError(t, model.DB.Take(&sseCall, "call_id = ?", sseCallID).Error)
	assert.Equal(t, model.ProductCallPendingReview, sseCall.State)
	assert.Equal(t, "req_unexpected_sse", sseCall.ProviderRequest)

	// Verify upstream requests hit /v1/images/generations with stripped client secrets and X-Client-Request-Id.
	captured := h.upstream.captured()
	require.Len(t, captured, 3)
	assert.Equal(t, genAttemptID, captured[0].Header.Get("X-Client-Request-Id"))
	for _, req := range captured {
		assert.Equal(t, "/v1/images/generations", req.URL)
		assert.Equal(t, "Bearer fake-upstream-key", req.Header.Get("Authorization"))
		for _, hName := range []string{"X-Api-Key", "X-Huanxi-Instance-Credential", "Idempotency-Key", "Cookie"} {
			assert.Empty(t, req.Header.Get(hName))
		}
	}

	// Flush outbox to 02 and verify all 3 measurements.
	scope := model.ProductCallScope{ProductID: "sample-product", Environment: "test", PartitionID: "relay-test"}
	reporter, err := service.NewProductUsageReporter(receiver.URL, "fixture-metering-key", scope)
	require.NoError(t, err)
	require.NoError(t, reporter.Flush(t.Context()))

	seenMu.Lock()
	defer seenMu.Unlock()
	require.Len(t, seen, 3)
	assert.Equal(t, map[string]any{"status": "confirmed", "evidenceRef": "req_novita_1", "inputTokens": float64(14), "outputTokens": float64(196)}, seen["usage-"+genAttemptID]["measurement"])
	assert.Equal(t, map[string]any{"status": "confirmed", "evidenceRef": "gen_novita_reply_only", "inputTokens": float64(10), "outputTokens": float64(90)}, seen["usage-"+upperAttemptID]["measurement"])
	assert.Equal(t, map[string]any{"status": "pending", "reason": "provider_usage_unavailable", "evidenceRef": "req_unexpected_sse"}, seen["usage-"+sseAttemptID]["measurement"])
}

func TestProductModelImagesEditsMultipartAndValidation(t *testing.T) {
	h := newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))
	channel := h.install(t, h.newChannel(constant.ChannelTypeOpenAI, "fake-upstream-key"))

	var seenMu sync.Mutex
	seen := make(map[string]map[string]any)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/v1/allocations" {
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":"allocation_limit_overflow"}`)
			return
		}
		var batch struct{ Events []map[string]any }
		if !assert.NoError(t, common.DecodeJsonBody(r.Body, &batch)) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		seenMu.Lock()
		defer seenMu.Unlock()
		var results []map[string]string
		for _, event := range batch.Events {
			id := event["eventId"].(string)
			seen[id] = event
			results = append(results, map[string]string{"eventId": id, "status": "posted"})
		}
		w.Header().Set("X-Huanxi-Contract-Version", service.ProductResourceContract)
		ack, _ := common.Marshal(map[string]any{"results": results})
		_, _ = w.Write(ack)
	}))
	t.Cleanup(receiver.Close)

	h.upstream.respond = func(w http.ResponseWriter, attempt int, _ capturedRequest) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", fmt.Sprintf("req_edit_%d", attempt))
		_, _ = io.WriteString(w, novitaImageEditReply)
	}

	fixture := newProductRouteFixture(t, channel.Id, receiver.URL, 10)
	engine := fixture.router(t)

	png1 := []byte("\x89PNG\r\n\x1a\nIMAGE-ONE-BYTES-0123456789")
	png2 := []byte("\x89PNG\r\n\x1a\nIMAGE-TWO-BYTES-9876543210")

	// 1. Validation rejections (must not hit upstream).
	sixFiles := make([]multipartFilePart, 6)
	for i := range sixFiles {
		sixFiles[i] = multipartFilePart{fieldName: "image[]", filename: fmt.Sprintf("img%d.png", i), contentType: "image/png", data: png1}
	}
	for idx, tc := range []struct {
		name       string
		fields     [][2]string
		files      []multipartFilePart
		wantStatus int
		wantSubstr string
	}{
		{"missing model", [][2]string{{"prompt", "edit"}}, []multipartFilePart{{fieldName: "image", filename: "a.png", contentType: "image/png", data: png1}}, http.StatusBadRequest, `"invalid_request_error"`},
		{"whitespace model", [][2]string{{"model", "  "}, {"prompt", "edit"}}, []multipartFilePart{{fieldName: "image", filename: "a.png", contentType: "image/png", data: png1}}, http.StatusBadRequest, `"invalid_request_error"`},
		{"disallowed model", [][2]string{{"model", "other-model"}, {"prompt", "edit"}}, []multipartFilePart{{fieldName: "image", filename: "a.png", contentType: "image/png", data: png1}}, http.StatusForbidden, `"model_not_allowed"`},
		{"n=0", [][2]string{{"model", relayTestModel}, {"prompt", "edit"}, {"n", "0"}}, []multipartFilePart{{fieldName: "image", filename: "a.png", contentType: "image/png", data: png1}}, http.StatusBadRequest, `"invalid_request_error"`},
		{"n=5", [][2]string{{"model", relayTestModel}, {"prompt", "edit"}, {"n", "5"}}, []multipartFilePart{{fieldName: "image", filename: "a.png", contentType: "image/png", data: png1}}, http.StatusBadRequest, `"invalid_request_error"`},
		{"n=invalid", [][2]string{{"model", relayTestModel}, {"prompt", "edit"}, {"n", "abc"}}, []multipartFilePart{{fieldName: "image", filename: "a.png", contentType: "image/png", data: png1}}, http.StatusBadRequest, `"invalid_request_error"`},
		{"stream=true", [][2]string{{"model", relayTestModel}, {"prompt", "edit"}, {"stream", "true"}}, []multipartFilePart{{fieldName: "image", filename: "a.png", contentType: "image/png", data: png1}}, http.StatusBadRequest, `"invalid_request_error"`},
		{"stream=1", [][2]string{{"model", relayTestModel}, {"prompt", "edit"}, {"stream", "1"}}, []multipartFilePart{{fieldName: "image", filename: "a.png", contentType: "image/png", data: png1}}, http.StatusBadRequest, `"invalid_request_error"`},
		{"stream=t", [][2]string{{"model", relayTestModel}, {"prompt", "edit"}, {"stream", "t"}}, []multipartFilePart{{fieldName: "image", filename: "a.png", contentType: "image/png", data: png1}}, http.StatusBadRequest, `"invalid_request_error"`},
		{"duplicate model", [][2]string{{"model", relayTestModel}, {"model", "other"}, {"prompt", "edit"}}, []multipartFilePart{{fieldName: "image", filename: "a.png", contentType: "image/png", data: png1}}, http.StatusBadRequest, `"invalid_request_error"`},
		{"duplicate n", [][2]string{{"model", relayTestModel}, {"n", "1"}, {"n", "2"}, {"prompt", "edit"}}, []multipartFilePart{{fieldName: "image", filename: "a.png", contentType: "image/png", data: png1}}, http.StatusBadRequest, `"invalid_request_error"`},
		{"duplicate stream", [][2]string{{"model", relayTestModel}, {"stream", "false"}, {"stream", "true"}, {"prompt", "edit"}}, []multipartFilePart{{fieldName: "image", filename: "a.png", contentType: "image/png", data: png1}}, http.StatusBadRequest, `"invalid_request_error"`},
		{"mixed image and image[]", [][2]string{{"model", relayTestModel}, {"prompt", "edit"}}, []multipartFilePart{{fieldName: "image", filename: "a.png", contentType: "image/png", data: png1}, {fieldName: "image[]", filename: "b.png", contentType: "image/png", data: png2}}, http.StatusBadRequest, `"invalid_request_error"`},
		{"mixed image and image[0]", [][2]string{{"model", relayTestModel}, {"prompt", "edit"}}, []multipartFilePart{{fieldName: "image", filename: "a.png", contentType: "image/png", data: png1}, {fieldName: "image[0]", filename: "b.png", contentType: "image/png", data: png2}}, http.StatusBadRequest, `"invalid_request_error"`},
		{"mixed image[] and image[0]", [][2]string{{"model", relayTestModel}, {"prompt", "edit"}}, []multipartFilePart{{fieldName: "image[]", filename: "a.png", contentType: "image/png", data: png1}, {fieldName: "image[0]", filename: "b.png", contentType: "image/png", data: png2}}, http.StatusBadRequest, `"invalid_request_error"`},
		{"zero images", [][2]string{{"model", relayTestModel}, {"prompt", "edit"}, {"image", "not-a-file"}}, nil, http.StatusBadRequest, `"invalid_request_error"`},
		{"six images", [][2]string{{"model", relayTestModel}, {"prompt", "edit"}}, sixFiles, http.StatusBadRequest, `"invalid_request_error"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, ct := buildMultipartImageBody(t, tc.fields, tc.files)
			rec := httptest.NewRecorder()
			req := fixture.requestRaw(t, controller.ProductImagesEditsPath, fmt.Sprintf("edit-val-%d", idx), ct, body, fixture.claims())
			engine.ServeHTTP(rec, req)
			assert.Equal(t, tc.wantStatus, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), tc.wantSubstr)
		})
	}
	// Missing boundary -> 400; text/plain -> 415.
	noBoundaryRec := httptest.NewRecorder()
	engine.ServeHTTP(noBoundaryRec, fixture.requestRaw(t, controller.ProductImagesEditsPath, "edit-no-boundary", "multipart/form-data", []byte("body"), fixture.claims()))
	assert.Equal(t, http.StatusBadRequest, noBoundaryRec.Code, noBoundaryRec.Body.String())
	plainRec := httptest.NewRecorder()
	engine.ServeHTTP(plainRec, fixture.requestRaw(t, controller.ProductImagesEditsPath, "edit-plain", "text/plain", []byte("body"), fixture.claims()))
	assert.Equal(t, http.StatusUnsupportedMediaType, plainRec.Code, plainRec.Body.String())
	require.Empty(t, h.upstream.captured())

	// 2. Valid multipart edit with uppercase Multipart/Form-Data + 2 image[] blobs (including extensionless image/webp).
	editBody, editCT := buildMultipartImageBody(t,
		[][2]string{{"model", relayTestModel}, {"prompt", "combine two images"}, {"n", "2"}, {"stream", "false"}},
		[]multipartFilePart{
			{fieldName: "image[]", filename: "first.png", contentType: "image/png", data: png1},
			{fieldName: "image[]", filename: "blob", contentType: "image/webp", data: png2},
		},
	)
	upperEditCT := strings.Replace(editCT, "multipart/form-data", "Multipart/Form-Data", 1)
	editRec := httptest.NewRecorder()
	engine.ServeHTTP(editRec, fixture.requestRaw(t, controller.ProductImagesEditsPath, "img-edit-1", upperEditCT, editBody, fixture.claims()))
	require.Equal(t, http.StatusOK, editRec.Code, editRec.Body.String())
	editAttemptID := editRec.Header().Get("X-Product-Attempt-Id")
	require.NotEmpty(t, editAttemptID)

	// Idempotent replay returns confirmed usage without hitting upstream again; different body -> 409.
	editReplay := httptest.NewRecorder()
	engine.ServeHTTP(editReplay, fixture.requestRaw(t, controller.ProductImagesEditsPath, "img-edit-1", upperEditCT, editBody, fixture.claims()))
	require.Equal(t, http.StatusOK, editReplay.Code, editReplay.Body.String())
	assert.Equal(t, editAttemptID, editReplay.Header().Get("X-Product-Attempt-Id"))
	assert.Contains(t, editReplay.Body.String(), `"status":"confirmed"`)
	assert.Contains(t, editReplay.Body.String(), `"total_tokens":238`)

	diffBody, diffCT := buildMultipartImageBody(t,
		[][2]string{{"model", relayTestModel}, {"prompt", "different prompt"}},
		[]multipartFilePart{{fieldName: "image", filename: "first.png", contentType: "image/png", data: png1}},
	)
	editConflict := httptest.NewRecorder()
	engine.ServeHTTP(editConflict, fixture.requestRaw(t, controller.ProductImagesEditsPath, "img-edit-1", diffCT, diffBody, fixture.claims()))
	assert.Equal(t, http.StatusConflict, editConflict.Code, editConflict.Body.String())

	// 3. Valid indexed keys image[1] + image[0] allowed together and forwarded in sorted order.
	indexedBody, indexedCT := buildMultipartImageBody(t,
		[][2]string{{"model", relayTestModel}, {"prompt", "indexed order"}},
		[]multipartFilePart{
			{fieldName: "image[1]", filename: "second.png", contentType: "image/png", data: png2},
			{fieldName: "image[0]", filename: "first.png", contentType: "image/png", data: png1},
		},
	)
	indexedRec := httptest.NewRecorder()
	engine.ServeHTTP(indexedRec, fixture.requestRaw(t, controller.ProductImagesEditsPath, "img-edit-indexed", indexedCT, indexedBody, fixture.claims()))
	require.Equal(t, http.StatusOK, indexedRec.Code, indexedRec.Body.String())

	// Verify upstream received intact multipart payloads, X-Client-Request-Id, and stripped client headers.
	captured := h.upstream.captured()
	require.Len(t, captured, 2)

	assert.Equal(t, "/v1/images/edits", captured[0].URL)
	assert.Equal(t, editAttemptID, captured[0].Header.Get("X-Client-Request-Id"))
	assert.Equal(t, "Bearer fake-upstream-key", captured[0].Header.Get("Authorization"))
	for _, hName := range []string{"X-Api-Key", "X-Huanxi-Instance-Credential", "Idempotency-Key", "X-Idempotency-Key", "Cookie"} {
		assert.Empty(t, captured[0].Header.Get(hName))
	}
	form0 := parseCapturedMultipart(t, captured[0])
	assert.Equal(t, []string{relayTestModel}, form0.Value["model"])
	assert.Equal(t, []string{"combine two images"}, form0.Value["prompt"])
	require.Len(t, form0.File["image[]"], 2)
	assert.Equal(t, png1, readMultipartFileBytes(t, form0.File["image[]"][0]))
	assert.Equal(t, "image/png", form0.File["image[]"][0].Header.Get("Content-Type"))
	assert.Equal(t, png2, readMultipartFileBytes(t, form0.File["image[]"][1]))
	assert.Equal(t, "image/webp", form0.File["image[]"][1].Header.Get("Content-Type"))

	form1 := parseCapturedMultipart(t, captured[1])
	require.Len(t, form1.File["image[]"], 2)
	assert.Equal(t, png1, readMultipartFileBytes(t, form1.File["image[]"][0]), "image[0] must be sorted before image[1]")
	assert.Equal(t, png2, readMultipartFileBytes(t, form1.File["image[]"][1]))

	// Flush outbox to 02 and confirm measurement.
	scope := model.ProductCallScope{ProductID: "sample-product", Environment: "test", PartitionID: "relay-test"}
	reporter, err := service.NewProductUsageReporter(receiver.URL, "fixture-metering-key", scope)
	require.NoError(t, err)
	require.NoError(t, reporter.Flush(t.Context()))

	seenMu.Lock()
	defer seenMu.Unlock()
	require.Contains(t, seen, "usage-"+editAttemptID)
	assert.Equal(t, map[string]any{"status": "confirmed", "evidenceRef": "req_edit_1", "inputTokens": float64(42), "outputTokens": float64(196)}, seen["usage-"+editAttemptID]["measurement"])
}

func TestProductModelImagesEditsMultipartFailover(t *testing.T) {
	newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))

	primaryUpstream := newFakeUpstream(t)
	backupUpstream := newFakeUpstream(t)
	require.NoError(t, model.DB.Where("1 = 1").Delete(&model.Ability{}).Error)
	require.NoError(t, model.DB.Where("1 = 1").Delete(&model.Channel{}).Error)

	primaryBase := primaryUpstream.URL
	primaryOrg := "org-primary-img"
	primaryCh := &model.Channel{
		Type: constant.ChannelTypeOpenAI, Key: "primary-key", Status: common.ChannelStatusEnabled,
		Name: "primary-img", Models: relayTestModel, Group: "default", BaseURL: &primaryBase,
		OpenAIOrganization: &primaryOrg,
	}
	require.NoError(t, primaryCh.Insert())

	backupBase := backupUpstream.URL
	backupCh := &model.Channel{
		Type: constant.ChannelTypeOpenAI, Key: "backup-key", Status: common.ChannelStatusEnabled,
		Name: "backup-img", Models: relayTestModel, Group: "default", BaseURL: &backupBase,
	}
	require.NoError(t, backupCh.Insert())
	model.InitChannelCache()

	primaryUpstream.respond = func(w http.ResponseWriter, _ int, _ capturedRequest) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", "primary-edit-503")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"error":{"type":"server_error","message":"primary overloaded"}}`)
	}
	backupUpstream.respond = func(w http.ResponseWriter, _ int, _ capturedRequest) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", "backup-edit-ok")
		_, _ = io.WriteString(w, `{"created":1730000009,"data":[{"b64_json":"iVBORw0KGgo=","generation_id":"gen_edit_backup"}],"usage":{"input_tokens":33,"output_tokens":196,"total_tokens":229}}`)
	}

	fixture := newProductRouteFixture(t, primaryCh.Id, "http://127.0.0.1:1", 10)
	cfgData, err := common.Marshal(map[string]any{
		"issuer": "test-resource", "product_id": "sample-product", "environment": "test", "model": relayTestModel,
		"channel_ids": []int{primaryCh.Id, backupCh.Id}, "max_output_tokens": 64, "trust_file": fixture.trustPath,
		"billing_url": "http://127.0.0.1:1", "partition_id": "relay-test", "billing_account_ids": []string{"sample-payer"},
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(fixture.configPath, cfgData, 0600))
	engine := fixture.router(t)

	pngA := []byte("\x89PNG\r\n\x1a\nFAILOVER-IMAGE-A-\x00\xff\xfe\xfd")
	pngB := []byte("\x89PNG\r\n\x1a\nFAILOVER-IMAGE-B-\x01\x02\x03\x04")
	body, ct := buildMultipartImageBody(t,
		[][2]string{{"model", relayTestModel}, {"prompt", "failover edit"}},
		[]multipartFilePart{
			{fieldName: "image[]", filename: "a.png", contentType: "image/png", data: pngA},
			{fieldName: "image[]", filename: "b.png", contentType: "image/png", data: pngB},
		},
	)

	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, fixture.requestRaw(t, controller.ProductImagesEditsPath, "img-edit-failover", ct, body, fixture.claims()))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), `"generation_id":"gen_edit_backup"`)
	attemptID := rec.Header().Get("X-Product-Attempt-Id")

	require.Len(t, primaryUpstream.captured(), 1)
	require.Len(t, backupUpstream.captured(), 1)
	assert.Equal(t, "org-primary-img", primaryUpstream.captured()[0].Header.Get("OpenAI-Organization"))
	assert.Empty(t, backupUpstream.captured()[0].Header.Get("OpenAI-Organization"))
	assert.Equal(t, attemptID, backupUpstream.captured()[0].Header.Get("X-Client-Request-Id"))

	// Candidate 1 must receive completely intact multipart PNG bytes.
	backupForm := parseCapturedMultipart(t, backupUpstream.captured()[0])
	assert.Equal(t, []string{relayTestModel}, backupForm.Value["model"])
	assert.Equal(t, []string{"failover edit"}, backupForm.Value["prompt"])
	require.Len(t, backupForm.File["image[]"], 2)
	assert.Equal(t, pngA, readMultipartFileBytes(t, backupForm.File["image[]"][0]))
	assert.Equal(t, pngB, readMultipartFileBytes(t, backupForm.File["image[]"][1]))

	var stored model.ProductModelCall
	require.NoError(t, model.DB.Take(&stored, "call_id = ?", rec.Header().Get("X-Product-Call-Id")).Error)
	assert.Equal(t, model.ProductCallConfirmed, stored.State)
	assert.Equal(t, backupCh.Id, stored.ChannelID)
	assert.Equal(t, "backup-edit-ok", stored.ProviderRequest)
	assert.Equal(t, "gen_edit_backup", stored.ProviderReply)
	require.NotNil(t, stored.TotalTokens)
	assert.EqualValues(t, 229, *stored.TotalTokens)
}

func TestProductModelAllocationPreRenewalAndSyncFallbackZero429(t *testing.T) {
	h := newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))
	channel := h.install(t, h.newChannel(constant.ChannelTypeOpenAI, "fake-upstream-key"))

	const step int64 = 5
	var limitMu sync.Mutex
	currentLimit := step
	var renewCalls atomic.Int32
	gateSync := false
	syncGateEntered := make(chan struct{})
	syncGateRelease := make(chan struct{})
	unblockSyncGate := sync.OnceFunc(func() { close(syncGateRelease) })
	t.Cleanup(unblockSyncGate)

	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/v1/allocations" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var req struct {
			BillingAccountID string `json:"billingAccountId"`
			Audience         string `json:"audience"`
			PartitionID      string `json:"partitionId"`
			RenewFromLimit   *int64 `json:"renewFromLimit"`
		}
		if !assert.NoError(t, common.DecodeJsonBody(r.Body, &req)) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		assert.Equal(t, service.ProductResourceAudience, req.Audience)
		assert.Equal(t, "relay-test", req.PartitionID)
		require.NotNil(t, req.RenewFromLimit)

		limitMu.Lock()
		shouldGate := gateSync && *req.RenewFromLimit == 10
		limitMu.Unlock()
		if shouldGate {
			select {
			case <-syncGateEntered:
			default:
				close(syncGateEntered)
			}
			select {
			case <-syncGateRelease:
			case <-r.Context().Done():
				return
			}
		}

		renewCalls.Add(1)
		limitMu.Lock()
		if currentLimit <= *req.RenewFromLimit {
			currentLimit += step
		}
		nextLimit := currentLimit
		limitMu.Unlock()

		w.Header().Set("X-Huanxi-Contract-Version", service.ProductResourceContract)
		payload, _ := common.Marshal(map[string]any{
			"allocationId":     "sample-allocation",
			"billingAccountId": req.BillingAccountID,
			"audience":         service.ProductResourceAudience,
			"partitionId":      req.PartitionID,
			"admissionLimit":   nextLimit,
		})
		_, _ = w.Write(payload)
	}))
	t.Cleanup(peer.Close)

	fixture := newProductRouteFixture(t, channel.Id, peer.URL, step)
	product, err := controller.LoadProductRelay(fixture.configPath, "fixture-metering-key")
	require.NoError(t, err)
	t.Cleanup(product.WaitBackgroundRenewals)
	engine := gin.New()
	SetRelayRouter(engine)
	SetProductRelayRouter(engine, product)

	// Calls 1..3: below 80% of 5 -> zero renewals.
	for i := 1; i <= 3; i++ {
		rec := fixture.post(t, engine, fmt.Sprintf("pre-renew-%d", i), relayTestBody)
		require.Equal(t, http.StatusOK, rec.Code, "call %d: %s", i, rec.Body.String())
	}
	assert.Zero(t, renewCalls.Load())

	// Call 4: admitted=4 (80% of 5) triggers async pre-renewal 5 -> 10.
	rec4 := fixture.post(t, engine, "pre-renew-4", relayTestBody)
	require.Equal(t, http.StatusOK, rec4.Code, rec4.Body.String())
	product.WaitBackgroundRenewals()
	assert.Equal(t, int32(1), renewCalls.Load())

	// Gate renewal from 10 -> 15 so calls 8..10 finish before renewal completes,
	// forcing call 11 to hit ErrProductAllocationExhausted and exercise synchronous renewal + 1 retry.
	limitMu.Lock()
	gateSync = true
	limitMu.Unlock()

	for i := 5; i <= 10; i++ {
		rec := fixture.post(t, engine, fmt.Sprintf("pre-renew-%d", i), relayTestBody)
		require.Equal(t, http.StatusOK, rec.Code, "call %d: %s", i, rec.Body.String())
	}
	select {
	case <-syncGateEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("expected async pre-renewal from 10 to enter gate")
	}

	// Call 11 hits limit=10 exhausted while renewal 10->15 is in flight; joins singleflight and retries once.
	rec11Done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec11Done <- fixture.post(t, engine, "pre-renew-11", relayTestBody)
	}()
	time.Sleep(25 * time.Millisecond)
	unblockSyncGate()
	rec11 := <-rec11Done
	require.Equal(t, http.StatusOK, rec11.Code, "call 11 sync fallback failed: %s", rec11.Body.String())

	// Calls 12..15 continue seamlessly with zero 429s across all 15 calls.
	for i := 12; i <= 15; i++ {
		rec := fixture.post(t, engine, fmt.Sprintf("pre-renew-%d", i), relayTestBody)
		require.Equal(t, http.StatusOK, rec.Code, "call %d: %s", i, rec.Body.String())
	}
	product.WaitBackgroundRenewals()

	// Verify TrustFile persisted renewed admissionLimit (>= 15) across restart.
	rawTrust, err := os.ReadFile(fixture.trustPath)
	require.NoError(t, err)
	var persisted struct {
		Allocations map[string]struct {
			AdmissionLimit int64 `json:"admissionLimit"`
		} `json:"allocations"`
	}
	require.NoError(t, common.Unmarshal(rawTrust, &persisted))
	assert.GreaterOrEqual(t, persisted.Allocations["sample-payer"].AdmissionLimit, int64(15))
}

func TestProductModelAllocationRenewalTransient503AndPermanentRejections(t *testing.T) {
	h := newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))
	channel := h.install(t, h.newChannel(constant.ChannelTypeOpenAI, "fake-upstream-key"))

	var mode atomic.Value
	mode.Store("503")
	slowEntered := make(chan struct{})
	markSlowEntered := sync.OnceFunc(func() { close(slowEntered) })
	slowRelease := make(chan struct{})
	unblockSlow := sync.OnceFunc(func() { close(slowRelease) })
	t.Cleanup(unblockSlow)

	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/v1/allocations" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var req struct {
			BillingAccountID string `json:"billingAccountId"`
			PartitionID      string `json:"partitionId"`
		}
		_ = common.DecodeJsonBody(r.Body, &req)
		switch mode.Load().(string) {
		case "503":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":"upstream_unavailable"}`)
		case "timeout":
			markSlowEntered()
			select {
			case <-slowRelease:
			case <-r.Context().Done():
			}
		case "deleted":
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":"account_deleted"}`)
		case "overflow":
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":"allocation_limit_overflow"}`)
		case "ok":
			w.Header().Set("X-Huanxi-Contract-Version", service.ProductResourceContract)
			payload, _ := common.Marshal(map[string]any{
				"allocationId":     "sample-allocation",
				"billingAccountId": req.BillingAccountID,
				"audience":         service.ProductResourceAudience,
				"partitionId":      req.PartitionID,
				"admissionLimit":   2,
			})
			_, _ = w.Write(payload)
		}
	}))
	t.Cleanup(peer.Close)

	fixture := newProductRouteFixture(t, channel.Id, peer.URL, 1)
	product, err := controller.LoadProductRelay(fixture.configPath, "fixture-metering-key")
	require.NoError(t, err)
	t.Cleanup(product.WaitBackgroundRenewals)
	engine := gin.New()
	SetRelayRouter(engine)
	SetProductRelayRouter(engine, product)

	// Call 1 consumes the initial admissionLimit=1.
	rec1 := fixture.post(t, engine, "err-case-1", relayTestBody)
	require.Equal(t, http.StatusOK, rec1.Code, rec1.Body.String())
	product.WaitBackgroundRenewals()

	// Transient 503 from 02 -> 503 allocation_pending + Retry-After: 2.
	rec503 := fixture.post(t, engine, "err-case-2", relayTestBody)
	assert.Equal(t, http.StatusServiceUnavailable, rec503.Code, rec503.Body.String())
	assert.Contains(t, rec503.Body.String(), `"allocation_pending"`)
	assert.Equal(t, "2", rec503.Header().Get("Retry-After"))

	// Permanent 403 account_deleted from 02 -> 403 account_deleted (NOT 503).
	mode.Store("deleted")
	recDeleted := fixture.post(t, engine, "err-case-2", relayTestBody)
	assert.Equal(t, http.StatusForbidden, recDeleted.Code, recDeleted.Body.String())
	assert.Contains(t, recDeleted.Body.String(), `"account_deleted"`)
	assert.Empty(t, recDeleted.Header().Get("Retry-After"))

	// Permanent 409 allocation_limit_overflow from 02 -> 429 product_allocation_exhausted (NOT 503).
	mode.Store("overflow")
	recOverflow := fixture.post(t, engine, "err-case-2", relayTestBody)
	assert.Equal(t, http.StatusTooManyRequests, recOverflow.Code, recOverflow.Body.String())
	assert.Contains(t, recOverflow.Body.String(), `"product_allocation_exhausted"`)
	assert.Empty(t, recOverflow.Header().Get("Retry-After"))

	// Transient timeout from 02 -> 503 allocation_pending + Retry-After: 2.
	mode.Store("timeout")
	timeoutCtx, cancelTimeout := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancelTimeout()
	timeoutReq := fixture.request(t, "err-case-2", relayTestBody, fixture.claims()).WithContext(timeoutCtx)
	recTimeout := httptest.NewRecorder()
	engine.ServeHTTP(recTimeout, timeoutReq)
	assert.Equal(t, http.StatusServiceUnavailable, recTimeout.Code, recTimeout.Body.String())
	assert.Contains(t, recTimeout.Body.String(), `"allocation_pending"`)
	assert.Equal(t, "2", recTimeout.Header().Get("Retry-After"))
	select {
	case <-slowEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed-out renewal did not reach billing server")
	}
	unblockSlow()

	// Once 02 recovers, retrying with the SAME Idempotency-Key succeeds (proving rollback on exhaustion).
	mode.Store("ok")
	require.Eventually(t, func() bool {
		recRecovered := fixture.post(t, engine, "err-case-2", relayTestBody)
		return recRecovered.Code == http.StatusOK
	}, 2*time.Second, 10*time.Millisecond)
	product.WaitBackgroundRenewals()
}

type productEvidenceWant struct {
	usage      string
	status     string
	model      string
	cacheRead  *int64
	cacheWrite *int64
}

func assertProductEvidence(t *testing.T, call model.ProductModelCall, want productEvidenceWant) {
	t.Helper()
	assert.Equal(t, want.status, lo.FromPtr(call.ProviderUsageStatus))
	if want.usage == "" {
		assert.Nil(t, call.ProviderUsage)
	} else if assert.NotNil(t, call.ProviderUsage) {
		assert.JSONEq(t, want.usage, *call.ProviderUsage)
	}
	assert.Equal(t, want.model, lo.FromPtr(call.ResponseModel))
	assert.Equal(t, want.cacheRead, call.CacheReadTokens, "cache read")
	assert.Equal(t, want.cacheWrite, call.CacheWriteTokens, "cache write")
}

func storedProductCall(t *testing.T, response http.ResponseWriter) model.ProductModelCall {
	t.Helper()
	var call model.ProductModelCall
	require.NoError(t, model.DB.Take(&call, "call_id = ?", response.Header().Get("X-Product-Call-Id")).Error)
	return call
}

func assertProductSends(t *testing.T, call model.ProductModelCall, sends, ambiguous int) {
	t.Helper()
	assert.Equal(t, &sends, call.DispatchedSends, "dispatched sends")
	assert.Equal(t, &ambiguous, call.AmbiguousSends, "ambiguous sends")
}

type lockedLog struct {
	mu   sync.Mutex
	text strings.Builder
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}

func captureProductLogs(t *testing.T) *lockedLog {
	t.Helper()
	log := &lockedLog{}
	common.LogWriterMu.Lock()
	out, errOut := gin.DefaultWriter, gin.DefaultErrorWriter
	gin.DefaultWriter, gin.DefaultErrorWriter = log, log
	common.LogWriterMu.Unlock()
	t.Cleanup(func() {
		common.LogWriterMu.Lock()
		gin.DefaultWriter, gin.DefaultErrorWriter = out, errOut
		common.LogWriterMu.Unlock()
	})
	return log
}

func TestProductModelProviderUsageEvidence(t *testing.T) {
	h := newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))
	channel := h.install(t, h.newChannel(constant.ChannelTypeOpenAI, "fake-upstream-key"))
	fixture := newProductRouteFixture(t, channel.Id, "http://127.0.0.1:1", 100)
	engine := fixture.router(t)
	logs := captureProductLogs(t)

	const resolved = "gpt-4o-mini-2024-07-18"
	chat := func(usage string) string {
		return `{"id":"chatcmpl-e","object":"chat.completion","model":"` + resolved + `","choices":[{"index":0,"message":{"role":"assistant","content":"reply-content"},"finish_reason":"stop"}]` + usage + `}`
	}
	chatSSE := func(usage string) string {
		return `data: {"id":"chatcmpl-e","object":"chat.completion.chunk","model":"` + resolved + `","choices":[{"index":0,"delta":{"content":"reply-content"}}],"usage":{"prompt_tokens":1}}` + "\n\n" +
			`data: {"id":"chatcmpl-e","object":"chat.completion.chunk","model":"` + resolved + `","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":null}` + "\n\n" +
			`data: {"id":"chatcmpl-e","object":"chat.completion.chunk","model":"` + resolved + `","choices":[]` + usage + "}\n\ndata: [DONE]\n\n"
	}
	responses := func(usage string) string {
		return `{"id":"resp_e","object":"response","status":"completed","model":"` + resolved + `","output":[]` + usage + `}`
	}
	responsesSSE := func(usage string) string {
		return `data: {"type":"response.created","response":{"id":"resp_e","status":"in_progress","model":"` + resolved + `","usage":null}}` + "\n\n" +
			`data: {"type":"response.completed","response":` + responses(usage) + "}\n\n"
	}
	image := func(usage string) string {
		return `{"created":1,"data":[{"b64_json":"aW1n","generation_id":"gen_e"}]` + usage + `}`
	}
	const (
		chatWrites = `{"prompt_tokens":100,"completion_tokens":20,"total_tokens":120,"prompt_tokens_details":{"cached_tokens":40,"cache_write_tokens":30,"cache_write_tokens_details":{"ttl_30m_tokens":10,"ttl_12h_tokens":20},"cached_creation_tokens":30,"cache_creation_input_tokens":25,"audio_tokens":7},"completion_tokens_details":{"reasoning_tokens":5}}`
		respUsage  = `{"input_tokens":80,"output_tokens":25,"total_tokens":105,"input_tokens_details":{"cached_tokens":0,"cache_write_tokens":12}}`
		imageUsage = `{"input_tokens":14,"output_tokens":196,"input_tokens_details":{"text_tokens":10,"image_tokens":4}}`
		chatCounts = `"prompt_tokens":100,"completion_tokens":20,"total_tokens":120`
	)
	n := common.GetPointer[int64]
	manyFields := make([]string, 0, 2000)
	for i := range 2000 {
		manyFields = append(manyFields, fmt.Sprintf(`"extra_%d":%d`, i, i))
	}

	type evidenceCase struct {
		name    string
		path    string
		stream  bool
		reply   string
		state   string
		noCount bool
		want    productEvidenceWant
	}
	cases := []evidenceCase{
		{name: "chat json", path: controller.ProductChatPath, reply: chat(`,"usage":` + chatWrites),
			want: productEvidenceWant{usage: chatWrites, status: "stored", model: resolved, cacheRead: n(40), cacheWrite: n(30)}},
		{name: "chat stream", path: controller.ProductChatPath, stream: true, reply: chatSSE(`,"usage":` + chatWrites),
			want: productEvidenceWant{usage: chatWrites, status: "stored", model: resolved, cacheRead: n(40), cacheWrite: n(30)}},
		{name: "responses json", path: controller.ProductResponsesPath, reply: responses(`,"usage":` + respUsage),
			want: productEvidenceWant{usage: respUsage, status: "stored", model: resolved, cacheRead: n(0), cacheWrite: n(12)}},
		{name: "responses stream", path: controller.ProductResponsesPath, stream: true, reply: responsesSSE(`,"usage":` + respUsage),
			want: productEvidenceWant{usage: respUsage, status: "stored", model: resolved, cacheRead: n(0), cacheWrite: n(12)}},
		{name: "image without a declared model", path: controller.ProductImagesGenerationsPath, reply: image(`,"usage":` + imageUsage),
			want: productEvidenceWant{usage: imageUsage, status: "stored"}},
		{name: "deepseek cache hit", path: controller.ProductChatPath, reply: chat(`,"usage":{` + chatCounts + `,"prompt_cache_hit_tokens":64}`),
			want: productEvidenceWant{usage: `{` + chatCounts + `,"prompt_cache_hit_tokens":64}`, status: "stored", model: resolved, cacheRead: n(64)}},
		{name: "negative and oversized counts", path: controller.ProductChatPath, reply: chat(`,"usage":{` + chatCounts + `,"prompt_tokens_details":{"cached_tokens":-1,"cache_write_tokens":2147483648}}`),
			want: productEvidenceWant{usage: `{` + chatCounts + `,"prompt_tokens_details":{"cached_tokens":-1,"cache_write_tokens":2147483648}}`, status: "stored", model: resolved}},
		{name: "strings and hostile keys are dropped", path: controller.ProductChatPath,
			reply: chat(`,"usage":{` + chatCounts + `,"note":"sk-leaked-secret","sk-leaked-key":1,"` + strings.Repeat("k", 65) + `":1,"messages":[{"role":"user","content":"leaked-content","n":3},"leaked-item",true,null]}`),
			want:  productEvidenceWant{usage: `{` + chatCounts + `,"messages":[{"n":3},true,null]}`, status: "stored", model: resolved}},
		{name: "stream usage of the wrong shape", path: controller.ProductChatPath, stream: true, reply: chatSSE(`,"usage":"sk-leaked-secret"`),
			state: model.ProductCallPendingReview, noCount: true, want: productEvidenceWant{status: "invalid", model: resolved}},
		{name: "json usage of the wrong shape", path: controller.ProductChatPath, reply: chat(`,"usage":["leaked-content"]`),
			state: model.ProductCallPendingReview, noCount: true, want: productEvidenceWant{status: "invalid", model: resolved}},
		{name: "malformed body", path: controller.ProductResponsesPath, reply: `{"id":"resp_e","usage":{"input_tokens":`,
			state: model.ProductCallPendingReview, noCount: true, want: productEvidenceWant{status: "invalid"}},
		{name: "no usage", path: controller.ProductChatPath, reply: chat(""),
			state: model.ProductCallPendingReview, noCount: true, want: productEvidenceWant{status: "absent", model: resolved}},
		{name: "too large", path: controller.ProductChatPath, reply: chat(`,"usage":{` + chatCounts + `,"prompt_tokens_details":{"cached_tokens":9},` + strings.Join(manyFields, ",") + `}`),
			want: productEvidenceWant{status: "too_large", model: resolved, cacheRead: n(9)}},
		{name: "too deep", path: controller.ProductChatPath, reply: chat(`,"usage":{` + chatCounts + `,"d":` + strings.Repeat("[", 40) + strings.Repeat("]", 40) + `}`),
			want: productEvidenceWant{status: "invalid", model: resolved}},
		{name: "total mismatch", path: controller.ProductChatPath, reply: chat(`,"usage":{"prompt_tokens":100,"completion_tokens":20,"total_tokens":999}`),
			state: model.ProductCallPendingReview, noCount: true,
			want: productEvidenceWant{usage: `{"prompt_tokens":100,"completion_tokens":20,"total_tokens":999}`, status: "stored", model: resolved}},
		{name: "stream total mismatch", path: controller.ProductChatPath, stream: true, reply: chatSSE(`,"usage":{"prompt_tokens":100,"completion_tokens":20,"total_tokens":999}`),
			state: model.ProductCallPendingReview, noCount: true,
			want: productEvidenceWant{usage: `{"prompt_tokens":100,"completion_tokens":20,"total_tokens":999}`, status: "stored", model: resolved}},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h.upstream.respond = func(w http.ResponseWriter, _ int, _ capturedRequest) {
				w.Header().Set("Content-Type", "application/json")
				if tc.stream {
					w.Header().Set("Content-Type", "text/event-stream")
				}
				_, _ = io.WriteString(w, tc.reply)
			}
			body := relayTestBody
			switch tc.path {
			case controller.ProductResponsesPath:
				body = responsesTestBody
			case controller.ProductImagesGenerationsPath:
				body = `{"model":"` + relayTestModel + `","prompt":"cat"}`
			}
			if tc.stream {
				body = strings.TrimSuffix(body, "}") + `,"stream":true}`
			}
			call := storedProductCall(t, fixture.postPath(t, engine, tc.path, fmt.Sprintf("evidence-%d", i), body))

			assertProductEvidence(t, call, tc.want)
			assert.Equal(t, relayTestModel, call.UpstreamModel)
			assert.Nil(t, call.ChannelKeyIndex)
			if tc.state == "" {
				tc.state = model.ProductCallConfirmed
			}
			assert.Equal(t, tc.state, call.State)
			ambiguous := 0
			if tc.noCount {
				ambiguous = 1
				assert.Nil(t, call.InputTokens)
				assert.Nil(t, call.OutputTokens)
				assert.Nil(t, call.TotalTokens)
			} else {
				assert.NotNil(t, call.TotalTokens)
			}
			assertProductSends(t, call, 1, ambiguous)
		})
	}

	var stored []model.ProductModelCall
	require.NoError(t, model.DB.Find(&stored).Error)
	dump, err := common.Marshal(stored)
	require.NoError(t, err)
	for _, secret := range []string{"leaked", "reply-content", "hello there", "fake-upstream-key"} {
		assert.NotContains(t, string(dump), secret)
		assert.NotContains(t, logs.String(), secret)
	}
}

func TestProductModelSendCountsAndCandidateEvidence(t *testing.T) {
	newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))
	primary, backup := newFakeUpstream(t), newFakeUpstream(t)
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()

	install := func(name, baseURL, key string, info model.ChannelInfo) int {
		ch := &model.Channel{
			Type: constant.ChannelTypeOpenAI, Key: key, Status: common.ChannelStatusEnabled,
			Name: name, Models: relayTestModel, Group: "default", BaseURL: &baseURL, ChannelInfo: info,
		}
		require.NoError(t, ch.Insert())
		return ch.Id
	}
	usingKey := func(index int) model.ChannelInfo {
		return model.ChannelInfo{
			IsMultiKey: true, MultiKeySize: 2, MultiKeyMode: constant.MultiKeyModeRandom,
			MultiKeyStatusList: map[int]int{1 - index: common.ChannelStatusManuallyDisabled},
		}
	}
	secondKey := install("second-key", primary.URL, "key-a\nkey-b", usingKey(1))
	firstKey := install("first-key", primary.URL, "key-a\nkey-b", usingKey(0))
	single := install("single", backup.URL, "backup-key", model.ChannelInfo{})
	refused := install("refused", deadURL, "dead-key", model.ChannelInfo{})
	model.InitChannelCache()

	const usage = `{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15,"prompt_tokens_details":{"cached_tokens":4}}`
	answer := func(status int, usageField string) func(http.ResponseWriter, int, capturedRequest) {
		return func(w http.ResponseWriter, _ int, _ capturedRequest) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			if status != http.StatusOK {
				_, _ = io.WriteString(w, `{"error":{"type":"upstream","message":"failed"}}`)
				return
			}
			_, _ = io.WriteString(w, `{"id":"chatcmpl-s","model":"served-model","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]`+usageField+`}`)
		}
	}
	hangUp := func(w http.ResponseWriter, _ int, _ capturedRequest) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if assert.NoError(t, err) {
			_ = conn.Close()
		}
	}
	// A dropped connection leaves its handler unsynchronized with the next case.
	var primaryAnswer, backupAnswer atomic.Pointer[func(http.ResponseWriter, int, capturedRequest)]
	primary.respond = func(w http.ResponseWriter, n int, r capturedRequest) { (*primaryAnswer.Load())(w, n, r) }
	backup.respond = func(w http.ResponseWriter, n int, r capturedRequest) { (*backupAnswer.Load())(w, n, r) }
	ok := answer(http.StatusOK, `,"usage":`+usage)
	one, zero := 1, 0
	stored := productEvidenceWant{usage: usage, status: "stored", model: "served-model", cacheRead: common.GetPointer[int64](4)}

	for name, tc := range map[string]struct {
		channels         []int
		primary, backup  func(http.ResponseWriter, int, capturedRequest)
		state            string
		channel          int
		keyIndex         *int
		sends, ambiguous int
		want             productEvidenceWant
	}{
		"5xx then success":              {[]int{secondKey, single}, answer(503, ""), ok, model.ProductCallConfirmed, single, nil, 2, 1, stored},
		"429 then success":              {[]int{secondKey, single}, answer(429, ""), ok, model.ProductCallConfirmed, single, nil, 2, 0, stored},
		"refused then success":          {[]int{refused, single}, nil, ok, model.ProductCallConfirmed, single, nil, 1, 0, stored},
		"refused then 429":              {[]int{refused, single}, nil, answer(429, ""), model.ProductCallPendingReview, refused, nil, 1, 0, productEvidenceWant{}},
		"multi-key 5xx then 429":        {[]int{secondKey, single}, answer(503, ""), answer(429, ""), model.ProductCallPendingReview, secondKey, &one, 2, 1, productEvidenceWant{}},
		"5xx then a reply uncounted":    {[]int{firstKey, single}, answer(503, ""), answer(200, `,"usage":{"prompt_tokens":1}`), model.ProductCallPendingReview, firstKey, &zero, 2, 2, productEvidenceWant{}},
		"key index zero":                {[]int{firstKey}, ok, nil, model.ProductCallConfirmed, firstKey, &zero, 1, 0, stored},
		"connection lost after sending": {[]int{firstKey}, hangUp, nil, model.ProductCallPendingReview, firstKey, &zero, 1, 1, productEvidenceWant{}},
		"only a rejection":              {[]int{single}, nil, answer(400, ""), model.ProductCallRejected, single, nil, 1, 0, productEvidenceWant{}},
	} {
		t.Run(name, func(t *testing.T) {
			primaryAnswer.Store(&tc.primary)
			backupAnswer.Store(&tc.backup)
			fixture := newProductRouteFixture(t, tc.channels[0], "http://127.0.0.1:1", 100)
			config, err := common.Marshal(map[string]any{
				"issuer": "test-resource", "product_id": "sample-product", "environment": "test", "model": relayTestModel,
				"channel_ids": tc.channels, "max_output_tokens": 64, "trust_file": fixture.trustPath,
				"billing_url": "http://127.0.0.1:1", "partition_id": "relay-test", "billing_account_ids": []string{"sample-payer"},
			})
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(fixture.configPath, config, 0600))

			call := storedProductCall(t, fixture.post(t, fixture.router(t), strings.ReplaceAll("sends-"+name, " ", "-"), relayTestBody))

			assert.Equal(t, tc.state, call.State)
			assert.Equal(t, tc.channel, call.ChannelID)
			assert.Equal(t, tc.keyIndex, call.ChannelKeyIndex)
			assertProductSends(t, call, tc.sends, tc.ambiguous)
			assertProductEvidence(t, call, tc.want)
		})
	}
}

func TestProductModelStreamCutWithoutUsageIsAmbiguous(t *testing.T) {
	h := newRelayHarness(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}, &model.ProductByokBinding{}))
	channel := h.install(t, h.newChannel(constant.ChannelTypeOpenAI, "fake-upstream-key"))
	fixture := newProductRouteFixture(t, channel.Id, "http://127.0.0.1:1", 10)
	engine := fixture.router(t)
	constant.StreamingTimeout = 1 // newRelayHarness restores it.

	for name, disconnects := range map[string]bool{"client disconnect": true, "read timeout": false} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			h.upstream.respond = func(w http.ResponseWriter, _ int, _ capturedRequest) {
				w.Header().Set("Content-Type", "text/event-stream")
				chunk := `data: {"id":"chatcmpl-c","model":"gpt-4o-mini","choices":[{"index":0,"delta":{"content":"hi"}}]}` + "\n\n"
				_, _ = io.WriteString(w, chunk+chunk)
				w.(http.Flusher).Flush()
				if disconnects {
					cancel()
					return
				}
				time.Sleep(1500 * time.Millisecond)
			}
			response := httptest.NewRecorder()
			body := strings.TrimSuffix(relayTestBody, "}") + `,"stream":true}`
			engine.ServeHTTP(response, fixture.request(t, strings.ReplaceAll(name, " ", "-"), body, fixture.claims()).WithContext(ctx))

			call := storedProductCall(t, response)
			assert.Equal(t, model.ProductCallPendingReview, call.State)
			assert.Nil(t, call.TotalTokens)
			assertProductSends(t, call, 1, 1)
			assertProductEvidence(t, call, productEvidenceWant{status: "absent", model: "gpt-4o-mini"})
		})
	}
}
