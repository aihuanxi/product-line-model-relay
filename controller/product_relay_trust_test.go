package controller

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func writeTestProductRelayFiles(t *testing.T, billingURL string, extraConfig map[string]any, allocations map[string]productAllocation) (string, string) {
	t.Helper()
	dir := t.TempDir()
	pub, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	trustPath := filepath.Join(dir, "trust.json")
	material := productVerificationMaterial{
		Snapshot: productVerificationSnapshot{
			ContractVersion: service.ProductResourceContract,
			ProductID:       "sample-product",
			Environment:     "test",
			Audience:        service.ProductResourceAudience,
			Version:         1,
			Keys: []productVerificationKey{{
				KeyID:     "test-key",
				Type:      "OKP",
				Curve:     "Ed25519",
				Algorithm: "EdDSA",
				Use:       "sig",
				PublicKey: base64.RawURLEncoding.EncodeToString(pub),
			}},
		},
		Allocations: allocations,
	}
	trustBytes, err := common.Marshal(material)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(trustPath, trustBytes, 0600))

	cfg := map[string]any{
		"issuer":            "test-resource",
		"product_id":        "sample-product",
		"environment":       "test",
		"model":             "gpt-4o-mini",
		"channel_id":        1,
		"max_output_tokens": 64,
		"trust_file":        trustPath,
		"billing_url":       billingURL,
		"partition_id":      "relay-test",
	}
	for k, v := range extraConfig {
		cfg[k] = v
	}
	cfgBytes, err := common.Marshal(cfg)
	require.NoError(t, err)
	cfgPath := filepath.Join(dir, "route.json")
	require.NoError(t, os.WriteFile(cfgPath, cfgBytes, 0600))
	return cfgPath, trustPath
}

func TestLoadProductRelaySyncIntervalConfig(t *testing.T) {
	// Default when omitted -> 15s.
	cfgPath, _ := writeTestProductRelayFiles(t, "http://127.0.0.1:1", nil, nil)
	relay, err := LoadProductRelay(cfgPath, "fixture-token")
	require.NoError(t, err)
	assert.Equal(t, 15*time.Second, relay.effectiveSyncInterval())

	// Valid custom values: 1, 3, 300.
	for _, seconds := range []int{1, 3, 300} {
		cfgPath, _ = writeTestProductRelayFiles(t, "http://127.0.0.1:1", map[string]any{
			"sync_interval_seconds": seconds,
		}, nil)
		relay, err = LoadProductRelay(cfgPath, "fixture-token")
		require.NoError(t, err, "seconds=%d", seconds)
		assert.Equal(t, time.Duration(seconds)*time.Second, relay.effectiveSyncInterval())
	}

	// Invalid values: 0, -1, 301 must be rejected.
	for _, seconds := range []int{0, -1, 301} {
		cfgPath, _ = writeTestProductRelayFiles(t, "http://127.0.0.1:1", map[string]any{
			"sync_interval_seconds": seconds,
		}, nil)
		relay, err = LoadProductRelay(cfgPath, "fixture-token")
		assert.Error(t, err, "seconds=%d should fail validation", seconds)
		assert.Nil(t, relay)
	}
}

func TestProductRelayRunUsesConfiguredSyncInterval(t *testing.T) {
	prevDB := model.DB
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}))
	model.DB = db
	t.Cleanup(func() {
		model.DB = prevDB
		if sqlDB, sqlErr := db.DB(); sqlErr == nil {
			_ = sqlDB.Close()
		}
	})

	var syncHits atomic.Int32
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/internal/v1/resource-verification/changes") {
			syncHits.Add(1)
			w.Header().Set("X-Huanxi-Contract-Version", service.ProductResourceContract)
			payload, _ := common.Marshal(productVerificationChanges{
				ContractVersion: service.ProductResourceContract,
				ProductID:       "sample-product",
				Environment:     "test",
				Audience:        service.ProductResourceAudience,
				FromVersion:     1,
				ToVersion:       1,
				LatestVersion:   1,
			})
			_, _ = w.Write(payload)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(peer.Close)

	cfgPath, _ := writeTestProductRelayFiles(t, peer.URL, map[string]any{
		"sync_interval_seconds": 1,
	}, nil)
	relay, err := LoadProductRelay(cfgPath, "fixture-token")
	require.NoError(t, err)
	assert.Equal(t, time.Second, relay.effectiveSyncInterval())

	// Use a 100ms ticker override on the loaded struct to verify Run polls on r.syncInterval without sleeping multiple seconds.
	relay.syncInterval = 80 * time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		relay.Run(ctx)
	}()
	require.Eventually(t, func() bool {
		return syncHits.Load() >= 3
	}, 2*time.Second, 20*time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("relay.Run did not exit on cancel")
	}
}

func TestRenewAllocationSingleflightMonotonicAndAtomicPersistence(t *testing.T) {
	var calls atomic.Int32
	gateEntered := make(chan struct{})
	releaseGate := make(chan struct{})
	unblockGate := sync.OnceFunc(func() { close(releaseGate) })
	t.Cleanup(unblockGate)

	var seenMu sync.Mutex
	var seenReq map[string]any

	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "/internal/v1/allocations", r.URL.Path)
		assert.Equal(t, "Bearer fixture-token", r.Header.Get("Authorization"))
		var req map[string]any
		require.NoError(t, common.DecodeJsonBody(r.Body, &req))
		seenMu.Lock()
		seenReq = req
		seenMu.Unlock()

		floor := int64(req["renewFromLimit"].(float64))
		switch floor {
		case 5:
			if calls.Add(1) == 1 {
				close(gateEntered)
			}
			select {
			case <-releaseGate:
			case <-r.Context().Done():
				return
			}
			w.Header().Set("X-Huanxi-Contract-Version", service.ProductResourceContract)
			payload, _ := common.Marshal(productAllocation{
				ID:               "alloc-1",
				BillingAccountID: "acct-1",
				Audience:         service.ProductResourceAudience,
				PartitionID:      "relay-test",
				AdmissionLimit:   10,
			})
			_, _ = w.Write(payload)
		case 10:
			// Simulate a stale server response returning a lower admissionLimit (8 < 10).
			w.Header().Set("X-Huanxi-Contract-Version", service.ProductResourceContract)
			payload, _ := common.Marshal(productAllocation{
				ID:               "alloc-1",
				BillingAccountID: "acct-1",
				Audience:         service.ProductResourceAudience,
				PartitionID:      "relay-test",
				AdmissionLimit:   8,
			})
			_, _ = w.Write(payload)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(peer.Close)

	cfgPath, trustPath := writeTestProductRelayFiles(t, peer.URL, nil, map[string]productAllocation{
		"acct-1": {
			ID:               "alloc-1",
			BillingAccountID: "acct-1",
			Audience:         service.ProductResourceAudience,
			PartitionID:      "relay-test",
			AdmissionLimit:   5,
		},
	})
	relay, err := LoadProductRelay(cfgPath, "fixture-token")
	require.NoError(t, err)

	// Launch 4 concurrent renewals for the same (acct-1, 5) floor -> singleflight deduplicates to 1 HTTP call.
	var wg sync.WaitGroup
	results := make([]productAllocation, 4)
	errs := make([]error, 4)
	for i := range 4 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = relay.renewAllocation(t.Context(), "acct-1", 5)
		}(i)
	}
	select {
	case <-gateEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("renewAllocation did not call billing server")
	}
	time.Sleep(25 * time.Millisecond)
	unblockGate()
	wg.Wait()

	assert.Equal(t, int32(1), calls.Load(), "singleflight must coalesce concurrent renewals with same key")
	for i := range 4 {
		require.NoError(t, errs[i])
		assert.Equal(t, int64(10), results[i].AdmissionLimit)
	}

	seenMu.Lock()
	assert.Equal(t, "acct-1", seenReq["billingAccountId"])
	assert.Equal(t, service.ProductResourceAudience, seenReq["audience"])
	assert.Equal(t, "relay-test", seenReq["partitionId"])
	assert.Equal(t, float64(5), seenReq["renewFromLimit"])
	seenMu.Unlock()

	// Verify TrustFile was atomically persisted with no leftover temp files.
	entries, err := os.ReadDir(filepath.Dir(trustPath))
	require.NoError(t, err)
	for _, entry := range entries {
		assert.False(t, strings.HasPrefix(entry.Name(), ".product-verification-"), "temp file leaked: %s", entry.Name())
	}
	reloaded, err := LoadProductRelay(cfgPath, "fixture-token")
	require.NoError(t, err)
	assert.Equal(t, int64(10), reloaded.trust.Load().material.Allocations["acct-1"].AdmissionLimit)

	// Monotonic overwrite protection: a stale response with AdmissionLimit=8 must NOT downgrade 10 -> 8.
	got, err := relay.renewAllocation(t.Context(), "acct-1", 10)
	require.NoError(t, err)
	assert.Equal(t, int64(10), got.AdmissionLimit)
	assert.Equal(t, int64(10), relay.trust.Load().material.Allocations["acct-1"].AdmissionLimit)

	// Reload from disk and verify disk file still has AdmissionLimit=10.
	reloadedAfterStale, err := LoadProductRelay(cfgPath, "fixture-token")
	require.NoError(t, err)
	assert.Equal(t, int64(10), reloadedAfterStale.trust.Load().material.Allocations["acct-1"].AdmissionLimit)
}

func TestClassifyAllocationError(t *testing.T) {
	// Transient HTTP errors.
	for _, status := range []int{http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout, http.StatusTooManyRequests, http.StatusRequestTimeout} {
		classified := classifyAllocationError(&service.ProductBillingHTTPError{
			Path: "/internal/v1/allocations", StatusCode: status, Code: "busy",
		})
		assert.True(t, classified.Transient, "status=%d should be transient", status)
		assert.Equal(t, status, classified.StatusCode)
	}

	// Permanent HTTP rejections.
	for _, tc := range []struct {
		status int
		code   string
	}{
		{http.StatusForbidden, "account_deleted"},
		{http.StatusConflict, "allocation_limit_overflow"},
		{http.StatusBadRequest, "invalid_request"},
		{http.StatusNotFound, "account_not_found"},
	} {
		classified := classifyAllocationError(&service.ProductBillingHTTPError{
			Path: "/internal/v1/allocations", StatusCode: tc.status, Code: tc.code,
		})
		assert.False(t, classified.Transient, "status=%d should be permanent", tc.status)
		assert.Equal(t, tc.status, classified.StatusCode)
		assert.Equal(t, tc.code, classified.Code)
	}

	// Network/timeout errors are transient.
	assert.True(t, classifyAllocationError(context.DeadlineExceeded).Transient)
	assert.True(t, classifyAllocationError(errors.New("resource billing unavailable")).Transient)
}

func TestTriggerAsyncRenewalDedupAndShutdownSafe(t *testing.T) {
	prevDB := model.DB
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&model.ProductModelCall{}, &model.ProductModelAllocation{}))
	model.DB = db
	t.Cleanup(func() {
		model.DB = prevDB
		if sqlDB, sqlErr := db.DB(); sqlErr == nil {
			_ = sqlDB.Close()
		}
	})

	var allocCalls atomic.Int32
	gateEntered := make(chan struct{})
	releaseGate := make(chan struct{})
	markEntered := sync.OnceFunc(func() { close(gateEntered) })
	unblockGate := sync.OnceFunc(func() { close(releaseGate) })
	t.Cleanup(unblockGate)

	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/internal/v1/allocations":
			allocCalls.Add(1)
			markEntered()
			select {
			case <-releaseGate:
			case <-r.Context().Done():
				return
			}
			w.Header().Set("X-Huanxi-Contract-Version", service.ProductResourceContract)
			payload, _ := common.Marshal(productAllocation{
				ID:               "alloc-1",
				BillingAccountID: "acct-1",
				Audience:         service.ProductResourceAudience,
				PartitionID:      "relay-test",
				AdmissionLimit:   10,
			})
			_, _ = w.Write(payload)
		case strings.HasPrefix(r.URL.Path, "/internal/v1/resource-verification/changes"):
			w.Header().Set("X-Huanxi-Contract-Version", service.ProductResourceContract)
			payload, _ := common.Marshal(productVerificationChanges{
				ContractVersion: service.ProductResourceContract,
				ProductID:       "sample-product",
				Environment:     "test",
				Audience:        service.ProductResourceAudience,
				FromVersion:     1,
				ToVersion:       1,
				LatestVersion:   1,
			})
			_, _ = w.Write(payload)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(peer.Close)

	cfgPath, _ := writeTestProductRelayFiles(t, peer.URL, nil, map[string]productAllocation{
		"acct-1": {
			ID:               "alloc-1",
			BillingAccountID: "acct-1",
			Audience:         service.ProductResourceAudience,
			PartitionID:      "relay-test",
			AdmissionLimit:   5,
		},
	})
	relay, err := LoadProductRelay(cfgPath, "fixture-token")
	require.NoError(t, err)

	// (a) Concurrent triggerAsyncRenewal calls on the same sfKey spawn only 1 background goroutine.
	var spamWG sync.WaitGroup
	for range 16 {
		spamWG.Add(1)
		go func() {
			defer spamWG.Done()
			relay.triggerAsyncRenewal("acct-1", 5)
		}()
	}
	select {
	case <-gateEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("async renewal did not reach billing server")
	}
	spamWG.Wait()

	relay.bgMu.Lock()
	inFlightCount := len(relay.bgInFlight)
	relay.bgMu.Unlock()
	assert.Equal(t, 1, inFlightCount, "same sfKey must have at most 1 in-flight async renewal goroutine")
	assert.Equal(t, int32(1), allocCalls.Load())

	unblockGate()
	relay.WaitBackgroundRenewals()

	relay.bgMu.Lock()
	assert.Empty(t, relay.bgInFlight)
	relay.bgMu.Unlock()
	assert.Equal(t, int64(10), relay.trust.Load().material.Allocations["acct-1"].AdmissionLimit)

	// (b) triggerAsyncRenewal racing with and after Run(ctx) cancellation must not panic under -race.
	relay.syncInterval = 20 * time.Millisecond
	runCtx, cancelRun := context.WithCancel(t.Context())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		relay.Run(runCtx)
	}()

	var raceWG sync.WaitGroup
	for i := range 8 {
		raceWG.Add(1)
		go func(idx int) {
			defer raceWG.Done()
			relay.triggerAsyncRenewal("acct-1", int64(10+idx))
		}(i)
	}
	cancelRun()
	raceWG.Wait()
	select {
	case <-runDone:
	case <-time.After(3 * time.Second):
		t.Fatal("relay.Run did not exit on cancel")
	}

	// Post-shutdown triggerAsyncRenewal must be a safe no-op.
	beforeCalls := allocCalls.Load()
	relay.triggerAsyncRenewal("acct-1", 99)
	assert.Equal(t, beforeCalls, allocCalls.Load())
}
