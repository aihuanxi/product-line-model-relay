package model

import (
	"fmt"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func openProductModelCallTestDB(t *testing.T) {
	t.Helper()
	prev := DB
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&ProductModelCall{}, &ProductModelAllocation{}))
	DB = db
	t.Cleanup(func() {
		DB = prev
		if sqlDB, sqlErr := db.DB(); sqlErr == nil {
			_ = sqlDB.Close()
		}
	})
}

func TestBeginProductModelCallAdmittedAndRollbackOnExhausted(t *testing.T) {
	openProductModelCallTestDB(t)
	ctx := t.Context()
	const allocKey = "alloc-key-v18"
	const maxCalls int64 = 3

	for i := int64(1); i <= maxCalls; i++ {
		callID := fmt.Sprintf("call-%d", i)
		attemptID := fmt.Sprintf("attempt-%d", i)
		stored, chosen, admitted, err := BeginProductModelCall(ctx, ProductModelCall{
			CallID: callID, AttemptID: attemptID, RequestHash: "hash",
			ProductID: "sample-product", Environment: "test", ProductUserID: "u1",
			BillingAccountID: "acct-1", AllocationID: "alloc-1", Model: "gpt-4o-mini",
			State: ProductCallInFlight,
		}, allocKey, maxCalls)
		require.NoError(t, err)
		assert.True(t, chosen)
		assert.Equal(t, i, admitted)
		assert.Equal(t, attemptID, stored.AttemptID)
	}

	// Duplicate replay of an already admitted call must not increment admitted.
	replay, chosen, admitted, err := BeginProductModelCall(ctx, ProductModelCall{
		CallID: "call-1", AttemptID: "attempt-1-dup", RequestHash: "hash",
		ProductID: "sample-product", Environment: "test", ProductUserID: "u1",
		BillingAccountID: "acct-1", AllocationID: "alloc-1", Model: "gpt-4o-mini",
		State: ProductCallInFlight,
	}, allocKey, maxCalls)
	require.NoError(t, err)
	assert.False(t, chosen)
	assert.Zero(t, admitted)
	assert.Equal(t, "attempt-1", replay.AttemptID)

	// Exhausted call must fail with ErrProductAllocationExhausted and rollback both call and counter.
	_, chosen, admitted, err = BeginProductModelCall(ctx, ProductModelCall{
		CallID: "call-4", AttemptID: "attempt-4", RequestHash: "hash",
		ProductID: "sample-product", Environment: "test", ProductUserID: "u1",
		BillingAccountID: "acct-1", AllocationID: "alloc-1", Model: "gpt-4o-mini",
		State: ProductCallInFlight,
	}, allocKey, maxCalls)
	require.ErrorIs(t, err, ErrProductAllocationExhausted)
	assert.False(t, chosen)
	assert.Zero(t, admitted)

	// Verify counter was NOT incremented and call-4 was rolled back.
	var alloc ProductModelAllocation
	require.NoError(t, DB.Take(&alloc, "id = ?", allocKey).Error)
	assert.Equal(t, maxCalls, alloc.Admitted)
	_, found, findErr := FindProductModelCall(ctx, "call-4")
	require.NoError(t, findErr)
	assert.False(t, found)

	// After raising maxCalls (renewal), the same CallID can now be admitted as #4.
	stored, chosen, admitted, err := BeginProductModelCall(ctx, ProductModelCall{
		CallID: "call-4", AttemptID: "attempt-4-retry", RequestHash: "hash",
		ProductID: "sample-product", Environment: "test", ProductUserID: "u1",
		BillingAccountID: "acct-1", AllocationID: "alloc-1", Model: "gpt-4o-mini",
		State: ProductCallInFlight,
	}, allocKey, maxCalls+3)
	require.NoError(t, err)
	assert.True(t, chosen)
	assert.Equal(t, int64(4), admitted)
	assert.Equal(t, "attempt-4-retry", stored.AttemptID)
}

func TestProductModelCallExpiredReviewLeavesSendCountsUnrecorded(t *testing.T) {
	openProductModelCallTestDB(t)
	ctx := t.Context()
	scope := ProductCallScope{ProductID: "sample-product", Environment: "test", PartitionID: "p1"}
	call, chosen, _, err := BeginProductModelCall(ctx, ProductModelCall{
		CallID: "crashed", AttemptID: "crashed-attempt", ProductID: scope.ProductID, Environment: scope.Environment,
		DeliveryScope: scope.Key(), State: ProductCallInFlight, ReviewAfter: 10,
	}, "alloc-crashed", 1)
	require.NoError(t, err)
	require.True(t, chosen)

	keyIndex, sends := 0, 1
	call.ChannelID, call.ChannelKeyIndex, call.DispatchedSends, call.AmbiguousSends = 7, &keyIndex, &sends, &sends
	require.NoError(t, call.RecordProviderEvidence(ctx))
	require.NoError(t, scope.ReviewExpired(ctx, 11))

	stored, found, err := FindProductModelCall(ctx, "crashed")
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, ProductCallPendingReview, stored.State)
	assert.Equal(t, 7, stored.ChannelID)
	assert.Equal(t, &keyIndex, stored.ChannelKeyIndex)
	assert.Nil(t, stored.DispatchedSends)
	assert.Nil(t, stored.AmbiguousSends)
	assert.Nil(t, stored.ProviderUsageStatus)
	assert.Nil(t, stored.CacheReadTokens)
}
