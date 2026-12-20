package model

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	ProductCallInFlight      = "in_flight"
	ProductCallConfirmed     = "confirmed"
	ProductCallRejected      = "rejected"
	ProductCallPendingReview = "pending_review"
)

var (
	ErrProductAllocationExhausted  = errors.New("product model allocation exhausted")
	ErrProductConfirmationConflict = errors.New("product model usage confirmation conflicts with the recorded attempt")
)

type ProductCallScope struct {
	ProductID   string
	Environment string
	PartitionID string
}

// Key preserves the exact scope even when the database compares text case-insensitively.
func (scope ProductCallScope) Key() string {
	digest := sha256.Sum256([]byte(scope.ProductID + "\x00" + scope.Environment + "\x00" + scope.PartitionID))
	return hex.EncodeToString(digest[:])
}

type ProductModelCall struct {
	CallID           string `gorm:"size:64;primaryKey"`
	AttemptID        string `gorm:"size:36;not null;uniqueIndex"`
	RequestHash      string `gorm:"size:64;not null"`
	ProductID        string `gorm:"size:128;not null"`
	Environment      string `gorm:"size:128;not null"`
	DeliveryScope    string `gorm:"size:64;not null;default:'';index"`
	ProductUserID    string `gorm:"size:128;not null"`
	WorkspaceID      string `gorm:"size:128;not null"`
	BillingAccountID string `gorm:"size:128;not null"`
	OrganizationID   string `gorm:"size:128;not null"`
	InstanceID       string `gorm:"size:128;not null"`
	AccessID         string `gorm:"size:128;not null"`
	IssuanceID       string `gorm:"size:128;not null"`
	AllocationID     string `gorm:"size:128;not null"`
	Model            string `gorm:"size:255;not null"`
	ChannelID        int
	UpstreamModel    string `gorm:"size:255"`
	BillingMode      string `gorm:"size:16;not null;default:''"`
	ByokCredentialID string `gorm:"size:128;not null;default:''"`
	ByokProvider     string `gorm:"size:32;not null;default:''"`
	ByokKeyVersion   int    `gorm:"not null;default:0"`
	ProviderRequest  string `gorm:"size:128"`
	ProviderReply    string `gorm:"size:128"`
	ReviewEvidence   string `gorm:"size:128;not null;default:''"`
	State            string `gorm:"size:24;not null;index:idx_product_call_review"`
	InputTokens      *int64
	OutputTokens     *int64
	TotalTokens      *int64
	CreatedAt        int64 `gorm:"autoCreateTime:milli"`
	FinishedAt       int64
	ReviewAfter      int64 `gorm:"index:idx_product_call_review"`
	DeliverAfter     int64 `gorm:"index"`
	DeliveryTries    int
	DeliveredAt      int64
}

type ProductModelAllocation struct {
	ID       string `gorm:"size:64;primaryKey"`
	Admitted int64  `gorm:"not null"`
}

// FindProductModelCall looks up a previously recorded call by its derived ID.
func FindProductModelCall(ctx context.Context, callID string) (ProductModelCall, bool, error) {
	var stored ProductModelCall
	err := DB.WithContext(ctx).Take(&stored, "call_id = ?", callID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ProductModelCall{}, false, nil
	}
	return stored, err == nil, err
}

// BeginProductModelCall reserves the call and one admission in the same
// transaction. The stored attempt identifies the winning replica, and admitted
// reports the updated allocation admission count when chosen is true.
func BeginProductModelCall(ctx context.Context, candidate ProductModelCall, allocationKey string, maxCalls int64) (ProductModelCall, bool, int64, error) {
	var stored ProductModelCall
	var admitted int64
	err := DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		conflict := clause.OnConflict{DoNothing: true}
		if err := tx.Clauses(conflict).Create(&candidate).Error; err != nil {
			return err
		}
		if err := tx.First(&stored, "call_id = ?", candidate.CallID).Error; err != nil {
			return err
		}
		if stored.AttemptID != candidate.AttemptID {
			return nil
		}
		if err := tx.Clauses(conflict).Create(&ProductModelAllocation{ID: allocationKey}).Error; err != nil {
			return err
		}
		admission := tx.Model(&ProductModelAllocation{}).
			Where("id = ? AND admitted < ?", allocationKey, maxCalls).
			UpdateColumn("admitted", gorm.Expr("admitted + 1"))
		if admission.Error != nil {
			return admission.Error
		}
		if admission.RowsAffected == 0 {
			return ErrProductAllocationExhausted
		}
		var alloc ProductModelAllocation
		if err := tx.Select("admitted").Take(&alloc, "id = ?", allocationKey).Error; err != nil {
			return err
		}
		admitted = alloc.Admitted
		return nil
	})
	if err != nil {
		return stored, false, 0, err
	}
	return stored, stored.AttemptID == candidate.AttemptID, admitted, nil
}

func (call ProductModelCall) RecordProviderEvidence(ctx context.Context) error {
	return DB.WithContext(ctx).Model(&ProductModelCall{}).
		Where("call_id = ? AND state = ?", call.CallID, ProductCallInFlight).
		Updates(map[string]any{
			"channel_id": call.ChannelID, "provider_request": call.ProviderRequest, "provider_reply": call.ProviderReply, "upstream_model": call.UpstreamModel,
		}).Error
}

func (call ProductModelCall) Finish(ctx context.Context, state string) error {
	now := time.Now().Unix()
	due := int64(0)
	if state == ProductCallConfirmed || state == ProductCallPendingReview {
		due = now
	}
	update := DB.WithContext(ctx).Model(&ProductModelCall{}).
		Where("call_id = ? AND state = ?", call.CallID, ProductCallInFlight).
		Updates(map[string]any{
			"state": state, "finished_at": now, "deliver_after": due,
			"channel_id": call.ChannelID, "provider_request": call.ProviderRequest, "provider_reply": call.ProviderReply, "upstream_model": call.UpstreamModel,
			"input_tokens": call.InputTokens, "output_tokens": call.OutputTokens, "total_tokens": call.TotalTokens,
		})
	if update.Error == nil && update.RowsAffected != 1 {
		return errors.New("product model attempt is no longer in flight")
	}
	return update.Error
}

func (call ProductModelCall) ConfirmReviewedUsage(ctx context.Context, evidence string, input, output int64) error {
	db := DB.WithContext(ctx)
	now := time.Now().Unix()
	update := db.Model(&ProductModelCall{}).
		Where("call_id = ? AND attempt_id = ? AND state = ?", call.CallID, call.AttemptID, ProductCallPendingReview).
		Updates(map[string]any{
			"state": ProductCallConfirmed, "finished_at": now, "review_evidence": evidence,
			"input_tokens": input, "output_tokens": output, "total_tokens": input + output,
			"deliver_after": now, "delivery_tries": 0, "delivered_at": 0,
		})
	if update.Error != nil || update.RowsAffected == 1 {
		return update.Error
	}
	var stored ProductModelCall
	if err := db.Take(&stored, "call_id = ? AND attempt_id = ?", call.CallID, call.AttemptID).Error; err != nil {
		return err
	}
	if stored.State == ProductCallConfirmed && stored.ReviewEvidence == evidence && stored.InputTokens != nil &&
		*stored.InputTokens == input && stored.OutputTokens != nil && *stored.OutputTokens == output {
		return nil
	}
	return ErrProductConfirmationConflict
}

// ReviewExpiredProductModelCalls recovers attempts whose process died before
// recording a result. The original attempt remains the authority for review.
func (scope ProductCallScope) ReviewExpired(ctx context.Context, now int64) error {
	return scope.calls(ctx).
		Where("state = ? AND review_after <= ?", ProductCallInFlight, now).
		Updates(map[string]any{"state": ProductCallPendingReview, "finished_at": now, "deliver_after": now}).Error
}

func (scope ProductCallScope) Due(ctx context.Context, now int64, limit int) ([]ProductModelCall, error) {
	var calls []ProductModelCall
	err := scope.calls(ctx).Where("deliver_after > 0 AND deliver_after <= ?", now).
		Order("deliver_after, call_id").Limit(limit).Find(&calls).Error
	return calls, err
}

func (scope ProductCallScope) calls(ctx context.Context) *gorm.DB {
	return DB.WithContext(ctx).Model(&ProductModelCall{}).Where("delivery_scope = ?", scope.Key())
}

func (call ProductModelCall) ClaimDelivery(ctx context.Context, next int64) (bool, error) {
	result := DB.WithContext(ctx).Model(&ProductModelCall{}).
		Where("call_id = ? AND state = ? AND deliver_after = ? AND delivery_tries = ?", call.CallID, call.State, call.DeliverAfter, call.DeliveryTries).
		Updates(map[string]any{"deliver_after": next, "delivery_tries": gorm.Expr("delivery_tries + 1")})
	return result.RowsAffected == 1, result.Error
}

func (call ProductModelCall) AckDelivery(ctx context.Context, now int64) error {
	return DB.WithContext(ctx).Model(&ProductModelCall{}).
		Where("call_id = ? AND state = ? AND delivery_tries = ?", call.CallID, call.State, call.DeliveryTries+1).
		Updates(map[string]any{"deliver_after": 0, "delivered_at": now}).Error
}
