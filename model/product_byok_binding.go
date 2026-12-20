package model

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	ProductByokProviderOpenAI     = "openai"
	ProductByokProviderAnthropic  = "anthropic"
	ProductByokProviderOpenRouter = "openrouter"
	ProductByokProviderNovita     = "novita"

	ProductByokStatusActive   = "active"
	ProductByokStatusDisabled = "disabled"

	ProductByokFallbackPlatformPool = "platform_pool"
	ProductByokFallbackReject       = "reject"

	productByokCipherPrefix = "v1:"
	productByokCacheTTL     = 2 * time.Second
)

var (
	ErrProductByokEncryptionUnavailable = errors.New("product BYOK encryption key is not configured")
	ErrProductByokAPIKeyRequired        = errors.New("product BYOK API key is required")
	ErrProductByokDecryptFailed         = errors.New("unable to decrypt product BYOK API key")
)

var validProductByokProviders = []string{
	ProductByokProviderOpenAI,
	ProductByokProviderAnthropic,
	ProductByokProviderOpenRouter,
	ProductByokProviderNovita,
}

type ProductByokBinding struct {
	ID               uint   `gorm:"primaryKey"`
	BillingAccountID string `gorm:"size:128;not null;uniqueIndex:idx_product_byok_acct_provider,priority:1"`
	Provider         string `gorm:"size:32;not null;uniqueIndex:idx_product_byok_acct_provider,priority:2"`
	ProductID        string `gorm:"size:128;not null;index"`
	Environment      string `gorm:"size:128;not null;index"`
	CredentialID     string `gorm:"size:128;not null"`
	BaseURL          string `gorm:"size:512;not null;default:''"`
	EncryptedAPIKey  string `gorm:"type:text;not null"`
	DefaultModel     string `gorm:"size:255;not null;default:''"`
	KeyVersion       int    `gorm:"not null;default:1"`
	KeyFingerprint   string `gorm:"size:128;not null;default:''"`
	Status           string `gorm:"size:16;not null;default:'active'"`
	FallbackPolicy   string `gorm:"size:32;not null;default:'platform_pool'"`
	CreatedAt        int64  `gorm:"autoCreateTime:milli"`
	UpdatedAt        int64  `gorm:"autoUpdateTime:milli"`
}

func (ProductByokBinding) TableName() string {
	return "product_byok_bindings"
}

func IsValidProductByokProvider(provider string) bool {
	return slices.Contains(validProductByokProviders, provider)
}

type productByokCacheEntry struct {
	bindings  []ProductByokBinding
	expiresAt time.Time
}

var productByokCache = struct {
	mu         sync.RWMutex
	generation uint64
	entries    map[string]productByokCacheEntry
}{
	entries: make(map[string]productByokCacheEntry),
}

// InvalidateProductByokCache evicts cached bindings for a billing account immediately.
func InvalidateProductByokCache(billingAccountID string) {
	productByokCache.mu.Lock()
	productByokCache.generation++
	if billingAccountID == "" {
		clear(productByokCache.entries)
	} else {
		delete(productByokCache.entries, billingAccountID)
	}
	productByokCache.mu.Unlock()
}

func resolveProductByokEncryptionKey() ([]byte, error) {
	raw := strings.TrimSpace(os.Getenv("PRODUCT_BYOK_ENCRYPTION_KEY"))
	if raw == "" {
		return nil, ErrProductByokEncryptionUnavailable
	}
	if len(raw) == 64 {
		if key, err := hex.DecodeString(raw); err == nil && len(key) == 32 {
			return key, nil
		}
	}
	if key, err := base64.StdEncoding.DecodeString(raw); err == nil && len(key) == 32 {
		return key, nil
	}
	if key, err := base64.RawStdEncoding.DecodeString(raw); err == nil && len(key) == 32 {
		return key, nil
	}
	if len(raw) == 32 {
		return []byte(raw), nil
	}
	sum := sha256.Sum256([]byte(raw))
	return sum[:], nil
}

func productByokAAD(billingAccountID, provider, productID, environment string) []byte {
	return []byte(billingAccountID + "\x00" + provider + "\x00" + productID + "\x00" + environment)
}

// EncryptProductByokAPIKey seals an API key using AES-256-GCM bound to the binding identity.
func EncryptProductByokAPIKey(billingAccountID, provider, productID, environment, plainAPIKey string) (string, error) {
	if plainAPIKey == "" {
		return "", ErrProductByokAPIKeyRequired
	}
	key, err := resolveProductByokEncryptionKey()
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	aad := productByokAAD(billingAccountID, provider, productID, environment)
	sealed := gcm.Seal(nonce, nonce, []byte(plainAPIKey), aad)
	return productByokCipherPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// DecryptAPIKey decrypts the sealed API key for in-memory relay dispatch only.
func (b ProductByokBinding) DecryptAPIKey() (string, error) {
	key, err := resolveProductByokEncryptionKey()
	if err != nil {
		return "", err
	}
	encoded, ok := strings.CutPrefix(b.EncryptedAPIKey, productByokCipherPrefix)
	if !ok || encoded == "" {
		return "", ErrProductByokDecryptFailed
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", ErrProductByokDecryptFailed
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", ErrProductByokDecryptFailed
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", ErrProductByokDecryptFailed
	}
	nonceSize := gcm.NonceSize()
	if len(raw) <= nonceSize {
		return "", ErrProductByokDecryptFailed
	}
	nonce, ciphertext := raw[:nonceSize], raw[nonceSize:]
	aad := productByokAAD(b.BillingAccountID, b.Provider, b.ProductID, b.Environment)
	plain, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return "", ErrProductByokDecryptFailed
	}
	return string(plain), nil
}

// GetCachedProductByokBindings returns bindings for billingAccountID using a 2s RWMutex cache.
func GetCachedProductByokBindings(ctx context.Context, billingAccountID string) ([]ProductByokBinding, error) {
	if billingAccountID == "" || DB == nil {
		return nil, nil
	}
	now := time.Now()
	productByokCache.mu.RLock()
	gen := productByokCache.generation
	entry, found := productByokCache.entries[billingAccountID]
	productByokCache.mu.RUnlock()
	if found && now.Before(entry.expiresAt) {
		return slices.Clone(entry.bindings), nil
	}

	var bindings []ProductByokBinding
	if err := DB.WithContext(ctx).
		Where("billing_account_id = ?", billingAccountID).
		Order("provider ASC").
		Find(&bindings).Error; err != nil {
		return nil, err
	}

	productByokCache.mu.Lock()
	if productByokCache.generation == gen {
		productByokCache.entries[billingAccountID] = productByokCacheEntry{
			bindings:  slices.Clone(bindings),
			expiresAt: time.Now().Add(productByokCacheTTL),
		}
	}
	productByokCache.mu.Unlock()
	return bindings, nil
}

// UpsertProductByokBinding creates or updates a (billing_account_id, provider) binding and invalidates cache.
func UpsertProductByokBinding(ctx context.Context, candidate ProductByokBinding, plainAPIKey string) (ProductByokBinding, error) {
	if _, err := resolveProductByokEncryptionKey(); err != nil {
		return ProductByokBinding{}, err
	}
	var stored ProductByokBinding
	err := DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var existing ProductByokBinding
		findErr := tx.Take(&existing, "billing_account_id = ? AND provider = ?", candidate.BillingAccountID, candidate.Provider).Error
		switch {
		case errors.Is(findErr, gorm.ErrRecordNotFound):
			sealed := ""
			if plainAPIKey != "" {
				var encErr error
				sealed, encErr = EncryptProductByokAPIKey(candidate.BillingAccountID, candidate.Provider, candidate.ProductID, candidate.Environment, plainAPIKey)
				if encErr != nil {
					return encErr
				}
			} else if candidate.Status != ProductByokStatusDisabled {
				return ErrProductByokAPIKeyRequired
			}
			candidate.EncryptedAPIKey = sealed
			now := time.Now().UnixMilli()
			candidate.CreatedAt = now
			candidate.UpdatedAt = now
			if err := tx.Clauses(clause.OnConflict{
				Columns: []clause.Column{{Name: "billing_account_id"}, {Name: "provider"}},
				DoUpdates: clause.AssignmentColumns([]string{
					"product_id", "environment", "credential_id", "base_url",
					"encrypted_api_key", "default_model", "key_version",
					"key_fingerprint", "status", "fallback_policy", "updated_at",
				}),
			}).Create(&candidate).Error; err != nil {
				return err
			}
			return tx.Take(&stored, "billing_account_id = ? AND provider = ?", candidate.BillingAccountID, candidate.Provider).Error
		case findErr != nil:
			return findErr
		default:
			sealed := existing.EncryptedAPIKey
			if plainAPIKey != "" {
				var encErr error
				sealed, encErr = EncryptProductByokAPIKey(candidate.BillingAccountID, candidate.Provider, candidate.ProductID, candidate.Environment, plainAPIKey)
				if encErr != nil {
					return encErr
				}
			} else if candidate.Status == ProductByokStatusActive && (sealed == "" || candidate.KeyVersion != existing.KeyVersion) {
				return ErrProductByokAPIKeyRequired
			}
			now := time.Now().UnixMilli()
			if err := tx.Model(&ProductByokBinding{}).
				Where("billing_account_id = ? AND provider = ?", candidate.BillingAccountID, candidate.Provider).
				Updates(map[string]any{
					"product_id":        candidate.ProductID,
					"environment":       candidate.Environment,
					"credential_id":     candidate.CredentialID,
					"base_url":          candidate.BaseURL,
					"encrypted_api_key": sealed,
					"default_model":     candidate.DefaultModel,
					"key_version":       candidate.KeyVersion,
					"key_fingerprint":   candidate.KeyFingerprint,
					"status":            candidate.Status,
					"fallback_policy":   candidate.FallbackPolicy,
					"updated_at":        now,
				}).Error; err != nil {
				return err
			}
			return tx.Take(&stored, "billing_account_id = ? AND provider = ?", candidate.BillingAccountID, candidate.Provider).Error
		}
	})
	if err != nil {
		return ProductByokBinding{}, err
	}
	InvalidateProductByokCache(candidate.BillingAccountID)
	return stored, nil
}

// DeleteProductByokBinding deletes a (billing_account_id, provider) binding (optionally constrained by credentialID) and invalidates cache.
func DeleteProductByokBinding(ctx context.Context, billingAccountID, provider, credentialID string) error {
	query := DB.WithContext(ctx).Where("billing_account_id = ? AND provider = ?", billingAccountID, provider)
	if credentialID != "" {
		query = query.Where("credential_id = ?", credentialID)
	}
	result := query.Delete(&ProductByokBinding{})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}
	InvalidateProductByokCache(billingAccountID)
	return nil
}
