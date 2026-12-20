package controller

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/relay/helper"
	"github.com/QuantumNous/new-api/service"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/sync/singleflight"
)

const (
	productAllocationTimeout   = 5 * time.Second
	productRenewalTimeout      = 10 * time.Second
	defaultSyncIntervalSeconds = 15
	minSyncIntervalSeconds     = 1
	maxSyncIntervalSeconds     = 300
	maxVerificationPages       = 50
)

type productRelayConfig struct {
	Issuer              string   `json:"issuer"`
	ProductID           string   `json:"product_id"`
	Environment         string   `json:"environment"`
	Model               string   `json:"model"`
	Models              []string `json:"models"`
	ChannelID           int      `json:"channel_id"`
	ChannelIDs          []int    `json:"channel_ids"`
	MaxOutputTokens     uint     `json:"max_output_tokens"`
	TrustFile           string   `json:"trust_file"`
	BillingURL          string   `json:"billing_url"`
	PartitionID         string   `json:"partition_id"`
	BillingAccountIDs   []string `json:"billing_account_ids"`
	SyncIntervalSeconds *int     `json:"sync_interval_seconds"`
}

type productVerificationKey struct {
	KeyID       string     `json:"kid"`
	Type        string     `json:"kty"`
	Curve       string     `json:"crv"`
	Algorithm   string     `json:"alg"`
	Use         string     `json:"use"`
	PublicKey   string     `json:"x"`
	VerifyUntil *time.Time `json:"verifyUntil"`
}

type productVerificationInstance struct {
	ID               string `json:"runtimeInstanceId"`
	Generation       int    `json:"generation"`
	CredentialSHA256 string `json:"credentialSha256"`
}

type productVerificationRevocation struct {
	AccessID  string    `json:"accessId"`
	RevokedAt time.Time `json:"revokedAt"`
}

type productVerificationSnapshot struct {
	ContractVersion string                          `json:"contractVersion"`
	ProductID       string                          `json:"productId"`
	Environment     string                          `json:"environment"`
	Audience        string                          `json:"audience"`
	Version         uint64                          `json:"version"`
	Keys            []productVerificationKey        `json:"keys"`
	Instances       []productVerificationInstance   `json:"instances"`
	Revocations     []productVerificationRevocation `json:"revocations"`
}

type productVerificationChange struct {
	Version           uint64                         `json:"version"`
	Kind              string                         `json:"kind"`
	Key               *productVerificationKey        `json:"key,omitempty"`
	Instance          *productVerificationInstance   `json:"instance,omitempty"`
	RuntimeInstanceID string                         `json:"runtimeInstanceId,omitempty"`
	Revocation        *productVerificationRevocation `json:"revocation,omitempty"`
}

type productVerificationChanges struct {
	ContractVersion string                      `json:"contractVersion"`
	ProductID       string                      `json:"productId"`
	Environment     string                      `json:"environment"`
	Audience        string                      `json:"audience"`
	FromVersion     uint64                      `json:"fromVersion"`
	ToVersion       uint64                      `json:"toVersion"`
	LatestVersion   uint64                      `json:"latestVersion"`
	Changes         []productVerificationChange `json:"changes"`
}

type productAllocation struct {
	ID               string `json:"allocationId"`
	BillingAccountID string `json:"billingAccountId"`
	Audience         string `json:"audience"`
	PartitionID      string `json:"partitionId"`
	AdmissionLimit   int64  `json:"admissionLimit"`
}

type productVerificationMaterial struct {
	Snapshot    productVerificationSnapshot  `json:"snapshot"`
	Allocations map[string]productAllocation `json:"allocations"`
}

type productTrustedKey struct {
	publicKey   ed25519.PublicKey
	verifyUntil *time.Time
}

type productRelayTrust struct {
	material  productVerificationMaterial
	keys      map[string]productTrustedKey
	instances map[string][sha256.Size]byte
	revoked   map[string]bool
}

type productGrant struct {
	jwt.RegisteredClaims
	AccessID         string   `json:"accessId"`
	ProductID        string   `json:"productId"`
	Environment      string   `json:"environment"`
	WorkspaceID      string   `json:"workspaceId"`
	OrganizationID   string   `json:"organizationId"`
	InstanceID       string   `json:"runtimeInstanceId"`
	BillingAccountID string   `json:"billingAccountId"`
	Scope            []string `json:"scope"`
}

type ProductRelay struct {
	config                productRelayConfig
	syncInterval          time.Duration
	trust                 atomic.Pointer[productRelayTrust]
	trustMu               sync.Mutex
	allocations           singleflight.Group
	renewals              singleflight.Group
	allocationTimeout     time.Duration
	renewalTimeout        time.Duration
	bgMu                  sync.Mutex
	bgStopped             bool
	bgInFlight            map[string]struct{}
	bgRenewals            sync.WaitGroup
	reporter              *service.ProductUsageReporter
	allowTestLoopbackByok bool
	byokHostLookup        func(string) ([]net.IP, error)
	byokDialResolver      func(ctx context.Context, host string) ([]net.IPAddr, error)
}

type productAllocationError struct {
	Transient  bool
	StatusCode int
	Code       string
	Err        error
}

func (e *productAllocationError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	if e.Code != "" {
		return e.Code
	}
	return fmt.Sprintf("product allocation error (status %d)", e.StatusCode)
}

func (e *productAllocationError) Unwrap() error {
	return e.Err
}

func classifyAllocationError(err error) *productAllocationError {
	if err == nil {
		return nil
	}
	var allocErr *productAllocationError
	if errors.As(err, &allocErr) {
		return allocErr
	}
	var httpErr *service.ProductBillingHTTPError
	if errors.As(err, &httpErr) {
		transient := httpErr.StatusCode >= http.StatusInternalServerError ||
			httpErr.StatusCode == http.StatusTooManyRequests ||
			httpErr.StatusCode == http.StatusRequestTimeout
		return &productAllocationError{
			Transient:  transient,
			StatusCode: httpErr.StatusCode,
			Code:       httpErr.Code,
			Err:        err,
		}
	}
	return &productAllocationError{
		Transient: true,
		Err:       err,
	}
}

func LoadProductRelay(path, serviceToken string) (*ProductRelay, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	r := &ProductRelay{
		allocationTimeout: productAllocationTimeout,
		renewalTimeout:    productRenewalTimeout,
	}
	if err := common.Unmarshal(data, &r.config); err != nil {
		return nil, errors.New("invalid product relay configuration JSON")
	}
	cfg := r.config
	syncIntervalSeconds := defaultSyncIntervalSeconds
	if cfg.SyncIntervalSeconds != nil {
		if *cfg.SyncIntervalSeconds < minSyncIntervalSeconds || *cfg.SyncIntervalSeconds > maxSyncIntervalSeconds {
			return nil, errors.New("incomplete or invalid product relay configuration")
		}
		syncIntervalSeconds = *cfg.SyncIntervalSeconds
	}
	r.syncInterval = time.Duration(syncIntervalSeconds) * time.Second
	allowedModels := make([]string, 0, len(cfg.Models)+1)
	if cfg.Model != "" {
		if len(cfg.Model) > 128 {
			return nil, errors.New("incomplete or invalid product relay configuration")
		}
		allowedModels = append(allowedModels, cfg.Model)
	}
	for _, m := range cfg.Models {
		if m == "" || len(m) > 128 {
			return nil, errors.New("incomplete or invalid product relay configuration")
		}
		if !slices.Contains(allowedModels, m) {
			allowedModels = append(allowedModels, m)
		}
	}
	if cfg.ChannelID < 0 {
		return nil, errors.New("incomplete or invalid product relay configuration")
	}
	channelIDs := make([]int, 0, len(cfg.ChannelIDs)+1)
	for _, id := range cfg.ChannelIDs {
		if id <= 0 {
			return nil, errors.New("incomplete or invalid product relay configuration")
		}
		if !slices.Contains(channelIDs, id) {
			channelIDs = append(channelIDs, id)
		}
	}
	if cfg.ChannelID > 0 && !slices.Contains(channelIDs, cfg.ChannelID) {
		channelIDs = append(channelIDs, cfg.ChannelID)
	}
	if cfg.Issuer == "" || !validProductID(cfg.ProductID) || !validProductID(cfg.Environment) ||
		len(allowedModels) == 0 || len(channelIDs) == 0 || cfg.TrustFile == "" ||
		cfg.MaxOutputTokens == 0 || helper.ExceedsMaxTokensLimit(&cfg.MaxOutputTokens) ||
		!validProductID(cfg.PartitionID) ||
		slices.ContainsFunc(cfg.BillingAccountIDs, func(id string) bool { return !validProductID(id) }) {
		return nil, errors.New("incomplete or invalid product relay configuration")
	}
	r.config.Models = allowedModels
	if r.config.Model == "" {
		r.config.Model = allowedModels[0]
	}
	r.config.ChannelIDs = channelIDs
	r.config.ChannelID = channelIDs[0]
	r.reporter, err = service.NewProductUsageReporter(cfg.BillingURL, serviceToken, model.ProductCallScope{
		ProductID: cfg.ProductID, Environment: cfg.Environment, PartitionID: cfg.PartitionID,
	})
	if err != nil {
		return nil, err
	}
	data, err = os.ReadFile(cfg.TrustFile)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		common.SysError("unable to read cached product verification")
		return r, nil
	}
	var material productVerificationMaterial
	if err := common.Unmarshal(data, &material); err != nil {
		common.SysError("invalid product verification cache JSON")
		return r, nil
	}
	trust, err := r.compileTrust(material)
	if err != nil {
		common.SysError("unable to restore cached product verification: " + err.Error())
		return r, nil
	}
	r.trust.Store(trust)
	return r, nil
}

// Ready reports whether this relay has loaded a valid verification snapshot.
func (r *ProductRelay) Ready() bool {
	return r != nil && r.trust.Load() != nil
}

func (r *ProductRelay) effectiveAllocationTimeout() time.Duration {
	if r.allocationTimeout > 0 {
		return r.allocationTimeout
	}
	return productAllocationTimeout
}

func (r *ProductRelay) effectiveRenewalTimeout() time.Duration {
	if r.renewalTimeout > 0 {
		return r.renewalTimeout
	}
	return productRenewalTimeout
}

func (r *ProductRelay) effectiveSyncInterval() time.Duration {
	if r.syncInterval > 0 {
		return r.syncInterval
	}
	return defaultSyncIntervalSeconds * time.Second
}

// WaitBackgroundRenewals waits for any in-flight async pre-renewal goroutines.
func (r *ProductRelay) WaitBackgroundRenewals() {
	if r == nil {
		return
	}
	r.bgRenewals.Wait()
}

func (r *ProductRelay) compileTrust(material productVerificationMaterial) (*productRelayTrust, error) {
	snapshot := material.Snapshot
	if snapshot.ContractVersion != service.ProductResourceContract || snapshot.Audience != service.ProductResourceAudience ||
		snapshot.ProductID != r.config.ProductID || snapshot.Environment != r.config.Environment {
		return nil, errors.New("unexpected product verification realm or contract")
	}
	allocations := make(map[string]productAllocation, len(material.Allocations))
	for account, allocation := range material.Allocations {
		if !validProductID(account) || !r.validAllocation(account, allocation) {
			return nil, errors.New("invalid product allocation")
		}
		allocations[account] = allocation
	}
	material.Allocations = allocations
	trust := &productRelayTrust{
		material:  material,
		keys:      make(map[string]productTrustedKey, len(snapshot.Keys)),
		instances: make(map[string][sha256.Size]byte, len(snapshot.Instances)),
		revoked:   make(map[string]bool, len(snapshot.Revocations)),
	}
	for _, key := range snapshot.Keys {
		raw, err := base64.RawURLEncoding.DecodeString(key.PublicKey)
		if err != nil || len(raw) != ed25519.PublicKeySize || !validProductID(key.KeyID) ||
			key.Type != "OKP" || key.Curve != "Ed25519" || key.Algorithm != "EdDSA" || key.Use != "sig" {
			return nil, errors.New("invalid product verification key")
		}
		trust.keys[key.KeyID] = productTrustedKey{ed25519.PublicKey(raw), key.VerifyUntil}
	}
	for _, instance := range snapshot.Instances {
		raw, err := hex.DecodeString(instance.CredentialSHA256)
		if err != nil || len(raw) != sha256.Size || !validProductID(instance.ID) || instance.Generation < 1 {
			return nil, errors.New("invalid product verification instance")
		}
		trust.instances[instance.ID] = [sha256.Size]byte(raw)
	}
	for _, revocation := range snapshot.Revocations {
		trust.revoked[revocation.AccessID] = true
	}
	return trust, nil
}

func (r *ProductRelay) validAllocation(account string, allocation productAllocation) bool {
	return allocation.BillingAccountID == account && allocation.Audience == service.ProductResourceAudience &&
		allocation.PartitionID == r.config.PartitionID && validProductID(allocation.ID) && allocation.AdmissionLimit >= 0
}

func (r *ProductRelay) Run(ctx context.Context) {
	r.bgMu.Lock()
	r.bgStopped = false
	r.bgMu.Unlock()
	var reporter sync.WaitGroup
	reporter.Go(func() { r.reporter.Run(ctx) })
	defer func() {
		r.bgMu.Lock()
		r.bgStopped = true
		r.bgMu.Unlock()
		r.bgRenewals.Wait()
	}()
	defer reporter.Wait()
	ticker := time.NewTicker(r.effectiveSyncInterval())
	defer ticker.Stop()
	nextAccount := 0
	for ctx.Err() == nil {
		if err := r.syncTrust(ctx, &nextAccount); err != nil && ctx.Err() == nil {
			common.SysError("sync product verification: " + err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (r *ProductRelay) upsertAllocation(billingAccountID string, allocation productAllocation) (productAllocation, error) {
	r.trustMu.Lock()
	defer r.trustMu.Unlock()
	latest := r.trust.Load()
	if latest == nil {
		return productAllocation{}, errors.New("product verification unavailable")
	}
	if existing, exists := latest.material.Allocations[billingAccountID]; exists && allocation.AdmissionLimit <= existing.AdmissionLimit {
		return existing, nil
	}
	material := latest.material
	material.Allocations = make(map[string]productAllocation, len(latest.material.Allocations)+1)
	maps.Copy(material.Allocations, latest.material.Allocations)
	material.Allocations[billingAccountID] = allocation
	if err := r.storeTrustLocked(material); err != nil {
		return productAllocation{}, err
	}
	return allocation, nil
}

func (r *ProductRelay) ensureAllocation(ctx context.Context, billingAccountID string) (productAllocation, error) {
	if current := r.trust.Load(); current != nil {
		if allocation, exists := current.material.Allocations[billingAccountID]; exists {
			return allocation, nil
		}
	}
	timeout := r.effectiveAllocationTimeout()
	ch := r.allocations.DoChan(billingAccountID, func() (any, error) {
		if current := r.trust.Load(); current != nil {
			if allocation, exists := current.material.Allocations[billingAccountID]; exists {
				return allocation, nil
			}
		}
		allocCtx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		var allocation productAllocation
		request := map[string]string{"billingAccountId": billingAccountID, "partitionId": r.config.PartitionID}
		if err := r.reporter.ResourceJSON(allocCtx, http.MethodPost, "/internal/v1/allocations", request, &allocation); err != nil {
			return productAllocation{}, classifyAllocationError(err)
		}
		if !r.validAllocation(billingAccountID, allocation) {
			return productAllocation{}, classifyAllocationError(errors.New("invalid product allocation"))
		}
		return r.upsertAllocation(billingAccountID, allocation)
	})
	waitTimer := time.NewTimer(timeout)
	defer waitTimer.Stop()
	select {
	case result := <-ch:
		if result.Err != nil {
			return productAllocation{}, classifyAllocationError(result.Err)
		}
		return result.Val.(productAllocation), nil
	case <-ctx.Done():
		return productAllocation{}, classifyAllocationError(ctx.Err())
	case <-waitTimer.C:
		return productAllocation{}, classifyAllocationError(errors.New("product allocation timed out"))
	}
}

func (r *ProductRelay) renewAllocation(ctx context.Context, billingAccountID string, renewFloor int64) (productAllocation, error) {
	if current := r.trust.Load(); current != nil {
		if existing, exists := current.material.Allocations[billingAccountID]; exists && existing.AdmissionLimit > renewFloor {
			return existing, nil
		}
	}
	timeout := r.effectiveRenewalTimeout()
	sfKey := fmt.Sprintf("%s:%d", billingAccountID, renewFloor)
	ch := r.renewals.DoChan(sfKey, func() (any, error) {
		if current := r.trust.Load(); current != nil {
			if existing, exists := current.material.Allocations[billingAccountID]; exists && existing.AdmissionLimit > renewFloor {
				return existing, nil
			}
		}
		allocCtx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		var allocation productAllocation
		request := map[string]any{
			"billingAccountId": billingAccountID,
			"audience":         service.ProductResourceAudience,
			"partitionId":      r.config.PartitionID,
			"renewFromLimit":   renewFloor,
		}
		if err := r.reporter.ResourceJSON(allocCtx, http.MethodPost, "/internal/v1/allocations", request, &allocation); err != nil {
			return productAllocation{}, classifyAllocationError(err)
		}
		if !r.validAllocation(billingAccountID, allocation) {
			return productAllocation{}, classifyAllocationError(errors.New("invalid product allocation"))
		}
		return r.upsertAllocation(billingAccountID, allocation)
	})
	waitTimer := time.NewTimer(timeout)
	defer waitTimer.Stop()
	select {
	case result := <-ch:
		if result.Err != nil {
			return productAllocation{}, classifyAllocationError(result.Err)
		}
		return result.Val.(productAllocation), nil
	case <-ctx.Done():
		return productAllocation{}, classifyAllocationError(ctx.Err())
	case <-waitTimer.C:
		return productAllocation{}, classifyAllocationError(errors.New("product allocation renewal timed out"))
	}
}

func shouldPreRenewAllocation(admitted, limit int64) bool {
	if limit <= 0 || admitted <= 0 {
		return false
	}
	if admitted >= limit {
		return true
	}
	if limit > math.MaxInt64/5 {
		return admitted >= (limit/5)*4
	}
	return admitted*5 >= limit*4
}

func (r *ProductRelay) triggerAsyncRenewal(billingAccountID string, renewFloor int64) {
	if current := r.trust.Load(); current != nil {
		if existing, exists := current.material.Allocations[billingAccountID]; exists && existing.AdmissionLimit > renewFloor {
			return
		}
	}
	sfKey := fmt.Sprintf("%s:%d", billingAccountID, renewFloor)
	r.bgMu.Lock()
	if r.bgStopped {
		r.bgMu.Unlock()
		return
	}
	if r.bgInFlight == nil {
		r.bgInFlight = make(map[string]struct{})
	}
	if _, active := r.bgInFlight[sfKey]; active {
		r.bgMu.Unlock()
		return
	}
	r.bgInFlight[sfKey] = struct{}{}
	r.bgRenewals.Add(1)
	r.bgMu.Unlock()
	go func() {
		defer func() {
			r.bgMu.Lock()
			delete(r.bgInFlight, sfKey)
			r.bgMu.Unlock()
			r.bgRenewals.Done()
		}()
		bgCtx, cancel := context.WithTimeout(context.Background(), r.effectiveRenewalTimeout())
		defer cancel()
		if _, err := r.renewAllocation(bgCtx, billingAccountID, renewFloor); err != nil {
			common.SysError("async renew product allocation: " + err.Error())
		}
	}()
}

func (r *ProductRelay) syncTrust(ctx context.Context, nextAccount *int) error {
	current := r.trust.Load()
	needSnapshot := current == nil || current.material.Snapshot.Version > math.MaxInt32
	allowReset := false

	if !needSnapshot {
		updated, fallback, reset, err := r.fetchIncrementalChanges(ctx, current.material.Snapshot)
		if err != nil {
			return err
		}
		if fallback {
			needSnapshot = true
			allowReset = reset
		} else if updated.Version > current.material.Snapshot.Version {
			if err := r.saveSnapshot(updated, false); err != nil {
				return err
			}
		}
	}

	if needSnapshot {
		var snapshot productVerificationSnapshot
		if err := r.reporter.ResourceJSON(ctx, http.MethodGet, "/internal/v1/resource-verification/snapshot", nil, &snapshot); err != nil {
			return err
		}
		if err := r.saveSnapshot(snapshot, allowReset); err != nil {
			return err
		}
	}

	// Publish revocations before pre-warming any legacy static billing accounts.
	// Unlisted accounts are provisioned dynamically on first verified request.
	accounts := r.config.BillingAccountIDs
	if len(accounts) == 0 {
		return nil
	}
	provisioning, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var allocationErr error
	for range len(accounts) {
		if provisioning.Err() != nil {
			break
		}
		account := accounts[*nextAccount]
		*nextAccount = (*nextAccount + 1) % len(accounts)
		if latest := r.trust.Load(); latest != nil {
			if _, exists := latest.material.Allocations[account]; exists {
				continue
			}
		}
		if _, err := r.ensureAllocation(provisioning, account); err != nil {
			allocationErr = errors.Join(allocationErr, err)
		}
	}
	return allocationErr
}

func (r *ProductRelay) fetchIncrementalChanges(ctx context.Context, base productVerificationSnapshot) (productVerificationSnapshot, bool, bool, error) {
	snapshot := base
	for range maxVerificationPages {
		var delta productVerificationChanges
		path := fmt.Sprintf("/internal/v1/resource-verification/changes?after=%d", snapshot.Version)
		err := r.reporter.ResourceJSON(ctx, http.MethodGet, path, nil, &delta)
		if err != nil {
			var httpErr *service.ProductBillingHTTPError
			if errors.As(err, &httpErr) {
				if httpErr.StatusCode == http.StatusConflict && (httpErr.Code == "" || httpErr.Code == "snapshot_required") {
					return productVerificationSnapshot{}, true, true, nil
				}
				if httpErr.StatusCode == http.StatusNotFound || httpErr.StatusCode == http.StatusMethodNotAllowed || httpErr.StatusCode == http.StatusNotImplemented {
					return productVerificationSnapshot{}, true, false, nil
				}
			}
			return productVerificationSnapshot{}, false, false, err
		}
		next, err := applyVerificationChanges(snapshot, delta)
		if err != nil {
			return productVerificationSnapshot{}, true, true, nil
		}
		snapshot = next
		if len(delta.Changes) == 0 || delta.ToVersion >= delta.LatestVersion {
			return snapshot, false, false, nil
		}
	}
	return productVerificationSnapshot{}, true, false, nil
}

func applyVerificationChanges(base productVerificationSnapshot, delta productVerificationChanges) (productVerificationSnapshot, error) {
	if delta.ContractVersion != service.ProductResourceContract ||
		delta.ProductID != base.ProductID || delta.Environment != base.Environment || delta.Audience != base.Audience ||
		delta.FromVersion != base.Version || delta.ToVersion != delta.FromVersion+uint64(len(delta.Changes)) ||
		delta.ToVersion > delta.LatestVersion || (delta.LatestVersion > delta.FromVersion && len(delta.Changes) == 0) {
		return productVerificationSnapshot{}, errors.New("verification changes do not follow local snapshot")
	}
	if len(delta.Changes) == 0 {
		return base, nil
	}
	keys := make(map[string]productVerificationKey, len(base.Keys))
	for _, key := range base.Keys {
		keys[key.KeyID] = key
	}
	instances := make(map[string]productVerificationInstance, len(base.Instances))
	for _, instance := range base.Instances {
		instances[instance.ID] = instance
	}
	revocations := make(map[string]productVerificationRevocation, len(base.Revocations))
	for _, revocation := range base.Revocations {
		revocations[revocation.AccessID] = revocation
	}
	for index, change := range delta.Changes {
		if change.Version != delta.FromVersion+uint64(index)+1 {
			return productVerificationSnapshot{}, errors.New("verification change version gap")
		}
		switch change.Kind {
		case "key_upsert":
			if change.Key == nil {
				return productVerificationSnapshot{}, errors.New("missing key in verification change")
			}
			keys[change.Key.KeyID] = *change.Key
		case "instance_upsert":
			if change.Instance == nil {
				return productVerificationSnapshot{}, errors.New("missing instance in verification change")
			}
			instances[change.Instance.ID] = *change.Instance
		case "instance_remove":
			if change.RuntimeInstanceID == "" {
				return productVerificationSnapshot{}, errors.New("missing runtimeInstanceId in verification change")
			}
			delete(instances, change.RuntimeInstanceID)
		case "access_revoke":
			if change.Revocation == nil {
				return productVerificationSnapshot{}, errors.New("missing revocation in verification change")
			}
			revocations[change.Revocation.AccessID] = *change.Revocation
		default:
			return productVerificationSnapshot{}, errors.New("unsupported verification change kind")
		}
	}
	nextKeys := slices.Collect(maps.Values(keys))
	slices.SortFunc(nextKeys, func(a, b productVerificationKey) int { return cmp.Compare(a.KeyID, b.KeyID) })
	nextInstances := slices.Collect(maps.Values(instances))
	slices.SortFunc(nextInstances, func(a, b productVerificationInstance) int { return cmp.Compare(a.ID, b.ID) })
	nextRevocations := slices.Collect(maps.Values(revocations))
	slices.SortFunc(nextRevocations, func(a, b productVerificationRevocation) int { return cmp.Compare(a.AccessID, b.AccessID) })

	return productVerificationSnapshot{
		ContractVersion: base.ContractVersion,
		ProductID:       base.ProductID,
		Environment:     base.Environment,
		Audience:        base.Audience,
		Version:         delta.ToVersion,
		Keys:            nextKeys,
		Instances:       nextInstances,
		Revocations:     nextRevocations,
	}, nil
}

func (r *ProductRelay) saveSnapshot(snapshot productVerificationSnapshot, allowReset bool) error {
	r.trustMu.Lock()
	defer r.trustMu.Unlock()
	latest := r.trust.Load()
	material := productVerificationMaterial{Snapshot: snapshot}
	if latest != nil {
		if !allowReset && snapshot.Version < latest.material.Snapshot.Version {
			return errors.New("product verification snapshot version went backwards")
		}
		material.Allocations = make(map[string]productAllocation, len(latest.material.Allocations))
		maps.Copy(material.Allocations, latest.material.Allocations)
		if !allowReset && snapshot.Version == latest.material.Snapshot.Version {
			return nil
		}
	}
	return r.storeTrustLocked(material)
}

func (r *ProductRelay) storeTrustLocked(material productVerificationMaterial) error {
	trust, err := r.compileTrust(material)
	if err != nil {
		return err
	}
	data, err := common.Marshal(trust.material)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(r.config.TrustFile), ".product-verification-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), r.config.TrustFile); err != nil {
		return err
	}
	r.trust.Store(trust)
	return nil
}

func (r *ProductRelay) authorize(raw, credential string, trust *productRelayTrust, now time.Time) (*productGrant, error) {
	grant := &productGrant{}
	_, err := jwt.ParseWithClaims(raw, grant, func(token *jwt.Token) (any, error) {
		kid, _ := token.Header["kid"].(string)
		key, exists := trust.keys[kid]
		_, hasCriticalHeader := token.Header["crit"]
		if token.Header["typ"] != "resource+jwt" || !exists || hasCriticalHeader ||
			(key.verifyUntil != nil && !now.Before(*key.verifyUntil)) {
			return nil, errors.New("untrusted resource token key or type")
		}
		return key.publicKey, nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}),
		jwt.WithIssuer(r.config.Issuer), jwt.WithAudience(service.ProductResourceAudience),
		jwt.WithExpirationRequired(), jwt.WithTimeFunc(func() time.Time { return now }))
	if err != nil {
		return nil, errors.New("invalid resource credential")
	}
	// The v1 allowance applies to issuance time. Expiry still uses the local clock.
	if grant.IssuedAt == nil || grant.IssuedAt.After(now.Add(5*time.Second)) || !grant.ExpiresAt.After(grant.IssuedAt.Time) ||
		grant.ExpiresAt.Sub(grant.IssuedAt.Time) > time.Hour || len(grant.Audience) != 1 ||
		grant.ProductID != r.config.ProductID || grant.Environment != r.config.Environment ||
		!validProductID(grant.Subject) || !validProductID(grant.AccessID) || !validProductID(grant.ID) ||
		!validProductID(grant.InstanceID) || !validProductID(grant.BillingAccountID) ||
		(grant.WorkspaceID != "" && !validProductID(grant.WorkspaceID)) ||
		(grant.OrganizationID != "" && (!validProductID(grant.OrganizationID) || grant.WorkspaceID == "")) ||
		trust.revoked[grant.AccessID] {
		return nil, errors.New("invalid or revoked resource grant")
	}
	expected, exists := trust.instances[grant.InstanceID]
	provided := sha256.Sum256([]byte(credential))
	if !exists || subtle.ConstantTimeCompare(provided[:], expected[:]) != 1 {
		return nil, errors.New("invalid resource instance credential")
	}
	return grant, nil
}
