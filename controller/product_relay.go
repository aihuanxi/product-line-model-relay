package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/MoeForge/moego/ojson"
	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/i18n"
	"github.com/QuantumNous/new-api/logger"
	"github.com/QuantumNous/new-api/middleware"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/relay"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	relayconstant "github.com/QuantumNous/new-api/relay/constant"
	"github.com/QuantumNous/new-api/relay/helper"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const (
	ProductChatPath              = "/product/v1/chat/completions"
	ProductResponsesPath         = "/product/v1/responses"
	ProductImagesGenerationsPath = "/product/v1/images/generations"
	ProductImagesEditsPath       = "/product/v1/images/edits"
	maxProductImageN             = 4
	maxProductEditImages         = 5
	productProofHeader           = "X-Huanxi-Instance-Credential"
	productCallTimeout           = 15 * time.Minute
	productStreamDrainTimeout    = 10 * time.Second
)

type productPreparedRequest struct {
	rawToken       string
	proof          string
	idempotencyKey string
	correlationID  string
	traceID        string
	trust          *productRelayTrust
	grant          *productGrant
	storage        common.BodyStorage
	bodyHash       string
	contentType    string
	isMultipart    bool
}

const (
	productCorrelationIDHeader = "X-Correlation-Id"
	productTraceIDHeader       = "X-Trace-Id"
	productTraceparentHeader   = "traceparent"
)

func parseProductTraceIdentifier(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 128 {
		return ""
	}
	for i := 0; i < len(trimmed); i++ {
		ch := trimmed[i]
		isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
		if !isAlphaNum && ch != '.' && ch != '_' && ch != ':' && ch != '-' {
			return ""
		}
	}
	return trimmed
}

// parseTraceparentTraceID extracts the 32-hex-char trace-id from a W3C traceparent header,
// rejecting malformed headers and the all-zero trace-id.
func parseTraceparentTraceID(raw string) string {
	parts := strings.Split(strings.TrimSpace(raw), "-")
	if len(parts) != 4 || len(parts[0]) != 2 || len(parts[1]) != 32 || len(parts[2]) != 16 || len(parts[3]) != 2 {
		return ""
	}
	if strings.EqualFold(parts[0], "ff") {
		return ""
	}
	traceID := strings.ToLower(parts[1])
	allZero := true
	for i := 0; i < len(traceID); i++ {
		ch := traceID[i]
		isHex := (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')
		if !isHex {
			return ""
		}
		if ch != '0' {
			allZero = false
		}
	}
	if allZero {
		return ""
	}
	return traceID
}

func extractSingleHeaderID(headers http.Header, name string) string {
	vals := headers.Values(name)
	if len(vals) != 1 {
		return ""
	}
	return parseProductTraceIdentifier(vals[0])
}

func extractTraceIDFromHeaders(headers http.Header) string {
	explicitVals := headers.Values(productTraceIDHeader)
	if len(explicitVals) > 0 {
		// Never silently fall back to traceparent when the client explicitly supplied X-Trace-Id.
		if len(explicitVals) != 1 {
			return ""
		}
		return parseProductTraceIdentifier(explicitVals[0])
	}
	vals := headers.Values(productTraceparentHeader)
	if len(vals) != 1 {
		return ""
	}
	return parseTraceparentTraceID(vals[0])
}

// productCandidateSnapshot holds every stored column that belongs to one candidate.
type productCandidateSnapshot struct {
	ChannelID       int
	ProviderRequest string
	ProviderReply   string
	UpstreamModel   string
	Evidence        model.ProductCallEvidence
}

func snapshotProductCandidate(channelID int, keyIndex *int, attempt *relaycommon.ProductRelayAttempt) productCandidateSnapshot {
	snapshot := productCandidateSnapshot{ChannelID: channelID}
	if validProductID(attempt.ProviderRequest) {
		snapshot.ProviderRequest = attempt.ProviderRequest
	}
	if validProductID(attempt.ProviderReply) {
		snapshot.ProviderReply = attempt.ProviderReply
	}
	if len(attempt.UpstreamModel) <= 255 {
		snapshot.UpstreamModel = attempt.UpstreamModel
	}
	observed := attempt.Evidence
	snapshot.Evidence = model.ProductCallEvidence{
		CacheReadTokens: observed.CacheReadTokens, CacheWriteTokens: observed.CacheWriteTokens, ChannelKeyIndex: keyIndex,
	}
	if observed.Usage != "" {
		snapshot.Evidence.ProviderUsage = &observed.Usage
	}
	if observed.UsageStatus != "" {
		snapshot.Evidence.ProviderUsageStatus = &observed.UsageStatus
	}
	if storableResponseModel(observed.ResponseModel) {
		snapshot.Evidence.ResponseModel = &observed.ResponseModel
	}
	return snapshot
}

// storableResponseModel rejects text a supported database could refuse, such as
// NUL on PostgreSQL or four-byte characters on MySQL utf8. That error would
// lose the whole usage record.
func storableResponseModel(name string) bool {
	if name == "" || utf8.RuneCountInString(name) > 255 {
		return false
	}
	return !strings.ContainsFunc(name, func(char rune) bool {
		return char == utf8.RuneError || char > 0xFFFF || !unicode.IsPrint(char)
	})
}

func validProductID(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for index, char := range value {
		if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') &&
			(char < '0' || char > '9') && (index == 0 || !strings.ContainsRune("-_.:/@", char)) {
			return false
		}
	}
	return true
}

func clearStaleSSEHeaders(c *gin.Context) {
	if c == nil || c.Writer == nil || c.Writer.Written() {
		return
	}
	h := c.Writer.Header()
	h.Del("Cache-Control")
	h.Del("Connection")
	h.Del("Transfer-Encoding")
	h.Del("X-Accel-Buffering")
}

func productError(c *gin.Context, status int, code, messageKey string) {
	clearStaleSSEHeaders(c)
	c.AbortWithStatusJSON(status, gin.H{"error": gin.H{"type": code, "message": i18n.T(c, messageKey)}})
}

func writeProductReplay(c *gin.Context, call model.ProductModelCall, bodyHash string, grant *productGrant) {
	if call.RequestHash != bodyHash || call.InstanceID != grant.InstanceID ||
		call.BillingAccountID != grant.BillingAccountID || call.OrganizationID != grant.OrganizationID || call.WorkspaceID != grant.WorkspaceID {
		productError(c, http.StatusConflict, "idempotency_conflict", i18n.MsgProductIdempotencyConflict)
		return
	}
	c.Header(relaycommon.ProductCallIDHeader, call.CallID)
	c.Header(relaycommon.ProductAttemptIDHeader, call.AttemptID)
	result := gin.H{"call_id": call.CallID, "attempt_id": call.AttemptID, "status": call.State}
	if call.State == model.ProductCallConfirmed {
		result["usage"] = gin.H{"prompt_tokens": call.InputTokens, "completion_tokens": call.OutputTokens, "total_tokens": call.TotalTokens}
	}
	c.JSON(http.StatusOK, result)
}

func isDefiniteRejectionStatus(status int) bool {
	switch status {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden,
		http.StatusNotFound, http.StatusUnprocessableEntity, http.StatusTooManyRequests:
		return true
	default:
		return false
	}
}

func isRetryableProductFailure(attempt *relaycommon.ProductRelayAttempt, apiErr *types.NewAPIError) bool {
	if attempt == nil || apiErr == nil {
		return false
	}
	if attempt.UpstreamStatus == 0 {
		return apiErr.StatusCode == 0 || apiErr.StatusCode >= http.StatusInternalServerError || apiErr.GetErrorCode() == types.ErrorCodeDoRequestFailed
	}
	switch attempt.UpstreamStatus {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound,
		http.StatusRequestTimeout, http.StatusTooManyRequests,
		http.StatusInternalServerError, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout,
		520, 522, 524:
		return true
	default:
		return false
	}
}

func (r *ProductRelay) selectProductChannels(modelName string) []*model.Channel {
	candidates := make([]*model.Channel, 0, len(r.config.ChannelIDs))
	for _, id := range r.config.ChannelIDs {
		ch, err := model.CacheGetChannel(id)
		if err != nil || ch == nil {
			continue
		}
		if ch.Status != common.ChannelStatusEnabled || ch.Type != constant.ChannelTypeOpenAI ||
			!slices.Contains(ch.GetModels(), modelName) || len(ch.GetParamOverride()) != 0 {
			continue
		}
		candidates = append(candidates, ch)
	}
	return candidates
}

func (r *ProductRelay) prepareProductRequest(c *gin.Context, routePath string, allowMultipart bool) (*productPreparedRequest, bool) {
	if r == nil {
		RelayNotFound(c)
		return nil, false
	}
	headers := c.Request.Header
	auth := headers.Values("Authorization")
	proofs := headers.Values(productProofHeader)
	keys := headers.Values("Idempotency-Key")
	correlationID := extractSingleHeaderID(headers, productCorrelationIDHeader)
	traceID := extractTraceIDFromHeaders(headers)
	headers.Del("Authorization")
	headers.Del(productProofHeader)
	headers.Del("Idempotency-Key")
	headers.Del(productCorrelationIDHeader)
	headers.Del(productTraceIDHeader)
	headers.Del(productTraceparentHeader)
	c.Request.URL.RawQuery = ""
	if len(auth) != 1 || len(proofs) != 1 {
		productError(c, http.StatusUnauthorized, "invalid_resource_credential", i18n.MsgProductCredentialsRequired)
		return nil, false
	}
	scheme, rawToken, _ := strings.Cut(auth[0], " ")
	if !strings.EqualFold(scheme, "Bearer") || rawToken == "" || len(rawToken) > 8192 ||
		len(proofs[0]) < 32 || len(proofs[0]) > 512 {
		productError(c, http.StatusUnauthorized, "invalid_resource_credential", i18n.MsgProductInvalidCredential)
		return nil, false
	}
	trust := r.trust.Load()
	if trust == nil {
		productError(c, http.StatusServiceUnavailable, "product_verification_unavailable", i18n.MsgProductVerificationUnavailable)
		return nil, false
	}
	grant, err := r.authorize(rawToken, proofs[0], trust, time.Now())
	if err != nil {
		logger.LogWarn(c, "product relay denied: "+err.Error())
		productError(c, http.StatusUnauthorized, "invalid_resource_credential", i18n.MsgProductInvalidCredential)
		return nil, false
	}
	if len(keys) != 1 || !validProductID(keys[0]) {
		productError(c, http.StatusBadRequest, "invalid_request", i18n.MsgProductIdempotencyKeyRequired)
		return nil, false
	}
	mediaType, params, err := mime.ParseMediaType(headers.Get("Content-Type"))
	var normalizedContentType string
	isMultipart := false
	switch {
	case err == nil && mediaType == "application/json":
		normalizedContentType = "application/json"
	case err == nil && allowMultipart && mediaType == "multipart/form-data":
		if strings.TrimSpace(params["boundary"]) == "" {
			productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductInvalidImage)
			return nil, false
		}
		normalizedContentType = mime.FormatMediaType("multipart/form-data", params)
		if normalizedContentType == "" {
			productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductInvalidImage)
			return nil, false
		}
		isMultipart = true
	default:
		msgKey := i18n.MsgProductMediaType
		if allowMultipart {
			msgKey = i18n.MsgProductEditMediaType
		}
		productError(c, http.StatusUnsupportedMediaType, "unsupported_media_type", msgKey)
		return nil, false
	}
	storage, err := common.GetBodyStorage(c)
	if err != nil {
		if common.IsRequestBodyTooLargeError(err) || errors.Is(err, common.ErrRequestBodyTooLarge) {
			productError(c, http.StatusRequestEntityTooLarge, "invalid_request_error", i18n.MsgProductBodyTooLarge)
		} else {
			productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductReadBody)
		}
		return nil, false
	}
	reader, err := storage.NewReader()
	if err != nil {
		productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductReadBody)
		return nil, false
	}
	digest := sha256.New()
	_, err = io.Copy(digest, reader)
	_ = reader.Close()
	if err != nil {
		productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductReadBody)
		return nil, false
	}
	bodyHash := hex.EncodeToString(digest.Sum(nil))

	// Keep the ingress path in request logs and give the channel only native inputs.
	upstream := c.Request.Clone(c.Request.Context())
	upstream.URL = &url.URL{Path: routePath}
	upstream.RequestURI = upstream.URL.Path
	upstream.Header = http.Header{"Content-Type": {normalizedContentType}}
	upstream.Trailer = nil
	c.Request = upstream

	return &productPreparedRequest{
		rawToken:       rawToken,
		proof:          proofs[0],
		idempotencyKey: keys[0],
		correlationID:  correlationID,
		traceID:        traceID,
		trust:          trust,
		grant:          grant,
		storage:        storage,
		bodyHash:       bodyHash,
		contentType:    normalizedContentType,
		isMultipart:    isMultipart,
	}, true
}

func (r *ProductRelay) executeProductRelay(
	c *gin.Context,
	prep *productPreparedRequest,
	modelName string,
	isImageEndpoint bool,
	dispatch func(c *gin.Context, attempt *relaycommon.ProductRelayAttempt, stripLeadingV1 bool) (*relaycommon.RelayInfo, *types.NewAPIError),
) {
	trust := prep.trust
	grant := prep.grant
	admittedAt := time.Now()
	if latest := r.trust.Load(); latest != trust {
		var err error
		trust = latest
		grant, err = r.authorize(prep.rawToken, prep.proof, trust, admittedAt)
		if err != nil {
			logger.LogWarn(c, "product relay denied: "+err.Error())
			productError(c, http.StatusUnauthorized, "invalid_resource_credential", i18n.MsgProductInvalidCredential)
			return
		}
	}
	if !admittedAt.Before(grant.ExpiresAt.Time) {
		productError(c, http.StatusUnauthorized, "invalid_resource_credential", i18n.MsgProductInvalidCredential)
		return
	}
	deadline := admittedAt.Add(productCallTimeout)
	callID := sha256.Sum256([]byte(grant.Environment + "\x00" + grant.ProductID + "\x00" + grant.Subject + "\x00" + prep.idempotencyKey))
	callIDHex := hex.EncodeToString(callID[:])

	plan, byokStatus, byokCode, byokMsgKey := r.resolveByokPlan(c, grant.BillingAccountID, modelName)
	if byokStatus != 0 {
		productError(c, byokStatus, byokCode, byokMsgKey)
		return
	}
	if plan.active != nil {
		if isImageEndpoint && plan.active.Provider == model.ProductByokProviderAnthropic {
			productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductByokAnthropicImageUnsupported)
			return
		}
		plainKey, decErr := plan.active.DecryptAPIKey()
		if decErr != nil {
			logger.LogError(c, "unable to decrypt product BYOK credential "+plan.active.CredentialID)
			productError(c, http.StatusServiceUnavailable, "byok_encryption_unavailable", i18n.MsgProductByokEncryptionUnavailable)
			return
		}
		syntheticCh, stripV1, buildErr := buildSyntheticByokChannel(*plan.active, plainKey, modelName)
		if buildErr != nil {
			logger.LogError(c, "unable to build product BYOK channel "+plan.active.CredentialID)
			productError(c, http.StatusServiceUnavailable, "product_channel_unavailable", i18n.MsgProductChannelUnavailable)
			return
		}
		plan.channel = syntheticCh
		plan.stripLeadingV1 = stripV1
	} else if plan.hasDisabledReject {
		existing, found, findErr := model.FindProductModelCall(c.Request.Context(), callIDHex)
		if findErr != nil {
			logger.LogError(c, "unable to read product model admission")
			productError(c, http.StatusServiceUnavailable, "product_metering_unavailable", i18n.MsgProductRecordCall)
			return
		}
		if found {
			writeProductReplay(c, existing, prep.bodyHash, grant)
			return
		}
		productError(c, http.StatusForbidden, "product_byok_disabled", i18n.MsgProductByokDisabled)
		return
	}

	allocation, hasAllocation := trust.material.Allocations[grant.BillingAccountID]
	if !hasAllocation {
		existing, found, err := model.FindProductModelCall(c.Request.Context(), callIDHex)
		if err != nil {
			logger.LogError(c, "unable to read product model admission")
			productError(c, http.StatusServiceUnavailable, "product_metering_unavailable", i18n.MsgProductRecordCall)
			return
		}
		if found {
			writeProductReplay(c, existing, prep.bodyHash, grant)
			return
		}
		allocation, err = r.ensureAllocation(c.Request.Context(), grant.BillingAccountID)
		if err != nil {
			allocErr := classifyAllocationError(err)
			if !allocErr.Transient && allocErr.StatusCode == http.StatusForbidden {
				code := allocErr.Code
				if code == "" {
					code = "product_allocation_forbidden"
				}
				logger.LogWarn(c, "product relay allocation forbidden: "+err.Error())
				productError(c, http.StatusForbidden, code, i18n.MsgProductAllocationForbidden)
				return
			}
			logger.LogWarn(c, "product relay allocation pending: "+err.Error())
			c.Header("Retry-After", "2")
			productError(c, http.StatusServiceUnavailable, "allocation_pending", i18n.MsgProductAllocationPending)
			return
		}
	}
	billingMode := ""
	byokCredentialID := ""
	byokProvider := ""
	byokKeyVersion := 0
	initialChannelID := r.config.ChannelID
	if plan.active != nil {
		billingMode = "byok"
		byokCredentialID = plan.active.CredentialID
		byokProvider = plan.active.Provider
		byokKeyVersion = plan.active.KeyVersion
		initialChannelID = 0
	}
	scope := model.ProductCallScope{ProductID: grant.ProductID, Environment: grant.Environment, PartitionID: r.config.PartitionID}
	beginCall := func(alloc productAllocation) (model.ProductModelCall, bool, int64, error) {
		allocationKey := sha256.Sum256([]byte(grant.Environment + "\x00" + grant.ProductID + "\x00" + alloc.ID))
		return model.BeginProductModelCall(c.Request.Context(), model.ProductModelCall{
			CallID: callIDHex, AttemptID: uuid.NewString(), RequestHash: prep.bodyHash, State: model.ProductCallInFlight,
			ProductID: grant.ProductID, Environment: grant.Environment, DeliveryScope: scope.Key(),
			CorrelationID: prep.correlationID, TraceID: prep.traceID, ProductUserID: grant.Subject,
			WorkspaceID: grant.WorkspaceID, BillingAccountID: grant.BillingAccountID, OrganizationID: grant.OrganizationID, InstanceID: grant.InstanceID,
			AccessID: grant.AccessID, IssuanceID: grant.ID, AllocationID: alloc.ID, Model: modelName, ChannelID: initialChannelID,
			BillingMode: billingMode, ByokCredentialID: byokCredentialID, ByokProvider: byokProvider, ByokKeyVersion: byokKeyVersion,
			CreatedAt:   admittedAt.UnixMilli(),
			ReviewAfter: deadline.Add(30 * time.Second).Unix(),
		}, hex.EncodeToString(allocationKey[:]), alloc.AdmissionLimit)
	}
	call, chosen, admitted, err := beginCall(allocation)
	if errors.Is(err, model.ErrProductAllocationExhausted) {
		renewed, renewErr := r.renewAllocation(c.Request.Context(), grant.BillingAccountID, allocation.AdmissionLimit)
		if renewErr != nil {
			allocErr := classifyAllocationError(renewErr)
			if allocErr.Transient {
				logger.LogWarn(c, "product relay allocation renewal pending: "+renewErr.Error())
				c.Header("Retry-After", "2")
				productError(c, http.StatusServiceUnavailable, "allocation_pending", i18n.MsgProductAllocationPending)
				return
			}
			if allocErr.StatusCode == http.StatusForbidden {
				code := allocErr.Code
				if code == "" {
					code = "product_allocation_forbidden"
				}
				logger.LogWarn(c, "product relay allocation renewal forbidden: "+renewErr.Error())
				productError(c, http.StatusForbidden, code, i18n.MsgProductAllocationForbidden)
				return
			}
			productError(c, http.StatusTooManyRequests, "product_allocation_exhausted", i18n.MsgProductAllocationExhausted)
			return
		}
		if renewed.AdmissionLimit > allocation.AdmissionLimit {
			allocation = renewed
			call, chosen, admitted, err = beginCall(allocation)
		}
	}
	if err != nil {
		if errors.Is(err, model.ErrProductAllocationExhausted) {
			productError(c, http.StatusTooManyRequests, "product_allocation_exhausted", i18n.MsgProductAllocationExhausted)
		} else {
			logger.LogError(c, "unable to persist product model admission")
			productError(c, http.StatusServiceUnavailable, "product_metering_unavailable", i18n.MsgProductRecordCall)
		}
		return
	}
	if !chosen {
		writeProductReplay(c, call, prep.bodyHash, grant)
		return
	}
	if shouldPreRenewAllocation(admitted, allocation.AdmissionLimit) {
		r.triggerAsyncRenewal(grant.BillingAccountID, allocation.AdmissionLimit)
	}
	c.Header(relaycommon.ProductCallIDHeader, call.CallID)
	c.Header(relaycommon.ProductAttemptIDHeader, call.AttemptID)

	attemptContext, cancel := context.WithDeadline(c.Request.Context(), deadline)
	defer cancel()
	c.Request = c.Request.WithContext(attemptContext)
	upstreamContext, cancelUpstream := context.WithDeadline(context.Background(), deadline)
	defer cancelUpstream()
	attempt := &relaycommon.ProductRelayAttempt{
		ID:                call.AttemptID,
		UpstreamContext:   upstreamContext,
		DrainTimeout:      productStreamDrainTimeout,
		ByokSSRFProtected: plan.channel != nil && !(r.allowTestLoopbackByok && isLoopbackBaseURL(plan.channel.GetBaseURL())),
		ByokDialResolver:  r.byokDialResolver,
	}
	usageSaved := false
	hadAmbiguousDispatch := false
	var ambiguousSnapshot productCandidateSnapshot
	var channelKeyIndex *int
	dispatchedSends, ambiguousSends := 0, 0
	// A definite rejection or recorded usage settles a send; anything else leaves its result unknown.
	countSends := func() (int, int) {
		if attempt.HeadersWritten == nil || !attempt.HeadersWritten.Load() {
			return dispatchedSends, ambiguousSends
		}
		if attempt.Usage != nil || isDefiniteRejectionStatus(attempt.UpstreamStatus) {
			return dispatchedSends + 1, ambiguousSends
		}
		return dispatchedSends + 1, ambiguousSends + 1
	}
	// concludeCandidate is for a finished candidate: only then does a successful
	// response without usage mean the upstream never reported any.
	concludeCandidate := func() productCandidateSnapshot {
		if attempt.Evidence.UsageStatus == "" && attempt.UpstreamStatus == http.StatusOK {
			attempt.Evidence.UsageStatus = relaycommon.ProductUsageAbsent
		}
		return snapshotProductCandidate(call.ChannelID, channelKeyIndex, attempt)
	}
	persist := func(state string, candidate productCandidateSnapshot) error {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		call.ChannelID = candidate.ChannelID
		call.ProviderRequest = candidate.ProviderRequest
		call.ProviderReply = candidate.ProviderReply
		call.UpstreamModel = candidate.UpstreamModel
		call.ProductCallEvidence = candidate.Evidence
		if attempt.Usage != nil {
			call.InputTokens, call.OutputTokens, call.TotalTokens = &attempt.Usage.InputTokens, &attempt.Usage.OutputTokens, &attempt.Usage.TotalTokens
		}
		if state == model.ProductCallInFlight {
			return call.RecordProviderEvidence(ctx)
		}
		sends, ambiguous := countSends()
		call.DispatchedSends, call.AmbiguousSends = &sends, &ambiguous
		return call.Finish(ctx, state)
	}
	attempt.SaveEvidence = func() error {
		if attempt.Usage == nil {
			return persist(model.ProductCallInFlight, snapshotProductCandidate(call.ChannelID, channelKeyIndex, attempt))
		}
		err := persist(model.ProductCallConfirmed, concludeCandidate())
		usageSaved = err == nil
		return err
	}
	defer func() {
		if usageSaved {
			return
		}
		state := model.ProductCallPendingReview
		candidate := concludeCandidate()
		if attempt.Usage != nil {
			state = model.ProductCallConfirmed
		} else if hadAmbiguousDispatch {
			candidate = ambiguousSnapshot
		} else if !attempt.Dispatched || isDefiniteRejectionStatus(attempt.UpstreamStatus) {
			state = model.ProductCallRejected
		}
		if err := persist(state, candidate); err != nil {
			logger.LogError(c, "unable to finish product model attempt "+call.AttemptID)
		}
	}()

	var candidates []*model.Channel
	stripLeadingV1 := false
	if plan.channel != nil {
		candidates = []*model.Channel{plan.channel}
		stripLeadingV1 = plan.stripLeadingV1
	} else {
		candidates = r.selectProductChannels(modelName)
	}
	if len(candidates) == 0 {
		productError(c, http.StatusServiceUnavailable, "product_channel_unavailable", i18n.MsgProductChannelUnavailable)
		return
	}

	var lastInfo *relaycommon.RelayInfo
	var lastErr *types.NewAPIError
	for i, ch := range candidates {
		common.SetContextKey(c, constant.ContextKeyChannelOrganization, "")
		common.SetContextKey(c, constant.ContextKeyChannelMultiKeyIndex, 0)
		c.Set(common.UpstreamRequestIdKey, "")

		dispatchedSends, ambiguousSends = countSends()
		attempt.HeadersWritten = nil
		attempt.Dispatched = false
		attempt.UpstreamStatus = 0
		attempt.UpstreamModel = ""
		attempt.ProviderRequest = ""
		attempt.ProviderReply = ""
		attempt.Usage = nil
		attempt.Evidence = relaycommon.ProductProviderEvidence{}

		call.ChannelID = ch.Id
		channelKeyIndex = nil

		if setupErr := middleware.SetupContextForSelectedChannel(c, ch, modelName); setupErr != nil {
			if i+1 < len(candidates) && !c.Writer.Written() && attempt.Usage == nil && c.Request.Context().Err() == nil {
				continue
			}
			productError(c, http.StatusServiceUnavailable, "product_channel_unavailable", i18n.MsgProductChannelUnavailable)
			return
		}

		if ch.ChannelInfo.IsMultiKey {
			index := common.GetContextKeyInt(c, constant.ContextKeyChannelMultiKeyIndex)
			channelKeyIndex = &index
		}

		info, apiErr := dispatch(c, attempt, stripLeadingV1)
		if apiErr == nil {
			return
		}
		lastInfo = info
		lastErr = apiErr

		if attempt.Dispatched && !isDefiniteRejectionStatus(attempt.UpstreamStatus) && !hadAmbiguousDispatch {
			hadAmbiguousDispatch = true
			ambiguousSnapshot = concludeCandidate()
		}

		if i+1 < len(candidates) &&
			!c.Writer.Written() &&
			attempt.Usage == nil &&
			c.Request.Context().Err() == nil &&
			isRetryableProductFailure(attempt, apiErr) {
			continue
		}
		break
	}

	if lastErr != nil {
		if c.Writer.Written() {
			if lastInfo != nil && lastInfo.IsStream {
				writeRelayStreamError(c, lastInfo.RelayFormat, lastErr)
			}
			return
		}
		clearStaleSSEHeaders(c)
		c.Header("Content-Type", "application/json; charset=utf-8")
		statusCode := lastErr.StatusCode
		if statusCode == 0 {
			statusCode = http.StatusInternalServerError
		}
		c.JSON(statusCode, gin.H{"error": lastErr.ToOpenAIError(common.UpstreamAddresses(c)...)})
	}
}

func (r *ProductRelay) Chat(c *gin.Context) {
	prep, ok := r.prepareProductRequest(c, ProductChatPath, false)
	if !ok {
		return
	}

	request, err := helper.GetAndValidateTextRequest(c, relayconstant.RelayModeChatCompletions)
	if err != nil {
		productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductInvalidChat)
		return
	}
	if !slices.Contains(r.config.Models, request.Model) || !slices.Contains(prep.grant.Scope, request.Model) {
		productError(c, http.StatusForbidden, "model_not_allowed", i18n.MsgProductModelScope)
		return
	}
	if request.N != nil && *request.N != 1 {
		productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductSingleCompletion)
		return
	}
	if request.MaxTokens != nil && request.MaxCompletionTokens != nil {
		productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductSingleLimit)
		return
	}
	for _, limit := range []*uint{request.MaxTokens, request.MaxCompletionTokens} {
		if limit != nil && (*limit == 0 || *limit > r.config.MaxOutputTokens) {
			productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductOutputLimit)
			return
		}
	}
	if request.MaxTokens == nil && request.MaxCompletionTokens == nil {
		limit := r.config.MaxOutputTokens
		request.MaxTokens = &limit
	}

	r.executeProductRelay(c, prep, request.Model, false, func(c *gin.Context, attempt *relaycommon.ProductRelayAttempt, stripLeadingV1 bool) (*relaycommon.RelayInfo, *types.NewAPIError) {
		info := relaycommon.GenRelayInfoOpenAI(c, request)
		info.RelayMode = relayconstant.RelayModeChatCompletions
		requestURLPath := "/v1/chat/completions"
		if stripLeadingV1 {
			requestURLPath = strings.TrimPrefix(requestURLPath, "/v1")
		}
		info.RequestURLPath = requestURLPath
		info.ProductAttempt = attempt
		return info, relay.TextHelper(c, info)
	})
}

func (r *ProductRelay) Responses(c *gin.Context) {
	prep, ok := r.prepareProductRequest(c, ProductResponsesPath, false)
	if !ok {
		return
	}

	bgFields, err := common.ReadBodyJSONFields(prep.storage, "background")
	if err != nil {
		productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductReadBody)
		return
	}
	if len(bgFields) == 1 && bgFields[0].Exists() && bgFields[0].Type != ojson.False && bgFields[0].Type != ojson.Null {
		productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductBackgroundUnsupported)
		return
	}

	request, err := helper.GetAndValidateResponsesRequest(c)
	if err != nil {
		productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductInvalidResponses)
		return
	}
	if !slices.Contains(r.config.Models, request.Model) || !slices.Contains(prep.grant.Scope, request.Model) {
		productError(c, http.StatusForbidden, "model_not_allowed", i18n.MsgProductModelScope)
		return
	}
	if request.MaxOutputTokens != nil {
		if *request.MaxOutputTokens == 0 || *request.MaxOutputTokens > r.config.MaxOutputTokens {
			productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductOutputLimit)
			return
		}
	} else {
		limit := r.config.MaxOutputTokens
		request.MaxOutputTokens = &limit
	}

	r.executeProductRelay(c, prep, request.Model, false, func(c *gin.Context, attempt *relaycommon.ProductRelayAttempt, stripLeadingV1 bool) (*relaycommon.RelayInfo, *types.NewAPIError) {
		info := relaycommon.GenRelayInfoResponses(c, request)
		info.RelayMode = relayconstant.RelayModeResponses
		requestURLPath := "/v1/responses"
		if stripLeadingV1 {
			requestURLPath = strings.TrimPrefix(requestURLPath, "/v1")
		}
		info.RequestURLPath = requestURLPath
		info.ProductAttempt = attempt
		return info, relay.ResponsesHelper(c, info)
	})
}

func validateProductImageJSONFields(c *gin.Context, storage common.BodyStorage) bool {
	fields, err := common.ReadBodyJSONFields(storage, "n", "stream")
	if err != nil {
		productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductReadBody)
		return false
	}
	if len(fields) >= 1 && fields[0].Exists() && fields[0].Type != ojson.Null {
		if fields[0].Type != ojson.Number {
			productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductImageLimit)
			return false
		}
		n, parseErr := strconv.ParseInt(strings.TrimSpace(fields[0].Raw), 10, 64)
		if parseErr != nil || n < 1 || n > maxProductImageN {
			productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductImageLimit)
			return false
		}
	}
	if len(fields) >= 2 && fields[1].Exists() && fields[1].Type != ojson.Null && fields[1].Type != ojson.False {
		productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductImageStreamUnsupported)
		return false
	}
	return true
}

func validateProductImageMultipartForm(c *gin.Context, form *multipart.Form) bool {
	if form == nil {
		productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductInvalidImage)
		return false
	}
	if len(form.Value["model"]) > 1 || len(form.Value["n"]) > 1 || len(form.Value["stream"]) > 1 {
		productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductInvalidImage)
		return false
	}
	if vals := form.Value["n"]; len(vals) == 1 {
		if rawN := strings.TrimSpace(vals[0]); rawN != "" {
			n, err := strconv.Atoi(rawN)
			if err != nil || n < 1 || n > maxProductImageN {
				productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductImageLimit)
				return false
			}
		}
	}
	if vals := form.Value["stream"]; len(vals) == 1 {
		if rawStream := strings.TrimSpace(vals[0]); rawStream != "" {
			stream, err := strconv.ParseBool(rawStream)
			if err != nil || stream {
				productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductImageStreamUnsupported)
				return false
			}
		}
	}

	var hasSingle, hasArray, hasIndexed bool
	totalImages := 0
	for key, files := range form.File {
		if len(files) == 0 {
			continue
		}
		switch {
		case key == "image":
			hasSingle = true
			totalImages += len(files)
		case key == "image[]":
			hasArray = true
			totalImages += len(files)
		case strings.HasPrefix(key, "image["):
			hasIndexed = true
			totalImages += len(files)
		}
	}
	families := 0
	if hasSingle {
		families++
	}
	if hasArray {
		families++
	}
	if hasIndexed {
		families++
	}
	if families > 1 {
		productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductInvalidImage)
		return false
	}
	if totalImages < 1 || totalImages > maxProductEditImages {
		productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductImageLimit)
		return false
	}
	return true
}

func (r *ProductRelay) ImagesGenerations(c *gin.Context) {
	prep, ok := r.prepareProductRequest(c, ProductImagesGenerationsPath, false)
	if !ok {
		return
	}
	if !validateProductImageJSONFields(c, prep.storage) {
		return
	}

	request, err := helper.GetAndValidOpenAIImageRequest(c, relayconstant.RelayModeImagesGenerations)
	if err != nil {
		productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductInvalidImage)
		return
	}
	if strings.TrimSpace(request.Model) == "" {
		productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductInvalidImage)
		return
	}
	if !slices.Contains(r.config.Models, request.Model) || !slices.Contains(prep.grant.Scope, request.Model) {
		productError(c, http.StatusForbidden, "model_not_allowed", i18n.MsgProductModelScope)
		return
	}
	if request.Stream != nil && *request.Stream {
		productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductImageStreamUnsupported)
		return
	}
	if request.N != nil && (*request.N < 1 || *request.N > maxProductImageN) {
		productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductImageLimit)
		return
	}

	r.executeProductRelay(c, prep, request.Model, true, func(c *gin.Context, attempt *relaycommon.ProductRelayAttempt, stripLeadingV1 bool) (*relaycommon.RelayInfo, *types.NewAPIError) {
		info := relaycommon.GenRelayInfoImage(c, request)
		info.RelayMode = relayconstant.RelayModeImagesGenerations
		requestURLPath := "/v1/images/generations"
		if stripLeadingV1 {
			requestURLPath = strings.TrimPrefix(requestURLPath, "/v1")
		}
		info.RequestURLPath = requestURLPath
		info.ProductAttempt = attempt
		return info, relay.ImageHelper(c, info)
	})
}

func (r *ProductRelay) ImagesEdits(c *gin.Context) {
	prep, ok := r.prepareProductRequest(c, ProductImagesEditsPath, true)
	if !ok {
		return
	}
	if !prep.isMultipart && !validateProductImageJSONFields(c, prep.storage) {
		return
	}

	request, err := helper.GetAndValidOpenAIImageRequest(c, relayconstant.RelayModeImagesEdits)
	origMultipartForm := c.Request.MultipartForm
	if prep.isMultipart {
		defer func() {
			if origMultipartForm != nil {
				_ = origMultipartForm.RemoveAll()
			}
			if c.Request != nil && c.Request.MultipartForm != nil && c.Request.MultipartForm != origMultipartForm {
				_ = c.Request.MultipartForm.RemoveAll()
			}
		}()
	}
	if err != nil {
		productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductInvalidImage)
		return
	}
	if prep.isMultipart && !validateProductImageMultipartForm(c, origMultipartForm) {
		return
	}
	if strings.TrimSpace(request.Model) == "" {
		productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductInvalidImage)
		return
	}
	if !slices.Contains(r.config.Models, request.Model) || !slices.Contains(prep.grant.Scope, request.Model) {
		productError(c, http.StatusForbidden, "model_not_allowed", i18n.MsgProductModelScope)
		return
	}
	if request.Stream != nil && *request.Stream {
		productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductImageStreamUnsupported)
		return
	}
	if request.N != nil && (*request.N < 1 || *request.N > maxProductImageN) {
		productError(c, http.StatusBadRequest, "invalid_request_error", i18n.MsgProductImageLimit)
		return
	}

	origContentType := prep.contentType
	r.executeProductRelay(c, prep, request.Model, true, func(c *gin.Context, attempt *relaycommon.ProductRelayAttempt, stripLeadingV1 bool) (*relaycommon.RelayInfo, *types.NewAPIError) {
		if prep.isMultipart {
			c.Request.Header.Set("Content-Type", origContentType)
			c.Request.MultipartForm = origMultipartForm
		}
		info := relaycommon.GenRelayInfoImage(c, request)
		info.RelayMode = relayconstant.RelayModeImagesEdits
		requestURLPath := "/v1/images/edits"
		if stripLeadingV1 {
			requestURLPath = strings.TrimPrefix(requestURLPath, "/v1")
		}
		info.RequestURLPath = requestURLPath
		info.ProductAttempt = attempt
		return info, relay.ImageHelper(c, info)
	})
}
