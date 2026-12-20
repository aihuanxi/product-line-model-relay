package controller

import (
	"context"
	"crypto/subtle"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/i18n"
	"github.com/QuantumNous/new-api/logger"
	"github.com/QuantumNous/new-api/model"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

const ProductByokBindingPath = "/internal/v1/product-relay/byok/:billingAccountId/:provider"

var byokProviderPrecedence = []string{
	model.ProductByokProviderOpenAI,
	model.ProductByokProviderAnthropic,
	model.ProductByokProviderOpenRouter,
	model.ProductByokProviderNovita,
}

type productByokUpsertRequest struct {
	ProductID      string `json:"productId"`
	Environment    string `json:"environment"`
	CredentialID   string `json:"credentialId"`
	BaseURL        string `json:"baseUrl"`
	APIKey         string `json:"apiKey"`
	DefaultModel   string `json:"defaultModel"`
	KeyVersion     int    `json:"keyVersion"`
	KeyFingerprint string `json:"keyFingerprint"`
	Status         string `json:"status"`
	FallbackPolicy string `json:"fallbackPolicy"`
}

func (r *ProductRelay) SetAllowTestLoopbackByok(allow bool) {
	if r != nil {
		r.allowTestLoopbackByok = allow
	}
}

func (r *ProductRelay) SetByokHostLookupForTest(lookup func(string) ([]net.IP, error)) {
	if r != nil {
		r.byokHostLookup = lookup
	}
}

func (r *ProductRelay) SetByokDialResolverForTest(resolver func(ctx context.Context, host string) ([]net.IPAddr, error)) {
	if r != nil {
		r.byokDialResolver = resolver
	}
}

func isLoopbackBaseURL(rawURL string) bool {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	return strings.EqualFold(parsed.Scheme, "http") && isLoopbackHostname(parsed.Hostname())
}

func byokJSONError(c *gin.Context, status int, code, message string) {
	clearStaleSSEHeaders(c)
	c.AbortWithStatusJSON(status, gin.H{"error": gin.H{"type": code, "message": message}})
}

func authenticateByokSync(c *gin.Context) bool {
	expected := strings.TrimSpace(os.Getenv("PRODUCT_RELAY_BYOK_SYNC_TOKEN"))
	if expected == "" {
		byokJSONError(c, http.StatusServiceUnavailable, "byok_sync_unavailable", "BYOK sync is not configured.")
		return false
	}
	auth := c.GetHeader("Authorization")
	scheme, token, ok := strings.Cut(auth, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" ||
		subtle.ConstantTimeCompare([]byte(token), []byte(expected)) != 1 {
		byokJSONError(c, http.StatusUnauthorized, "unauthorized", "Invalid BYOK sync token.")
		return false
	}
	return true
}

func defaultByokBaseURL(provider string) string {
	switch provider {
	case model.ProductByokProviderOpenAI:
		return "https://api.openai.com/v1"
	case model.ProductByokProviderAnthropic:
		return "https://api.anthropic.com"
	case model.ProductByokProviderOpenRouter:
		return "https://openrouter.ai/api/v1"
	case model.ProductByokProviderNovita:
		return "https://api.novita.ai/v3/openai"
	default:
		return ""
	}
}

func isLoopbackHostname(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

func (r *ProductRelay) validateByokBaseURL(rawURL string) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", errors.New("baseUrl is required")
	}
	if strings.ContainsAny(trimmed, "?#") {
		return "", errors.New("baseUrl must not include query or fragment")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", errors.New("invalid baseUrl")
	}
	if parsed.User != nil {
		return "", errors.New("baseUrl must not include userinfo")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("baseUrl must not include query or fragment")
	}
	host := strings.TrimSpace(parsed.Hostname())
	if host == "" {
		return "", errors.New("baseUrl host is required")
	}
	scheme := strings.ToLower(parsed.Scheme)

	allowLoopback := r != nil && r.allowTestLoopbackByok && scheme == "http" && isLoopbackHostname(host)
	if !allowLoopback {
		if scheme != "https" {
			return "", errors.New("baseUrl must use https")
		}
		port := 443
		if portStr := parsed.Port(); portStr != "" {
			parsedPort, portErr := strconv.Atoi(portStr)
			if portErr != nil || parsedPort < 1 || parsedPort > 65535 {
				return "", errors.New("invalid baseUrl port")
			}
			port = parsedPort
		}
		protection := &common.SSRFProtection{
			AllowPrivateIp:   false,
			DomainFilterMode: false,
			DomainList:       []string{"localhost", "*.localhost", "*.local", "*.internal"},
			IpFilterMode:     false,
		}
		if err := protection.ValidateNetworkTarget(host, port); err != nil {
			return "", err
		}
		if net.ParseIP(host) == nil {
			lookup := net.LookupIP
			if r != nil && r.byokHostLookup != nil {
				lookup = r.byokHostLookup
			}
			ips, lookupErr := lookup(host)
			if lookupErr != nil || len(ips) == 0 {
				return "", errors.New("baseUrl host resolution failed")
			}
			for _, ip := range ips {
				if err := protection.ValidateResolvedIP(host, ip); err != nil {
					return "", err
				}
			}
		}
	}

	parsed.Scheme = scheme
	normalized := strings.TrimRight(parsed.String(), "/")
	return normalized, nil
}

func (r *ProductRelay) UpsertByokBinding(c *gin.Context) {
	if !authenticateByokSync(c) {
		return
	}
	if r == nil {
		byokJSONError(c, http.StatusServiceUnavailable, "byok_sync_unavailable", "Product relay is not configured.")
		return
	}
	billingAccountID := strings.TrimSpace(c.Param("billingAccountId"))
	provider := strings.TrimSpace(c.Param("provider"))
	if !validProductID(billingAccountID) || !model.IsValidProductByokProvider(provider) {
		byokJSONError(c, http.StatusBadRequest, "invalid_byok_request", "Invalid billingAccountId or provider.")
		return
	}

	var req productByokUpsertRequest
	body := http.MaxBytesReader(c.Writer, c.Request.Body, 64*1024)
	if err := common.DecodeJsonBody(body, &req); err != nil {
		byokJSONError(c, http.StatusBadRequest, "invalid_byok_request", "Invalid BYOK JSON payload.")
		return
	}
	req.ProductID = strings.TrimSpace(req.ProductID)
	req.Environment = strings.TrimSpace(req.Environment)
	req.CredentialID = strings.TrimSpace(req.CredentialID)
	req.DefaultModel = strings.TrimSpace(req.DefaultModel)
	req.KeyFingerprint = strings.TrimSpace(req.KeyFingerprint)
	req.Status = strings.TrimSpace(req.Status)
	req.FallbackPolicy = strings.TrimSpace(req.FallbackPolicy)

	if req.ProductID != r.config.ProductID || req.Environment != r.config.Environment {
		byokJSONError(c, http.StatusBadRequest, "invalid_byok_request", "productId or environment does not match relay configuration.")
		return
	}
	if !validProductID(req.CredentialID) || req.KeyVersion < 1 ||
		len(req.DefaultModel) > 255 || len(req.KeyFingerprint) > 128 {
		byokJSONError(c, http.StatusBadRequest, "invalid_byok_request", "Invalid credential metadata.")
		return
	}
	if req.Status != model.ProductByokStatusActive && req.Status != model.ProductByokStatusDisabled {
		byokJSONError(c, http.StatusBadRequest, "invalid_byok_request", "Invalid BYOK status.")
		return
	}
	if req.FallbackPolicy == "" {
		req.FallbackPolicy = model.ProductByokFallbackPlatformPool
	}
	if req.FallbackPolicy != model.ProductByokFallbackPlatformPool && req.FallbackPolicy != model.ProductByokFallbackReject {
		byokJSONError(c, http.StatusBadRequest, "invalid_byok_request", "Invalid BYOK fallbackPolicy.")
		return
	}

	rawBaseURL := strings.TrimSpace(req.BaseURL)
	if rawBaseURL == "" {
		rawBaseURL = defaultByokBaseURL(provider)
	}
	normalizedBaseURL, err := r.validateByokBaseURL(rawBaseURL)
	if err != nil {
		byokJSONError(c, http.StatusBadRequest, "invalid_byok_request", err.Error())
		return
	}

	stored, err := model.UpsertProductByokBinding(c.Request.Context(), model.ProductByokBinding{
		BillingAccountID: billingAccountID,
		Provider:         provider,
		ProductID:        req.ProductID,
		Environment:      req.Environment,
		CredentialID:     req.CredentialID,
		BaseURL:          normalizedBaseURL,
		DefaultModel:     req.DefaultModel,
		KeyVersion:       req.KeyVersion,
		KeyFingerprint:   req.KeyFingerprint,
		Status:           req.Status,
		FallbackPolicy:   req.FallbackPolicy,
	}, req.APIKey)
	if err != nil {
		switch {
		case errors.Is(err, model.ErrProductByokEncryptionUnavailable):
			byokJSONError(c, http.StatusServiceUnavailable, "byok_encryption_unavailable", "BYOK encryption is not configured.")
		case errors.Is(err, model.ErrProductByokAPIKeyRequired):
			byokJSONError(c, http.StatusBadRequest, "invalid_byok_request", "apiKey is required for BYOK creation or key rotation.")
		default:
			logger.LogError(c, "unable to persist product BYOK binding for "+billingAccountID+"/"+provider)
			byokJSONError(c, http.StatusServiceUnavailable, "byok_sync_unavailable", "Unable to store BYOK binding.")
		}
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"billingAccountId": stored.BillingAccountID,
		"provider":         stored.Provider,
		"credentialId":     stored.CredentialID,
		"keyVersion":       stored.KeyVersion,
		"relaySyncStatus":  stored.Status,
		"updatedAt":        time.UnixMilli(stored.UpdatedAt).UTC().Format(time.RFC3339Nano),
	})
}

func (r *ProductRelay) DeleteByokBinding(c *gin.Context) {
	if !authenticateByokSync(c) {
		return
	}
	if r == nil {
		byokJSONError(c, http.StatusServiceUnavailable, "byok_sync_unavailable", "Product relay is not configured.")
		return
	}
	billingAccountID := strings.TrimSpace(c.Param("billingAccountId"))
	provider := strings.TrimSpace(c.Param("provider"))
	credentialID := strings.TrimSpace(c.Query("credentialId"))
	if !validProductID(billingAccountID) || !model.IsValidProductByokProvider(provider) ||
		(credentialID != "" && !validProductID(credentialID)) {
		byokJSONError(c, http.StatusBadRequest, "invalid_byok_request", "Invalid billingAccountId, provider, or credentialId.")
		return
	}

	err := model.DeleteProductByokBinding(c.Request.Context(), billingAccountID, provider, credentialID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			byokJSONError(c, http.StatusNotFound, "byok_not_found", "BYOK binding not found.")
			return
		}
		logger.LogError(c, "unable to delete product BYOK binding for "+billingAccountID+"/"+provider)
		byokJSONError(c, http.StatusServiceUnavailable, "byok_sync_unavailable", "Unable to delete BYOK binding.")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"billingAccountId": billingAccountID,
		"provider":         provider,
		"deleted":          true,
		"relaySyncStatus":  model.ProductByokStatusDisabled,
	})
}

type resolvedByokPlan struct {
	active            *model.ProductByokBinding
	channel           *model.Channel
	stripLeadingV1    bool
	hasDisabledReject bool
}

func (r *ProductRelay) resolveByokPlan(c *gin.Context, billingAccountID, requestedModel string) (resolvedByokPlan, int, string, string) {
	bindings, err := model.GetCachedProductByokBindings(c.Request.Context(), billingAccountID)
	if err != nil {
		return resolvedByokPlan{}, http.StatusServiceUnavailable, "product_metering_unavailable", i18n.MsgProductRecordCall
	}
	if len(bindings) == 0 {
		return resolvedByokPlan{}, 0, "", ""
	}

	var active []model.ProductByokBinding
	hasDisabledReject := false
	for _, b := range bindings {
		if b.ProductID != r.config.ProductID || b.Environment != r.config.Environment {
			continue
		}
		switch b.Status {
		case model.ProductByokStatusActive:
			active = append(active, b)
		case model.ProductByokStatusDisabled:
			if b.FallbackPolicy == model.ProductByokFallbackReject {
				hasDisabledReject = true
			}
		}
	}
	if len(active) == 0 {
		return resolvedByokPlan{hasDisabledReject: hasDisabledReject}, 0, "", ""
	}

	selected := resolveActiveByokBinding(active, requestedModel)
	return resolvedByokPlan{
		active:            &selected,
		hasDisabledReject: hasDisabledReject,
	}, 0, "", ""
}

func resolveActiveByokBinding(active []model.ProductByokBinding, requestedModel string) model.ProductByokBinding {
	if len(active) == 1 {
		return active[0]
	}
	byProvider := make(map[string]model.ProductByokBinding, len(active))
	for _, b := range active {
		byProvider[b.Provider] = b
	}
	// 1. Exact DefaultModel match (checked in fixed provider precedence order).
	if requestedModel != "" {
		for _, p := range byokProviderPrecedence {
			if b, ok := byProvider[p]; ok && b.DefaultModel == requestedModel {
				return b
			}
		}
	}
	// 2. Provider affinity heuristic against requestedModel.
	lower := strings.ToLower(strings.TrimSpace(requestedModel))
	switch {
	case strings.HasPrefix(lower, "claude"):
		if b, ok := byProvider[model.ProductByokProviderAnthropic]; ok {
			return b
		}
	case strings.HasPrefix(lower, "gpt-") ||
		strings.HasPrefix(lower, "o1") ||
		strings.HasPrefix(lower, "o3") ||
		strings.HasPrefix(lower, "o4") ||
		strings.HasPrefix(lower, "chatgpt-") ||
		strings.HasPrefix(lower, "dall-e"):
		if b, ok := byProvider[model.ProductByokProviderOpenAI]; ok {
			return b
		}
	case strings.Contains(lower, "/"):
		if b, ok := byProvider[model.ProductByokProviderOpenRouter]; ok {
			return b
		}
		if b, ok := byProvider[model.ProductByokProviderNovita]; ok {
			return b
		}
	}
	// 3. Fixed tie-breaker precedence.
	for _, p := range byokProviderPrecedence {
		if b, ok := byProvider[p]; ok {
			return b
		}
	}
	return active[0]
}

func hasNonV1VersionedPath(urlPath string) bool {
	trimmed := strings.Trim(urlPath, "/")
	if trimmed == "" {
		return false
	}
	for segment := range strings.SplitSeq(trimmed, "/") {
		if len(segment) >= 2 && (segment[0] == 'v' || segment[0] == 'V') && segment != "v1" && segment != "V1" {
			if _, err := strconv.Atoi(segment[1:]); err == nil {
				return true
			}
		}
	}
	return false
}

func normalizeByokChannelBaseURL(provider, rawBaseURL string) (string, bool) {
	trimmed := strings.TrimRight(strings.TrimSpace(rawBaseURL), "/")
	if trimmed == "" {
		trimmed = strings.TrimRight(defaultByokBaseURL(provider), "/")
	}
	if withoutV1, ok := strings.CutSuffix(trimmed, "/v1"); ok {
		return withoutV1, false
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return trimmed, false
	}
	cleanPath := strings.TrimRight(parsed.Path, "/")
	stripV1 := (provider == model.ProductByokProviderNovita && cleanPath != "") || hasNonV1VersionedPath(cleanPath)
	return trimmed, stripV1
}

func byokChannelType(provider string) int {
	switch provider {
	case model.ProductByokProviderAnthropic:
		return constant.ChannelTypeAnthropic
	case model.ProductByokProviderOpenRouter:
		return constant.ChannelTypeOpenRouter
	case model.ProductByokProviderOpenAI, model.ProductByokProviderNovita:
		return constant.ChannelTypeOpenAI
	default:
		return constant.ChannelTypeOpenAI
	}
}

func buildSyntheticByokChannel(binding model.ProductByokBinding, apiKey, requestedModel string) (*model.Channel, bool, error) {
	baseURL, stripV1 := normalizeByokChannelBaseURL(binding.Provider, binding.BaseURL)
	var modelMapping *string
	if binding.DefaultModel != "" && requestedModel != "" {
		encoded, err := common.Marshal(map[string]string{requestedModel: binding.DefaultModel})
		if err != nil {
			return nil, false, err
		}
		mappingStr := string(encoded)
		modelMapping = &mappingStr
	}
	autoBanDisabled := 0
	return &model.Channel{
		Id:           0,
		Type:         byokChannelType(binding.Provider),
		Key:          apiKey,
		Status:       common.ChannelStatusEnabled,
		Name:         "byok-" + binding.Provider,
		BaseURL:      &baseURL,
		ModelMapping: modelMapping,
		AutoBan:      &autoBanDisabled,
	}, stripV1, nil
}
