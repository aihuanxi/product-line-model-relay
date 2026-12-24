package controller

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/logger"
	"github.com/QuantumNous/new-api/model"
	"github.com/gin-gonic/gin"
)

const (
	ProductRelayCallsPath    = "/internal/v1/product-relay/calls"
	ProductRelayChannelsPath = "/internal/v1/product-relay/channels"

	maxProductCallsQueryIDs   = 50
	defaultProductCallsLimit  = 50
	maxProductCallsLimit      = 200
	channelDegradedResponseMs = 5000
	productRelaySourceAll     = "all"
	productRelaySourceHosted  = "hosted"
	productRelaySourceByok    = "byok"
	channelHealthHealthy      = "healthy"
	channelHealthDegraded     = "degraded"
	channelHealthDisabled     = "disabled"
)

type productRelayCallRow struct {
	CallID        string `gorm:"column:call_id"`
	ProductID     string `gorm:"column:product_id"`
	Environment   string `gorm:"column:environment"`
	CorrelationID string `gorm:"column:correlation_id"`
	TraceID       string `gorm:"column:trace_id"`
	ProductUserID string `gorm:"column:product_user_id"`
	Model         string `gorm:"column:model"`
	BillingMode   string `gorm:"column:billing_mode"`
	ByokProvider  string `gorm:"column:byok_provider"`
	State         string `gorm:"column:state"`
	InputTokens   *int64 `gorm:"column:input_tokens"`
	OutputTokens  *int64 `gorm:"column:output_tokens"`
	CreatedAt     int64  `gorm:"column:created_at"`
	FinishedAt    int64  `gorm:"column:finished_at"`
}

type productRelayCallItem struct {
	ID                   string   `json:"id"`
	Timestamp            string   `json:"timestamp"`
	ExternalRcpProductID string   `json:"externalRcpProductId"`
	Environment          string   `json:"environment,omitempty"`
	CorrelationID        string   `json:"correlationId,omitempty"`
	TraceID              string   `json:"traceId,omitempty"`
	ProductUserID        string   `json:"productUserId"`
	Model                string   `json:"model"`
	Provider             string   `json:"provider,omitempty"`
	InputTokens          int64    `json:"inputTokens"`
	OutputTokens         int64    `json:"outputTokens"`
	CachedInputTokens    int64    `json:"cachedInputTokens"`
	CostUSD              *float64 `json:"costUsd"`
	Source               string   `json:"source"`
	LatencyMs            int64    `json:"latencyMs"`
	HTTPStatus           int      `json:"httpStatus"`
}

type safeChannelRow struct {
	Id           int    `gorm:"column:id"`
	Name         string `gorm:"column:name"`
	Type         int    `gorm:"column:type"`
	Status       int    `gorm:"column:status"`
	Models       string `gorm:"column:models"`
	ResponseTime int    `gorm:"column:response_time"`
}

type productRelayChannelItem struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	ModelCount int    `json:"modelCount"`
	Health     string `json:"health"`
	Enabled    bool   `json:"enabled"`
}

type productRelayRouteItem struct {
	Model             string `json:"model"`
	PrimaryChannelID  string `json:"primaryChannelId"`
	FallbackChannelID string `json:"fallbackChannelId,omitempty"`
}

func parseProductIDsQuery(raw string) ([]string, bool) {
	trimmedRaw := strings.TrimSpace(raw)
	if trimmedRaw == "" {
		return nil, false
	}
	parts := strings.Split(trimmedRaw, ",")
	seen := make(map[string]struct{}, len(parts))
	ids := make([]string, 0, len(parts))
	for _, part := range parts {
		id := strings.TrimSpace(part)
		if id == "" || !validProductID(id) {
			return nil, false
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
		if len(ids) > maxProductCallsQueryIDs {
			return nil, false
		}
	}
	if len(ids) == 0 {
		return nil, false
	}
	return ids, true
}

func parseCallsSourceQuery(raw string) (string, bool) {
	source := strings.ToLower(strings.TrimSpace(raw))
	if source == "" {
		return productRelaySourceAll, true
	}
	switch source {
	case productRelaySourceAll, productRelaySourceHosted, productRelaySourceByok:
		return source, true
	default:
		return "", false
	}
}

func parseCallsLimitQuery(raw string) (int, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return defaultProductCallsLimit, true
	}
	limit, err := strconv.Atoi(trimmed)
	if err != nil || limit < 1 || limit > maxProductCallsLimit {
		return 0, false
	}
	return limit, true
}

func computeCallLatencyMs(createdAtMs, finishedAtSec int64) int64 {
	if finishedAtSec <= 0 || createdAtMs <= 0 {
		return 0
	}
	finishedAtMs := finishedAtSec * 1000
	if finishedAtMs <= createdAtMs {
		return 0
	}
	return finishedAtMs - createdAtMs
}

func mapCallStateToHTTPStatus(state string) int {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "confirmed", "settled", "completed", "succeeded":
		return http.StatusOK
	case "rejected", "failed", "error":
		return http.StatusBadGateway
	default:
		return http.StatusAccepted
	}
}

func parseChannelModels(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return []string{}
	}
	parts := strings.Split(raw, ",")
	seen := make(map[string]struct{}, len(parts))
	models := make([]string, 0, len(parts))
	for _, part := range parts {
		m := strings.TrimSpace(part)
		if m == "" {
			continue
		}
		if _, exists := seen[m]; exists {
			continue
		}
		seen[m] = struct{}{}
		models = append(models, m)
	}
	return models
}

func channelHealthFromRow(row safeChannelRow) (enabled bool, health string) {
	if row.Status != common.ChannelStatusEnabled {
		return false, channelHealthDisabled
	}
	if row.ResponseTime >= channelDegradedResponseMs {
		return true, channelHealthDegraded
	}
	return true, channelHealthHealthy
}

// ListCalls serves GET /internal/v1/product-relay/calls (strictly read-only).
func (r *ProductRelay) ListCalls(c *gin.Context) {
	if !authenticateByokSync(c) {
		return
	}
	if model.DB == nil {
		byokJSONError(c, http.StatusServiceUnavailable, "database_unavailable", "Database is not initialized.")
		return
	}

	productIDs, ok := parseProductIDsQuery(c.Query("productIds"))
	if !ok {
		byokJSONError(c, http.StatusBadRequest, "invalid_request", "productIds must contain 1 to 50 valid product IDs.")
		return
	}
	source, ok := parseCallsSourceQuery(c.Query("source"))
	if !ok {
		byokJSONError(c, http.StatusBadRequest, "invalid_request", "source must be one of all, hosted, or byok.")
		return
	}
	limit, ok := parseCallsLimitQuery(c.Query("limit"))
	if !ok {
		byokJSONError(c, http.StatusBadRequest, "invalid_request", "limit must be an integer between 1 and 200.")
		return
	}
	rawEnvironment := strings.TrimSpace(c.Query("environment"))
	environment := ""
	if rawEnvironment != "" {
		if !validProductID(rawEnvironment) {
			byokJSONError(c, http.StatusBadRequest, "invalid_request", "environment must be a valid identifier.")
			return
		}
		environment = rawEnvironment
	}
	rawCorrelationID := strings.TrimSpace(c.Query("correlationId"))
	correlationID := ""
	if rawCorrelationID != "" {
		correlationID = parseProductTraceIdentifier(rawCorrelationID)
		if correlationID == "" {
			byokJSONError(c, http.StatusBadRequest, "invalid_request", "correlationId must match /^[A-Za-z0-9._:-]{1,128}$/.")
			return
		}
	}
	rawTraceID := strings.TrimSpace(c.Query("traceId"))
	traceID := ""
	if rawTraceID != "" {
		traceID = parseProductTraceIdentifier(rawTraceID)
		if traceID == "" {
			byokJSONError(c, http.StatusBadRequest, "invalid_request", "traceId must match /^[A-Za-z0-9._:-]{1,128}$/.")
			return
		}
	}

	query := model.DB.WithContext(c.Request.Context()).
		Model(&model.ProductModelCall{}).
		Select("call_id, product_id, environment, correlation_id, trace_id, product_user_id, model, billing_mode, byok_provider, state, input_tokens, output_tokens, created_at, finished_at").
		Where("product_id IN ?", productIDs)

	if environment != "" {
		query = query.Where("environment = ?", environment)
	}
	if correlationID != "" {
		query = query.Where("correlation_id = ?", correlationID)
	}
	if traceID != "" {
		query = query.Where("trace_id = ?", traceID)
	}

	switch source {
	case productRelaySourceHosted:
		query = query.Where("COALESCE(billing_mode, '') <> ?", productRelaySourceByok)
	case productRelaySourceByok:
		query = query.Where("billing_mode = ?", productRelaySourceByok)
	}

	var rows []productRelayCallRow
	if err := query.Order("created_at DESC, call_id DESC").Limit(limit).Find(&rows).Error; err != nil {
		logger.LogError(c, "unable to query product model calls")
		byokJSONError(c, http.StatusServiceUnavailable, "calls_query_unavailable", "Unable to query product model calls.")
		return
	}

	items := make([]productRelayCallItem, 0, len(rows))
	for _, row := range rows {
		var inputTokens, outputTokens int64
		if row.InputTokens != nil {
			inputTokens = *row.InputTokens
		}
		if row.OutputTokens != nil {
			outputTokens = *row.OutputTokens
		}
		itemSource := productRelaySourceHosted
		if strings.EqualFold(strings.TrimSpace(row.BillingMode), productRelaySourceByok) {
			itemSource = productRelaySourceByok
		}
		items = append(items, productRelayCallItem{
			ID:                   row.CallID,
			Timestamp:            time.UnixMilli(row.CreatedAt).UTC().Format(time.RFC3339Nano),
			ExternalRcpProductID: row.ProductID,
			Environment:          strings.TrimSpace(row.Environment),
			CorrelationID:        strings.TrimSpace(row.CorrelationID),
			TraceID:              strings.TrimSpace(row.TraceID),
			ProductUserID:        row.ProductUserID,
			Model:                row.Model,
			Provider:             strings.TrimSpace(row.ByokProvider),
			InputTokens:          inputTokens,
			OutputTokens:         outputTokens,
			CachedInputTokens:    0,
			CostUSD:              nil,
			Source:               itemSource,
			LatencyMs:            computeCallLatencyMs(row.CreatedAt, row.FinishedAt),
			HTTPStatus:           mapCallStateToHTTPStatus(row.State),
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"logsStatus":                "ok",
		"correlationIndexSupported": true,
		"items":                     items,
	})
}

// ListChannels serves GET /internal/v1/product-relay/channels (strictly read-only).
func (r *ProductRelay) ListChannels(c *gin.Context) {
	if !authenticateByokSync(c) {
		return
	}
	if model.DB == nil {
		byokJSONError(c, http.StatusServiceUnavailable, "database_unavailable", "Database is not initialized.")
		return
	}

	var rows []safeChannelRow
	if err := model.DB.WithContext(c.Request.Context()).
		Model(&model.Channel{}).
		Select("id, name, type, status, models, response_time").
		Order("id ASC").
		Find(&rows).Error; err != nil {
		logger.LogError(c, "unable to query channels")
		byokJSONError(c, http.StatusServiceUnavailable, "channels_query_unavailable", "Unable to query channels.")
		return
	}

	channels := make([]productRelayChannelItem, 0, len(rows))
	routeByModel := make(map[string]*productRelayRouteItem)

	for _, row := range rows {
		channelID := fmt.Sprintf("ch-%d", row.Id)
		models := parseChannelModels(row.Models)
		enabled, health := channelHealthFromRow(row)

		channels = append(channels, productRelayChannelItem{
			ID:         channelID,
			Kind:       constant.GetChannelTypeName(row.Type),
			ModelCount: len(models),
			Health:     health,
			Enabled:    enabled,
		})

		if !enabled {
			continue
		}
		for _, m := range models {
			route, exists := routeByModel[m]
			if !exists {
				routeByModel[m] = &productRelayRouteItem{
					Model:            m,
					PrimaryChannelID: channelID,
				}
				continue
			}
			if route.FallbackChannelID == "" && route.PrimaryChannelID != channelID {
				route.FallbackChannelID = channelID
			}
		}
	}

	routes := make([]productRelayRouteItem, 0, len(routeByModel))
	for _, route := range routeByModel {
		routes = append(routes, *route)
	}
	sort.Slice(routes, func(i, j int) bool {
		return routes[i].Model < routes[j].Model
	})

	c.JSON(http.StatusOK, gin.H{
		"channelsStatus": "ok",
		"channels":       channels,
		"routes":         routes,
	})
}
