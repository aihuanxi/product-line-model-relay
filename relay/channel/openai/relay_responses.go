package openai

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/i18n"
	"github.com/QuantumNous/new-api/logger"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	"github.com/QuantumNous/new-api/relay/helper"
	"github.com/QuantumNous/new-api/relaykit/dto"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/QuantumNous/new-api/service"

	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
)

func OaiResponsesHandler(c *gin.Context, info *relaycommon.RelayInfo, resp *http.Response) (*dto.Usage, *types.NewAPIError) {
	defer service.CloseResponseBodyGracefully(resp)

	// read response body
	var responsesResponse dto.OpenAIResponsesResponse
	responseBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, types.NewOpenAIError(err, types.ErrorCodeReadResponseBodyFailed, http.StatusInternalServerError)
	}
	info.ProductAttempt.ObserveResponsesResponse(responseBody, false)
	err = common.Unmarshal(responseBody, &responsesResponse)
	if err != nil {
		return nil, types.NewOpenAIError(err, types.ErrorCodeBadResponseBody, http.StatusInternalServerError)
	}
	if oaiError := responsesResponse.GetOpenAIError(); oaiError != nil && oaiError.Type != "" {
		return nil, types.WithOpenAIError(*oaiError, resp.StatusCode)
	}

	info.ObserveResponseModel(responsesResponse.Model)
	responseBody = rewriteSGLangResponsesCreatedAt(info, responseBody, "created_at", responsesResponse.CreatedAt)

	if info.ProductAttempt != nil {
		if err := captureProductResponsesUsage(info.ProductAttempt, responseBody, false); err != nil {
			return nil, types.NewErrorWithStatusCode(errors.New(i18n.T(c, i18n.MsgProductPersistUsage)), types.ErrorCodeBadResponse, http.StatusServiceUnavailable)
		}
	}

	// 写入新的 response body
	service.IOCopyBytesGracefully(c, resp, responseBody)

	// compute usage
	usage := &dto.Usage{}
	service.ApplyResponsesUsage(usage, responsesResponse.Usage)
	// Count actual tool invocations from Output (not tool declarations).
	for _, output := range responsesResponse.Output {
		switch output.Type {
		case dto.BuildInCallWebSearchCall:
			info.CountBillableToolCall(dto.BuildInCallWebSearchCall, "")
		case dto.BuildInCallFileSearchCall:
			info.CountBillableToolCall(dto.BuildInCallFileSearchCall, "")
		case dto.BuildInCallFunctionCall:
			info.CountBillableToolCall(dto.BuildInCallFunctionCall, output.Name)
		}
	}
	info.ApplyVendorToolUsage(responseBody)

	imageCounter := &relaycommon.ImageGenerationCallCounter{}
	for i := range responsesResponse.Output {
		imageCounter.Observe(&responsesResponse.Output[i], &i)
	}
	imageCounter.Commit(info)

	return usage, nil
}

func OaiResponsesStreamHandler(c *gin.Context, info *relaycommon.RelayInfo, resp *http.Response) (*dto.Usage, *types.NewAPIError) {
	if resp == nil || resp.Body == nil {
		logger.LogError(c, common.LogText("invalid response or response body"))
		return nil, types.NewError(fmt.Errorf("invalid response"), types.ErrorCodeBadResponse)
	}

	defer service.CloseResponseBodyGracefully(resp)

	var accumulator *service.ResponsesUsageAccumulator
	if info.ProductAttempt == nil {
		accumulator = service.NewResponsesUsageAccumulator(info)
	}
	var productMeteringErr error
	var productClientGone bool

	helper.StreamScannerHandler(c, resp, info, func(data string, sr *helper.StreamResult) {
		if info.ProductAttempt != nil {
			info.ProductAttempt.ObserveResponsesResponse(common.StringToByteSlice(data), true)
			if err := captureProductResponsesUsage(info.ProductAttempt, common.StringToByteSlice(data), true); err != nil {
				productMeteringErr = err
			}
		}

		// 检查当前数据是否包含 completed 状态和 usage 信息
		var streamResponse dto.ResponsesStreamResponse
		if err := common.UnmarshalJsonStr(data, &streamResponse); err != nil {
			logger.LogError(c, common.LogText("failed to unmarshal stream response: %s", err.Error()))
			sr.Error(err)
			return
		}
		if streamResponse.Response != nil {
			data = string(rewriteSGLangResponsesCreatedAt(info, []byte(data), "response.created_at", streamResponse.Response.CreatedAt))
			info.ObserveResponseModel(streamResponse.Response.Model)
		}
		if accumulator != nil {
			accumulator.Observe(&streamResponse, common.StringToByteSlice(data))
		} else {
			service.ObserveResponsesOutcome(info, &streamResponse)
		}
		if !productClientGone {
			if err := helper.ResponseChunkData(c, streamResponse, data); err != nil {
				if info.ProductAttempt != nil {
					productClientGone = true
				} else {
					sr.Stop(err)
					return
				}
			}
		}
		if info.ProductAttempt != nil && (productClientGone || c.Request.Context().Err() != nil) && info.ProductAttempt.Usage != nil {
			sr.Done()
			return
		}
		if (streamResponse.Type == "response.completed" || streamResponse.Type == "response.done") &&
			streamResponse.Response != nil && info.StreamStatus.ResponseOutcome() == string(relaycommon.ResponseOutcomeCompleted) {
			sr.Done()
		}
	})

	common.SetContextKey(c, constant.ContextKeyResponseStreamStatus, info.StreamStatus)
	info.StreamStatus.RequireTerminal()
	if info.ProductAttempt != nil {
		if productMeteringErr != nil {
			return nil, types.NewErrorWithStatusCode(errors.New(i18n.T(c, i18n.MsgProductPersistUsage)), types.ErrorCodeBadResponse, http.StatusServiceUnavailable)
		}
		outcome := info.StreamStatus.OutcomeSnapshot()
		if outcome.Response == relaycommon.ResponseOutcomeUnknown && info.ProductAttempt.Usage == nil {
			return nil, types.NewErrorWithStatusCode(errors.New(i18n.T(c, i18n.MsgProductIncompleteStream)), types.ErrorCodeBadResponse, http.StatusBadGateway)
		}
		return nil, nil
	}
	return accumulator.Finish(), nil
}

type productResponsesUsageCounts struct {
	Input  *int64 `json:"input_tokens"`
	Output *int64 `json:"output_tokens"`
	Total  *int64 `json:"total_tokens"`
}

// captureProductResponsesUsage records the provider's Responses ID and exact
// token counts before the response is delivered to the client.
func captureProductResponsesUsage(attempt *relaycommon.ProductRelayAttempt, raw []byte, stream bool) error {
	if attempt.Usage != nil {
		return nil
	}
	if !stream {
		var response struct {
			ID     string                       `json:"id"`
			Status string                       `json:"status"`
			Usage  *productResponsesUsageCounts `json:"usage"`
		}
		if err := common.Unmarshal(raw, &response); err != nil {
			return nil
		}
		return recordProductResponsesUsage(attempt, response.ID, true, response.Usage)
	}

	var event struct {
		Type     string `json:"type"`
		Response *struct {
			ID    string                       `json:"id"`
			Usage *productResponsesUsageCounts `json:"usage"`
		} `json:"response"`
	}
	if err := common.Unmarshal(raw, &event); err != nil || event.Response == nil {
		return nil
	}
	return recordProductResponsesUsage(attempt, event.Response.ID, relaycommon.IsTerminalResponsesEvent(event.Type), event.Response.Usage)
}

func recordProductResponsesUsage(attempt *relaycommon.ProductRelayAttempt, replyID string, terminal bool, counts *productResponsesUsageCounts) error {
	newReply := attempt.ProviderReply == "" && replyID != ""
	if newReply {
		attempt.ProviderReply = replyID
	}
	if terminal && counts != nil && counts.Input != nil && counts.Output != nil &&
		*counts.Input >= 0 && *counts.Input <= math.MaxInt32 &&
		*counts.Output >= 0 && *counts.Output <= math.MaxInt32 {
		total := *counts.Input + *counts.Output
		if total <= math.MaxInt32 && (counts.Total == nil || *counts.Total == total) {
			attempt.Usage = &relaycommon.ProductTokenUsage{
				InputTokens:  *counts.Input,
				OutputTokens: *counts.Output,
				TotalTokens:  total,
			}
			return attempt.SaveEvidence()
		}
	}
	if newReply {
		// The terminal update will try again if the initial evidence write fails.
		_ = attempt.SaveEvidence()
	}
	return nil
}

func rewriteSGLangResponsesCreatedAt(info *relaycommon.RelayInfo, payload []byte, path string, createdAt dto.IntValue) []byte {
	if info.GetChannelType() != constant.ChannelTypeSGLang {
		return payload
	}
	if !ojson.GetBytes(payload, path).Exists() {
		return payload
	}
	patched, err := ojson.SetBytes(payload, path, int(createdAt))
	if err != nil {
		return payload
	}
	return patched
}
