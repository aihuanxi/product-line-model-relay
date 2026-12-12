package router

import (
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/controller"
	"github.com/QuantumNous/new-api/middleware"

	"github.com/gin-contrib/gzip"
	"github.com/gin-gonic/gin"
)

func SetHealthRouter(router *gin.Engine, productRelay *controller.ProductRelay) {
	router.GET("/healthz", controller.Healthz)
	router.GET("/readyz", controller.ReadyzHandler(productRelay))
}

func isProductRelayStrictRoutes() bool {
	return strings.TrimSpace(os.Getenv("PRODUCT_RELAY_CONFIG_FILE")) != "" ||
		strings.EqualFold(strings.TrimSpace(os.Getenv("PRODUCT_RELAY_STRICT_ROUTES")), "true")
}

func allowProductRelayChannelAdmin() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("PRODUCT_RELAY_ALLOW_CHANNEL_ADMIN")), "true")
}

func setStrictProductRelayApiRouter(router *gin.Engine, allowChannelAdmin bool) {
	apiRouter := router.Group("/api")
	apiRouter.Use(middleware.RouteTag("api"))
	apiRouter.Use(gzip.Gzip(gzip.DefaultCompression))
	apiRouter.Use(middleware.AccessTokenAudit())
	apiRouter.Use(middleware.BodyStorageCleanup())
	apiRouter.Use(middleware.GlobalAPIRateLimit())

	apiRouter.GET("/status", controller.GetStatus)

	productModelCalls := apiRouter.Group("/product-model/calls", middleware.RootAuth(), middleware.DisableCache())
	productModelCalls.GET("/:call_id", controller.GetProductModelCall)
	productModelCalls.POST("/:call_id/confirm", controller.ConfirmProductModelUsage)

	if allowChannelAdmin {
		anonymousRequestBodyLimit := middleware.AnonymousRequestBodyLimit()
		apiRouter.GET("/setup", controller.GetSetup)
		apiRouter.POST("/setup", anonymousRequestBodyLimit, controller.PostSetup)
		apiRouter.GET("/user/login/encryption-key", middleware.DisableCache(), controller.GetPasswordEncryptionKey)
		apiRouter.POST("/user/login", middleware.CriticalRateLimit(), middleware.DisableCache(), anonymousRequestBodyLimit, middleware.TurnstileCheck(), controller.Login)
		registerChannelRoutes(apiRouter)
	}
}

func SetRouter(router *gin.Engine, assets WebAssets) {
	SetRouterWithProductRelay(router, assets, nil)
}

func SetRouterWithProductRelay(router *gin.Engine, assets WebAssets, productRelay *controller.ProductRelay) {
	SetHealthRouter(router, productRelay)
	if isProductRelayStrictRoutes() {
		setStrictProductRelayApiRouter(router, allowProductRelayChannelAdmin())
		router.Use(middleware.CORS())
		router.Use(middleware.DecompressRequestMiddleware())
		router.Use(middleware.BodyStorageCleanup())
		router.Use(middleware.StatsMiddleware())
		router.NoRoute(controller.RelayNotFound)
		return
	}

	SetApiRouter(router)
	SetDashboardRouter(router)
	SetRelayRouter(router)
	SetTaskPluginProtocolRouter(router)
	SetVideoRouter(router)
	SetTaskRouter(router)
	pluginDispatcher := SetPluginRouter(router)
	frontendBaseUrl := os.Getenv("FRONTEND_BASE_URL")
	if common.IsMasterNode && frontendBaseUrl != "" {
		frontendBaseUrl = ""
		common.SysLog(common.LogText("FRONTEND_BASE_URL is ignored on master node"))
	}
	if frontendBaseUrl == "" {
		SetWebRouter(router, assets, pluginDispatcher)
	} else {
		frontendBaseUrl = strings.TrimSuffix(frontendBaseUrl, "/")
		router.NoRoute(
			pluginDispatcher,
			middleware.RouteTag("web"),
			middleware.AccessTokenAudit(),
			func(c *gin.Context) {
				c.Redirect(http.StatusMovedPermanently, fmt.Sprintf("%s%s", frontendBaseUrl, c.Request.RequestURI))
			},
		)
	}
}
