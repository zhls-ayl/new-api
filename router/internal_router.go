package router

import (
	"github.com/QuantumNous/new-api/controller"
	"github.com/gin-gonic/gin"
)

func SetInternalRouter(router *gin.Engine) {
	internalRouter := router.Group("/internal")
	{
		internalRouter.POST("/tokens/ensure", controller.InternalEnsureToken)
		internalRouter.POST("/tokens/revoke", controller.InternalRevokeToken)
	}
}
