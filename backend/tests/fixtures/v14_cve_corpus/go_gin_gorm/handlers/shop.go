package handlers

import (
	"io"
	"net/http"

	"example.com/shop/models"
	"example.com/shop/services"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

func AuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetHeader("Authorization") == "" {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Next()
	}
}

func RegisterRoutes(r *gin.Engine, db *gorm.DB) {
	r.POST("/api/users/update", func(c *gin.Context) {
		var user models.User
		if err := c.ShouldBindJSON(&user); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		db.Save(&user)
		c.JSON(http.StatusOK, user)
	})

	r.POST("/api/orders/:id/pay", func(c *gin.Context) {
		id := c.Param("id")
		var order models.Order
		db.First(&order, id)
		order.Status = "paid"
		db.Save(&order)
		c.JSON(http.StatusOK, order)
	})

	r.POST("/api/invoice/render", func(c *gin.Context) {
		tpl := c.PostForm("template")
		out, err := services.RenderInvoiceTemplate(tpl, gin.H{"title": "Invoice"})
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		c.String(http.StatusOK, out)
	})

	r.POST("/api/config/load", func(c *gin.Context) {
		raw, err := io.ReadAll(c.Request.Body)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		cfg, err := services.DecodeShopConfig(raw)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, cfg)
	})

	authed := r.Group("/api/orders", AuthMiddleware())
	authed.GET("/:id", func(c *gin.Context) {
		id := c.Param("id")
		currentUser := c.MustGet("user_id")
		var order models.Order
		db.Where("id = ? AND user_id = ?", id, currentUser).First(&order)
		c.JSON(http.StatusOK, order)
	})

	admin := r.Group("/api/admin", AuthMiddleware())
	admin.GET("/audit", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"logs": []string{}})
	})
}
