package handler

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/example/safeexport/internal/repo"
	"github.com/example/safeexport/internal/security"
	"github.com/example/safeexport/internal/storage"
	"github.com/gin-gonic/gin"
)

type ExportHandler struct {
	files   *storage.SafeFileStore
	reports *repo.ReportRepo
	tokens  *security.TokenGenerator
}

func NewExportHandler(
	files *storage.SafeFileStore,
	reports *repo.ReportRepo,
	tokens *security.TokenGenerator,
) *ExportHandler {
	return &ExportHandler{
		files:   files,
		reports: reports,
		tokens:  tokens,
	}
}

func (h *ExportHandler) Health(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

func (h *ExportHandler) DownloadExport(c *gin.Context) {
	name := strings.TrimSpace(c.Param("name"))
	payload, err := h.files.ReadExport(name)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid export path"})
		return
	}
	c.Data(http.StatusOK, "application/octet-stream", payload)
}

func (h *ExportHandler) ListReports(c *gin.Context) {
	tenantID := c.GetString("tenant_id")
	if tenantID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "missing tenant context"})
		return
	}
	category := strings.TrimSpace(c.DefaultQuery("category", "summary"))
	limit, err := strconv.Atoi(c.DefaultQuery("limit", "20"))
	if err != nil || limit < 1 || limit > 100 {
		limit = 20
	}

	items, err := h.reports.FindByTenantAndCategory(c.Request.Context(), tenantID, category, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "report lookup failed"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (h *ExportHandler) IssueNonce(c *gin.Context) {
	nonce, err := h.tokens.GenerateNonce(32)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "nonce generation failed"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"nonce": nonce})
}
