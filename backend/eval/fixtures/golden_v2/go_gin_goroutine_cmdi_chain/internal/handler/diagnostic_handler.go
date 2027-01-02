package handler

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/example/netdiag/internal/service"
	"github.com/gin-gonic/gin"
)

type DiagnosticHandler struct {
	svc *service.DiagnosticService
}

func NewDiagnosticHandler(svc *service.DiagnosticService) *DiagnosticHandler {
	return &DiagnosticHandler{svc: svc}
}

func (h *DiagnosticHandler) Health(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

func (h *DiagnosticHandler) TriggerProbe(c *gin.Context) {
	host := strings.TrimSpace(c.Query("host"))
	if host == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "host query parameter is required"})
		return
	}

	mode := strings.TrimSpace(c.DefaultQuery("mode", "ping"))
	jobID := fmt.Sprintf("diag-%d", time.Now().UTC().UnixNano())

	svc := h.svc
	go svc.DispatchProbe(jobID, host, mode)

	c.JSON(http.StatusAccepted, gin.H{
		"job_id": jobID,
		"status": "queued",
	})
}
