package handler

import (
	"net/http"

	"github.com/example/docvault/internal/auth"
	"github.com/example/docvault/internal/storage"
	"github.com/labstack/echo/v4"
)

type DocumentHandler struct {
	authSvc *auth.TokenService
	store   *storage.DocumentStore
}

func NewDocumentHandler(authSvc *auth.TokenService, store *storage.DocumentStore) *DocumentHandler {
	return &DocumentHandler{
		authSvc: authSvc,
		store:   store,
	}
}

func (h *DocumentHandler) Health(c echo.Context) error {
	return c.JSON(http.StatusOK, map[string]string{"status": "ok"})
}

func (h *DocumentHandler) GetDocument(c echo.Context) error {
	authHeader := c.Request().Header.Get("Authorization")
	claims, err := h.authSvc.AuthenticateRequest(authHeader)
	if err != nil {
		return c.JSON(http.StatusUnauthorized, map[string]string{"error": "invalid bearer token"})
	}

	docID := c.Param("id")
	record, err := h.store.FindByOwner(claims.Subject, docID)
	if err != nil {
		return c.JSON(http.StatusNotFound, map[string]string{"error": "document not found"})
	}

	return c.JSON(http.StatusOK, record)
}
