package main

import (
	"log"
	"net/http"
	"time"

	"github.com/example/docvault/internal/auth"
	"github.com/example/docvault/internal/handler"
	"github.com/example/docvault/internal/keystore"
	"github.com/example/docvault/internal/storage"
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
)

func NewEchoServer(docHandler *handler.DocumentHandler) *echo.Echo {
	e := echo.New()
	e.Use(middleware.Recover())

	api := e.Group("/api/v1")
	api.GET("/health", docHandler.Health)
	api.GET("/documents/:id", docHandler.GetDocument)

	return e
}

func main() {
	keys := keystore.NewKeyStore("/etc/docvault/keys")
	authSvc := auth.NewTokenService(keys)
	docStore := storage.NewDocumentStore()
	docHandler := handler.NewDocumentHandler(authSvc, docStore)

	srv := &http.Server{
		Addr:              ":8081",
		Handler:           NewEchoServer(docHandler),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      15 * time.Second,
	}
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("docvault server exited: %v", err)
	}
}
