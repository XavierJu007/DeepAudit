package main

import (
	"crypto/tls"
	"database/sql"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/example/safeexport/internal/handler"
	"github.com/example/safeexport/internal/repo"
	"github.com/example/safeexport/internal/security"
	"github.com/example/safeexport/internal/storage"
	"github.com/gin-gonic/gin"
)

func NewHardenedRouter(exportHandler *handler.ExportHandler, verifier *security.SessionVerifier) *gin.Engine {
	r := gin.New()
	r.Use(gin.Recovery())

	r.GET("/healthz", exportHandler.Health)

	api := r.Group("/api/v1", verifier.RequireAuthenticatedSession())
	api.GET("/exports/:name", exportHandler.DownloadExport)
	api.GET("/reports", exportHandler.ListReports)
	api.POST("/sessions/nonce", exportHandler.IssueNonce)

	return r
}

func main() {
	var db *sql.DB
	fileStore := storage.NewSafeFileStore("/var/lib/safeexport/exports")
	reportRepo := repo.NewReportRepo(db)
	tokenGen := security.NewTokenGenerator()
	verifier := security.NewSessionVerifier(os.Getenv("SAFEEXPORT_SESSION_VERIFIER"))
	exportHandler := handler.NewExportHandler(fileStore, reportRepo, tokenGen)

	srv := &http.Server{
		Addr:              ":8443",
		Handler:           NewHardenedRouter(exportHandler, verifier),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
		},
	}
	if err := srv.ListenAndServeTLS("/etc/safeexport/tls.crt", "/etc/safeexport/tls.key"); err != nil && err != http.ErrServerClosed {
		log.Fatalf("safeexport server exited: %v", err)
	}
}
