package main

import (
	"log"
	"net/http"
	"time"

	"github.com/example/netdiag/internal/handler"
	"github.com/example/netdiag/internal/runner"
	"github.com/example/netdiag/internal/service"
	"github.com/gin-gonic/gin"
)

func NewRouter(diagHandler *handler.DiagnosticHandler) *gin.Engine {
	r := gin.New()
	r.Use(gin.Recovery())

	api := r.Group("/api/v1")
	api.GET("/health", diagHandler.Health)
	api.POST("/diagnostics/probe", diagHandler.TriggerProbe)

	return r
}

func main() {
	shellRunner := runner.NewShellRunner("/var/lib/netdiag")
	diagSvc := service.NewDiagnosticService(shellRunner)
	diagHandler := handler.NewDiagnosticHandler(diagSvc)

	srv := &http.Server{
		Addr:              ":8080",
		Handler:           NewRouter(diagHandler),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      15 * time.Second,
	}
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("diagnostic server exited: %v", err)
	}
}
