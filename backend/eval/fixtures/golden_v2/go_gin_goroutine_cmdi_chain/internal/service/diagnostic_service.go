package service

import (
	"fmt"
	"log"

	"github.com/example/netdiag/internal/runner"
)

type DiagnosticService struct {
	runner *runner.ShellRunner
}

func NewDiagnosticService(r *runner.ShellRunner) *DiagnosticService {
	return &DiagnosticService{runner: r}
}

func (s *DiagnosticService) DispatchProbe(jobID, host, mode string) {
	probeSpec := buildProbeCommand(host, mode)
	output, err := s.runner.ExecuteDiagnostic(jobID, probeSpec)
	if err != nil {
		log.Printf("probe %s failed: %v", jobID, err)
		return
	}
	log.Printf("probe %s completed (%d bytes)", jobID, len(output))
}

func buildProbeCommand(host, mode string) string {
	switch mode {
	case "trace":
		return fmt.Sprintf("traceroute -m 8 %s", host)
	case "dns":
		return fmt.Sprintf("dig +short %s", host)
	default:
		return fmt.Sprintf("ping -c 1 %s", host)
	}
}
