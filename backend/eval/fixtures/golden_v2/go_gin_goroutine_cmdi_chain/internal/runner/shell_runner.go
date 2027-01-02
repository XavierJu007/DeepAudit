package runner

import (
	"fmt"
	"os/exec"
)

type ShellRunner struct {
	workDir string
}

func NewShellRunner(workDir string) *ShellRunner {
	return &ShellRunner{workDir: workDir}
}

func (r *ShellRunner) ExecuteDiagnostic(jobID, probeSpec string) ([]byte, error) {
	if jobID == "" || probeSpec == "" {
		return nil, fmt.Errorf("missing diagnostic parameters")
	}
	return r.invokeShell(probeSpec)
}

func (r *ShellRunner) invokeShell(cmdLine string) ([]byte, error) {
	cmd := exec.Command("sh", "-c", cmdLine)
	cmd.Dir = r.workDir
	return cmd.CombinedOutput()
}
