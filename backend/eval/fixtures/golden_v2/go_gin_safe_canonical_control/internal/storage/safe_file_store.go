package storage

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

var ErrPathOutsideRoot = errors.New("requested file escapes export root")

type SafeFileStore struct {
	rootDir string
}

func NewSafeFileStore(rootDir string) *SafeFileStore {
	return &SafeFileStore{rootDir: filepath.Clean(rootDir)}
}

func (s *SafeFileStore) ReadExport(relName string) ([]byte, error) {
	if relName == "" || filepath.IsAbs(relName) || strings.ContainsRune(relName, '\x00') {
		return nil, ErrPathOutsideRoot
	}

	baseDir := filepath.Clean(s.rootDir)
	candidate := filepath.Clean(filepath.Join(baseDir, relName))
	sepPrefix := baseDir + string(filepath.Separator)
	if candidate == baseDir || !strings.HasPrefix(candidate, sepPrefix) {
		return nil, ErrPathOutsideRoot
	}

	return os.ReadFile(candidate)
}
