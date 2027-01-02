package keystore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/golang-jwt/jwt/v5"
)

type KeyStore struct {
	keyDir string
}

func NewKeyStore(keyDir string) *KeyStore {
	return &KeyStore{keyDir: keyDir}
}

func (k *KeyStore) LoadKeyForToken(token *jwt.Token) ([]byte, error) {
	if token == nil {
		return nil, errors.New("token is required")
	}
	kid := fmt.Sprint(token.Header["kid"])
	if kid == "" {
		return nil, errors.New("missing kid header")
	}
	return os.ReadFile(filepath.Join(k.keyDir, kid))
}
