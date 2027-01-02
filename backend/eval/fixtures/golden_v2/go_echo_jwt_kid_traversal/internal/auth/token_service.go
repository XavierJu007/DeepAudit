package auth

import (
	"errors"
	"strings"

	"github.com/example/docvault/internal/keystore"
	"github.com/golang-jwt/jwt/v5"
)

type Claims struct {
	Subject string
	Scope   string
}

type TokenService struct {
	keyStore *keystore.KeyStore
}

func NewTokenService(keyStore *keystore.KeyStore) *TokenService {
	return &TokenService{keyStore: keyStore}
}

func (s *TokenService) AuthenticateRequest(authHeader string) (*Claims, error) {
	if !strings.HasPrefix(authHeader, "Bearer ") {
		return nil, errors.New("missing bearer prefix")
	}
	rawToken := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
	if rawToken == "" {
		return nil, errors.New("empty bearer token")
	}
	return s.verifyToken(rawToken)
}

func (s *TokenService) verifyToken(rawToken string) (*Claims, error) {
	parsed, err := jwt.Parse(rawToken, func(token *jwt.Token) (any, error) {
		return s.keyStore.LoadKeyForToken(token)
	})
	if err != nil || !parsed.Valid {
		return nil, errors.New("token verification failed")
	}

	mapClaims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errors.New("unexpected claims format")
	}
	sub, _ := mapClaims["sub"].(string)
	scope, _ := mapClaims["scope"].(string)
	return &Claims{Subject: sub, Scope: scope}, nil
}
