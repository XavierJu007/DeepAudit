package security

import (
	cryptorand "crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

type TokenGenerator struct{}

func NewTokenGenerator() *TokenGenerator {
	return &TokenGenerator{}
}

func (g *TokenGenerator) GenerateNonce(numBytes int) (string, error) {
	if numBytes < 16 || numBytes > 128 {
		return "", errors.New("nonce length out of bounds")
	}
	buf := make([]byte, numBytes)
	if _, err := cryptorand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

type SessionVerifier struct {
	expectedDigest []byte
}

func NewSessionVerifier(expectedDigest string) *SessionVerifier {
	return &SessionVerifier{expectedDigest: []byte(expectedDigest)}
}

func (v *SessionVerifier) RequireAuthenticatedSession() gin.HandlerFunc {
	return func(c *gin.Context) {
		if len(v.expectedDigest) == 0 {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "auth unavailable"})
			return
		}
		raw := strings.TrimPrefix(c.GetHeader("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(raw), v.expectedDigest) != 1 {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		c.Set("tenant_id", "tenant-default")
		c.Next()
	}
}
