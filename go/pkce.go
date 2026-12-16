package aceid

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
)

// RandomString generates a cryptographically secure URL-safe base64url string.
func RandomString(numBytes int) (string, error) {
	if numBytes < 16 {
		return "", NewError(ErrCodeConfiguration, "RandomString requires at least 16 bytes of entropy")
	}
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", NewError(ErrCodeAuthentication, "Failed to generate cryptographic randomness", WithCause(err))
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// CreateCodeVerifier generates an RFC 7636 PKCE verifier (43–128 characters).
func CreateCodeVerifier(numBytes int) (string, error) {
	if numBytes == 0 {
		numBytes = 32
	}
	if numBytes < 32 || numBytes > 96 {
		return "", NewError(ErrCodeConfiguration, "PKCE code_verifier byte length must be between 32 and 96")
	}
	return RandomString(numBytes)
}

// CreateCodeChallenge computes the RFC 7636 S256 challenge for a verifier.
func CreateCodeChallenge(verifier string) (string, error) {
	if len(verifier) < 43 || len(verifier) > 128 {
		return "", NewError(ErrCodeConfiguration, "PKCE code_verifier must be between 43 and 128 characters")
	}
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}
