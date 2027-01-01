package aceid

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"
)

// DefaultUnknownExpiryRefreshInterval is the fallback refresh cadence when expires_in is omitted.
const DefaultUnknownExpiryRefreshInterval = 5 * time.Minute

// ShouldRefreshToken reports whether tokens should be proactively refreshed.
func ShouldRefreshToken(tokens Tokens, leewaySeconds int64, unknownInterval time.Duration, nowMs int64) bool {
	if tokens.ExpiresAt != nil {
		return nowMs >= *tokens.ExpiresAt-leewaySeconds*1000
	}
	if unknownInterval <= 0 {
		unknownInterval = DefaultUnknownExpiryRefreshInterval
	}
	return nowMs >= tokens.ObtainedAt+unknownInterval.Milliseconds()
}

// DeriveSessionState computes the current SessionState from a stored session.
func DeriveSessionState(session *Session, leewaySeconds int64, nowMs int64) SessionState {
	if session == nil {
		return SessionState{Status: StatusUnauthenticated}
	}
	if session.Tokens.ExpiresAt == nil {
		return SessionState{Status: StatusAuthenticated, Session: session}
	}
	exp := *session.Tokens.ExpiresAt
	if nowMs >= exp {
		return SessionState{Status: StatusExpired, Session: session}
	}
	if nowMs >= exp-leewaySeconds*1000 {
		return SessionState{Status: StatusExpiring, Session: session}
	}
	return SessionState{Status: StatusAuthenticated, Session: session}
}

// DeriveSessionHealth maps a SessionState to a coarse health indicator.
func DeriveSessionHealth(state SessionState) SessionHealth {
	switch state.Status {
	case StatusUnauthenticated:
		return HealthUnauthenticated
	case StatusExpired:
		return HealthExpired
	case StatusRefreshFailed:
		return HealthDegraded
	case StatusExpiring:
		return HealthExpiringSoon
	default:
		return HealthValid
	}
}

// IntrospectSession returns a token-free SessionInfo snapshot.
func IntrospectSession(
	session *Session,
	state SessionState,
	issuer, clientID string,
	expiryWarningSeconds int64,
	nowMs int64,
) SessionInfo {
	if session == nil {
		return SessionInfo{
			Status:   StatusUnauthenticated,
			Health:   HealthUnauthenticated,
			Issuer:   issuer,
			ClientID: clientID,
			Scopes:   []string{},
		}
	}
	var scopes []string
	if session.Tokens.Scope != "" {
		scopes = strings.Fields(session.Tokens.Scope)
	} else {
		scopes = []string{}
	}

	var expiresInSec *int64
	isExpired := false
	isExpiringSoon := false
	if session.Tokens.ExpiresAt != nil {
		diffMs := *session.Tokens.ExpiresAt - nowMs
		sec := diffMs / 1000
		if diffMs < 0 && diffMs%1000 != 0 {
			sec--
		}
		if sec < 0 {
			sec = 0
		}
		expiresInSec = &sec
		isExpired = nowMs >= *session.Tokens.ExpiresAt
		isExpiringSoon = !isExpired && nowMs >= *session.Tokens.ExpiresAt-expiryWarningSeconds*1000
	}

	issuedAt := session.Tokens.ObtainedAt
	var sessionAge *int64
	if session.AuthTime != nil {
		age := (nowMs / 1000) - *session.AuthTime
		if age < 0 {
			age = 0
		}
		sessionAge = &age
	} else {
		age := (nowMs - issuedAt) / 1000
		if age < 0 {
			age = 0
		}
		sessionAge = &age
	}

	health := DeriveSessionHealth(state)
	if isExpired && health == HealthValid {
		health = HealthExpired
	} else if isExpiringSoon && health == HealthValid {
		health = HealthExpiringSoon
	}

	return SessionInfo{
		Status:            state.Status,
		Health:            health,
		Authenticated:     !isExpired,
		Subject:           session.User.Sub,
		Issuer:            issuer,
		ClientID:          clientID,
		Scopes:            scopes,
		IssuedAt:          &issuedAt,
		ExpiresAt:         session.Tokens.ExpiresAt,
		ExpiresInSeconds:  expiresInSec,
		SecondsRemaining:  expiresInSec,
		CanRefresh:        session.Tokens.RefreshToken != "" && session.Tokens.ExpiresAt != nil,
		ExpiringSoon:      isExpiringSoon,
		IsExpiringSoon:    isExpiringSoon,
		IsExpired:         isExpired,
		HasRefreshToken:   session.Tokens.RefreshToken != "",
		HasIDToken:        session.Tokens.IDToken != "",
		AuthTime:          session.AuthTime,
		SessionAgeSeconds: sessionAge,
	}
}

type sealedEnvelope struct {
	Exp  int64           `json:"exp"`
	Data json.RawMessage `json:"data"`
}

// SealPayload encrypts an arbitrary JSON-serializable payload with AES-256-GCM for cookie/session storage.
func SealPayload(secret string, payload any, ttl time.Duration) (string, error) {
	if len(secret) < 16 {
		return "", NewError(ErrCodeConfiguration, "Session secret must be at least 16 characters")
	}
	rawData, err := json.Marshal(payload)
	if err != nil {
		return "", NewError(ErrCodeSession, "Failed to encode payload", WithCause(err))
	}
	envBytes, err := json.Marshal(sealedEnvelope{
		Exp:  time.Now().Add(ttl).Unix(),
		Data: rawData,
	})
	if err != nil {
		return "", NewError(ErrCodeSession, "Failed to encode sealed envelope", WithCause(err))
	}

	key := sha256.Sum256([]byte(secret))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", NewError(ErrCodeSession, "Failed to initialize AES cipher", WithCause(err))
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", NewError(ErrCodeSession, "Failed to initialize GCM", WithCause(err))
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", NewError(ErrCodeSession, "Failed to generate GCM nonce", WithCause(err))
	}
	ct := gcm.Seal(nonce, nonce, envBytes, nil)
	return base64.RawURLEncoding.EncodeToString(ct), nil
}

// OpenPayload decrypts and verifies an AES-256-GCM token produced by SealPayload into dst.
// Returns (false, nil) if the token is invalid, tampered with, or expired.
func OpenPayload(secret, token string, dst any) (bool, error) {
	if len(secret) < 16 || token == "" {
		return false, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return false, nil
	}
	key := sha256.Sum256([]byte(secret))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return false, nil
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil || len(raw) < gcm.NonceSize()+gcm.Overhead() {
		return false, nil
	}
	nonce := raw[:gcm.NonceSize()]
	ct := raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return false, nil
	}
	var env sealedEnvelope
	if err := json.Unmarshal(plain, &env); err != nil {
		return false, nil
	}
	if time.Now().Unix() > env.Exp {
		return false, nil
	}
	if err := json.Unmarshal(env.Data, dst); err != nil {
		return false, err
	}
	return true, nil
}
