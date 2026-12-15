package aceid

import (
	"encoding/json"
	"time"
)

// MockSessionOptions customizes NewMockSession.
type MockSessionOptions struct {
	Sub              string
	Email            string
	Name             string
	AccessToken      string
	RefreshToken     string
	IDToken          string
	ExpiresInSeconds *int64
	Scope            string
	Nonce            string
	NowMs            int64
}

// NewMockSession builds a realistic Session fixture for tests.
func NewMockSession(opts MockSessionOptions) Session {
	if opts.Sub == "" {
		opts.Sub = "mock-user"
	}
	if opts.Email == "" {
		opts.Email = "mock@example.test"
	}
	if opts.Name == "" {
		opts.Name = "Mock User"
	}
	if opts.AccessToken == "" {
		opts.AccessToken = "mock-access-token"
	}
	if opts.RefreshToken == "" {
		opts.RefreshToken = "mock-refresh-token"
	}
	if opts.IDToken == "" {
		opts.IDToken = "mock.id.token"
	}
	if opts.Scope == "" {
		opts.Scope = "openid profile email"
	}
	if opts.Nonce == "" {
		opts.Nonce = "mock-nonce"
	}
	nowMs := opts.NowMs
	if nowMs == 0 {
		nowMs = time.Now().UnixMilli()
	}

	expSec := int64(3600)
	if opts.ExpiresInSeconds != nil {
		expSec = *opts.ExpiresInSeconds
	}
	expiresAt := nowMs + expSec*1000
	reportedLifetime := float64(expSec)
	obtainedAt := nowMs
	if expSec < 0 {
		reportedLifetime = 3600
		obtainedAt = expiresAt - 3600*1000
	}

	return Session{
		User: User{Sub: opts.Sub, Email: opts.Email, Name: opts.Name},
		Tokens: Tokens{
			AccessToken:  opts.AccessToken,
			RefreshToken: opts.RefreshToken,
			IDToken:      opts.IDToken,
			TokenType:    "Bearer",
			ExpiresIn:    &reportedLifetime,
			ExpiresAt:    &expiresAt,
			ObtainedAt:   obtainedAt,
			Scope:        opts.Scope,
		},
		Nonce: opts.Nonce,
	}
}

// NewMockStorage builds a MemoryStorage optionally pre-seeded with a Session.
func NewMockStorage(session *Session, prefix string) *MemoryStorage {
	if prefix == "" {
		prefix = "aid"
	}
	store := NewMemoryStorage()
	if session != nil {
		if raw, err := json.Marshal(session); err == nil {
			_ = store.Set(prefix+":session", string(raw))
		}
	}
	return store
}
