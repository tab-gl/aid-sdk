package aceid

import (
	"net/http"
	"time"
)

// Version is the Ace ID Go SDK version.
const Version = "0.2.8"

// Storage persists Ace ID sessions and temporary OAuth transactions.
type Storage interface {
	Get(key string) (string, bool, error)
	Set(key, value string) error
	Remove(key string) error
}

// LogEntry is a structured, redacted log event emitted by the SDK.
type LogEntry struct {
	Level     string
	Event     string
	Message   string
	Timestamp time.Time
	Context   map[string]any
}

// Logger receives redacted SDK log events.
type Logger interface {
	Log(entry LogEntry)
}

// LoggerFunc adapts a plain function to Logger.
type LoggerFunc func(entry LogEntry)

// Log invokes f(entry).
func (f LoggerFunc) Log(entry LogEntry) { f(entry) }

// User represents normalized OpenID Connect claims for an authenticated subject.
type User struct {
	Sub               string         `json:"sub"`
	Name              string         `json:"name,omitempty"`
	GivenName         string         `json:"given_name,omitempty"`
	FamilyName        string         `json:"family_name,omitempty"`
	MiddleName        string         `json:"middle_name,omitempty"`
	Nickname          string         `json:"nickname,omitempty"`
	PreferredUsername string         `json:"preferred_username,omitempty"`
	Username          string         `json:"username,omitempty"`
	Email             string         `json:"email,omitempty"`
	EmailVerified     *bool          `json:"email_verified,omitempty"`
	Picture           string         `json:"picture,omitempty"`
	Locale            string         `json:"locale,omitempty"`
	ExtraClaims       map[string]any `json:"extraClaims,omitempty"`
}

// Tokens holds normalized OAuth 2.0 / OIDC tokens.
type Tokens struct {
	AccessToken  string   `json:"accessToken"`
	TokenType    string   `json:"tokenType"`
	IDToken      string   `json:"idToken,omitempty"`
	RefreshToken string   `json:"refreshToken,omitempty"`
	ExpiresIn    *float64 `json:"expiresIn,omitempty"`
	ExpiresAt    *int64   `json:"expiresAt,omitempty"` // Unix milliseconds
	ObtainedAt   int64    `json:"obtainedAt"`          // Unix milliseconds
	Scope        string   `json:"scope,omitempty"`
}

// Session is the persisted Ace ID authenticated session.
type Session struct {
	User     User   `json:"user"`
	Tokens   Tokens `json:"tokens"`
	Nonce    string `json:"nonce,omitempty"`
	AuthTime *int64 `json:"authTime,omitempty"` // Unix seconds
	Issuer   string `json:"issuer,omitempty"`
	ClientID string `json:"clientId,omitempty"`
}

// SessionStatus is the lifecycle state of the client session.
type SessionStatus string

const (
	StatusUnauthenticated SessionStatus = "unauthenticated"
	StatusAuthenticated   SessionStatus = "authenticated"
	StatusExpiring        SessionStatus = "expiring"
	StatusExpired         SessionStatus = "expired"
	StatusRefreshing      SessionStatus = "refreshing"
	StatusRefreshFailed   SessionStatus = "refresh-failed"
)

// SessionState is the observable state delivered to subscribers.
type SessionState struct {
	Status  SessionStatus
	Session *Session
	Error   error
}

// SessionHealth summarizes session liveness without exposing raw token material.
type SessionHealth string

const (
	HealthUnauthenticated SessionHealth = "unauthenticated"
	HealthValid           SessionHealth = "valid"
	HealthExpiringSoon    SessionHealth = "expiring-soon"
	HealthExpired         SessionHealth = "expired"
	HealthDegraded        SessionHealth = "degraded"
)

// SessionInfo is a token-free snapshot safe for logging, telemetry, and UI inspection.
type SessionInfo struct {
	Status             SessionStatus `json:"status"`
	Health             SessionHealth `json:"health"`
	Authenticated      bool          `json:"authenticated"`
	Subject            string        `json:"subject,omitempty"`
	Issuer             string        `json:"issuer"`
	ClientID           string        `json:"clientId"`
	Scopes             []string      `json:"scopes"`
	IssuedAt           *int64        `json:"issuedAt,omitempty"`
	ExpiresAt          *int64        `json:"expiresAt,omitempty"`
	ExpiresInSeconds   *int64        `json:"expiresInSeconds,omitempty"`
	SecondsRemaining   *int64        `json:"secondsRemaining,omitempty"`
	CanRefresh         bool          `json:"canRefresh"`
	ExpiringSoon       bool          `json:"expiringSoon"`
	IsExpiringSoon     bool          `json:"isExpiringSoon"`
	IsExpired          bool          `json:"isExpired"`
	HasRefreshToken    bool          `json:"hasRefreshToken"`
	HasIDToken         bool          `json:"hasIdToken"`
	AuthTime           *int64        `json:"authTime,omitempty"`
	SessionAgeSeconds  *int64        `json:"sessionAgeSeconds,omitempty"`
}

// AuthorizationOptions customizes an OIDC authorization request.
type AuthorizationOptions struct {
	ReturnTo             string
	Prompt               []string
	LoginHint            string
	MaxAge               *int
	ACRValues            []string
	UILocales            []string
	AdditionalParameters map[string]string
}

// AuthorizationRequest holds the generated PKCE S256 authorization URL and transaction parameters.
type AuthorizationRequest struct {
	AuthorizationURL string
	State            string
	Nonce            string
	CodeVerifier     string
	CodeChallenge    string
}

// CallbackResult is returned after a successful authorization callback exchange.
type CallbackResult struct {
	Session  Session
	ReturnTo string
}

// ConfigCheck is a single check produced by ValidateConfiguration.
type ConfigCheck struct {
	Name    string
	Status  string // "pass", "warn", or "fail"
	Message string
}

// ConfigReport aggregates configuration and discovery validation checks.
type ConfigReport struct {
	OK      bool
	Checks  []ConfigCheck
	Summary string
}

// Event represents an observable auth lifecycle event.
type Event struct {
	Name    string
	Session *Session
	Method  string
	Reason  string
	Rotated bool
	Error   error
}

// DiscoveryDocument represents /.well-known/openid-configuration.
type DiscoveryDocument struct {
	Issuer                           string   `json:"issuer"`
	AuthorizationEndpoint            string   `json:"authorization_endpoint"`
	TokenEndpoint                    string   `json:"token_endpoint"`
	UserInfoEndpoint                 string   `json:"userinfo_endpoint,omitempty"`
	JWKSURI                          string   `json:"jwks_uri,omitempty"`
	RevocationEndpoint               string   `json:"revocation_endpoint,omitempty"`
	EndSessionEndpoint               string   `json:"end_session_endpoint,omitempty"`
	DeviceAuthorizationEndpoint        string   `json:"device_authorization_endpoint,omitempty"`
	PushedAuthorizationRequestEndpoint string   `json:"pushed_authorization_request_endpoint,omitempty"`
	ResponseTypesSupported           []string `json:"response_types_supported,omitempty"`
	GrantTypesSupported              []string `json:"grant_types_supported,omitempty"`
	CodeChallengeMethodsSupported    []string `json:"code_challenge_methods_supported,omitempty"`
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported,omitempty"`
}

// Config configures a public OIDC Authorization Code + PKCE Client.
type Config struct {
	Issuer                          string
	ClientID                        string
	RedirectURI                     string
	Scope                           string
	Storage                         Storage
	StorageKeyPrefix                string
	TransactionTTL                  time.Duration
	RequestTimeout                  time.Duration
	DiscoveryCacheTTL               time.Duration
	LeewaySeconds                   int64
	ExpiryWarningSeconds            int64
	ClockSkewSeconds                int64
	MaxRetries                      int
	AdditionalRedirectOrigins       []string
	AllowedSigningAlgorithms        []string
	UnknownExpiryRefreshInterval    time.Duration
	RefreshAheadSeconds             int64
	DPoP                            bool
	Debug                           bool
	Logger                          Logger
	HTTPClient                      *http.Client
}

// ServerConfig configures a confidential OIDC server client using HTTP Basic authentication.
type ServerConfig struct {
	Issuer                   string
	ClientID                 string
	ClientSecret             string
	Scope                    string
	RequestTimeout           time.Duration
	MaxRetries               int
	AllowedSigningAlgorithms []string
	DPoP                     bool
	Debug                    bool
	Logger                   Logger
	HTTPClient               *http.Client
}
