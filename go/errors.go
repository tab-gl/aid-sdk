package aceid

import (
	"errors"
	"fmt"
)

// ErrorCode is a stable machine-readable Ace ID error identifier.
type ErrorCode string

const (
	ErrCodeConfiguration  ErrorCode = "CONFIGURATION_ERROR"
	ErrCodeDiscovery      ErrorCode = "DISCOVERY_ERROR"
	ErrCodeCallback       ErrorCode = "CALLBACK_ERROR"
	ErrCodeToken          ErrorCode = "TOKEN_ERROR"
	ErrCodeAuthentication ErrorCode = "AUTHENTICATION_ERROR"
	ErrCodeStorage        ErrorCode = "STORAGE_ERROR"
	ErrCodeNetwork        ErrorCode = "NETWORK_ERROR"
	ErrCodeSession        ErrorCode = "SESSION_ERROR"
	ErrCodeProfile        ErrorCode = "PROFILE_ERROR"
)

// ErrorCategory groups related error codes for recovery routing and telemetry.
type ErrorCategory string

const (
	CategoryConfiguration  ErrorCategory = "configuration"
	CategoryDiscovery      ErrorCategory = "discovery"
	CategoryCallback       ErrorCategory = "callback"
	CategoryToken          ErrorCategory = "token"
	CategoryAuthentication ErrorCategory = "authentication"
	CategorySession        ErrorCategory = "session"
	CategoryProfile        ErrorCategory = "profile"
	CategoryNetwork        ErrorCategory = "network"
	CategoryStorage        ErrorCategory = "storage"
)

var errorCategoryMap = map[ErrorCode]ErrorCategory{
	ErrCodeConfiguration:  CategoryConfiguration,
	ErrCodeDiscovery:      CategoryDiscovery,
	ErrCodeCallback:       CategoryCallback,
	ErrCodeToken:          CategoryToken,
	ErrCodeAuthentication: CategoryAuthentication,
	ErrCodeSession:        CategorySession,
	ErrCodeProfile:        CategoryProfile,
	ErrCodeNetwork:        CategoryNetwork,
	ErrCodeStorage:        CategoryStorage,
}

var errorRecoveryMap = map[ErrorCode]string{
	ErrCodeConfiguration:  "Check the Ace ID client configuration (issuer, clientID, redirectURI) and run ValidateConfiguration.",
	ErrCodeDiscovery:      "Verify the issuer URL is reachable and serves /.well-known/openid-configuration, then retry.",
	ErrCodeCallback:       "Restart the sign-in flow; the callback may have expired, been replayed, or failed state validation.",
	ErrCodeToken:          "Retry token refresh if retryable; otherwise prompt the user to sign in again.",
	ErrCodeAuthentication: "Prompt the user to sign in again to establish a fresh session.",
	ErrCodeStorage:        "Ensure the configured Storage implementation is writable or fall back to MemoryStorage.",
	ErrCodeNetwork:        "Check network connectivity and retry with exponential backoff.",
	ErrCodeSession:        "Clear local session state and start a new sign-in flow.",
	ErrCodeProfile:        "Retry fetching the UserInfo profile or read cached claims from the current session.",
}

// Error is the structured error returned by all Ace ID SDK operations.
type Error struct {
	Code       ErrorCode
	Category   ErrorCategory
	Message    string
	Recovery   string
	OAuthError string
	Retryable  bool
	Cause      error
}

// NewError constructs a typed Ace ID error with default category and recovery hints.
func NewError(code ErrorCode, message string, opts ...ErrorOption) *Error {
	category := errorCategoryMap[code]
	if category == "" {
		category = CategoryAuthentication
	}
	recovery := errorRecoveryMap[code]
	if recovery == "" {
		recovery = "Inspect the error details and retry or re-authenticate."
	}
	e := &Error{
		Code:     code,
		Category: category,
		Message:  sanitizeMessage(message),
		Recovery: recovery,
	}
	for _, opt := range opts {
		opt(e)
	}
	return e
}

// ErrorOption configures optional fields on Error.
type ErrorOption func(*Error)

// WithCause attaches an underlying cause error.
func WithCause(cause error) ErrorOption {
	return func(e *Error) { e.Cause = cause }
}

// WithRetryable marks whether the operation may safely be retried.
func WithRetryable(retryable bool) ErrorOption {
	return func(e *Error) { e.Retryable = retryable }
}

// WithOAuthError attaches an OAuth 2.0 error code such as "invalid_grant".
func WithOAuthError(oauthErr string) ErrorOption {
	return func(e *Error) { e.OAuthError = oauthErr }
}

// Error implements the standard error interface.
func (e *Error) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Message, e.Cause)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Unwrap supports errors.Is and errors.As unwrapping.
func (e *Error) Unwrap() error {
	return e.Cause
}

// IsError reports whether err is (or wraps) an *aceid.Error.
func IsError(err error) bool {
	var target *Error
	return errors.As(err, &target)
}

// ErrorCodeOf returns the ErrorCode if err is an *aceid.Error, else empty string.
func ErrorCodeOf(err error) ErrorCode {
	var target *Error
	if errors.As(err, &target) {
		return target.Code
	}
	return ""
}

// ErrorCategoryOf returns the ErrorCategory if err is an *aceid.Error.
func ErrorCategoryOf(err error) ErrorCategory {
	var target *Error
	if errors.As(err, &target) {
		return target.Category
	}
	return ""
}

// ErrorRecoveryOf returns the recovery guidance for an *aceid.Error.
func ErrorRecoveryOf(err error) string {
	var target *Error
	if errors.As(err, &target) {
		return target.Recovery
	}
	return ""
}

// IsRetryableError reports whether err is a retryable *aceid.Error.
func IsRetryableError(err error) bool {
	var target *Error
	if errors.As(err, &target) {
		return target.Retryable
	}
	return false
}
