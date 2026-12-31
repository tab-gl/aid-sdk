package aceid

import (
	"math"
	"strings"
)

// DeviceFlowErrorCode is an OAuth device-flow error code returned by the
// token endpoint (RFC 8628 §3.5). authorization_pending and slow_down are
// not failures; the poller handles them as state transitions.
type DeviceFlowErrorCode string

const (
	DeviceAuthorizationPending DeviceFlowErrorCode = "authorization_pending"
	DeviceSlowDown             DeviceFlowErrorCode = "slow_down"
	DeviceAccessDenied         DeviceFlowErrorCode = "access_denied"
	DeviceExpiredToken         DeviceFlowErrorCode = "expired_token"
)

// DeviceFlowErrorCodes lists every stable device-flow error code, shared by
// every Ace ID SDK.
var DeviceFlowErrorCodes = []DeviceFlowErrorCode{
	DeviceAuthorizationPending,
	DeviceSlowDown,
	DeviceAccessDenied,
	DeviceExpiredToken,
}

// DevicePollStatus is the first-class waiting state of a device poll. It is
// a value, not a bare boolean, so an app can say "waiting for you to approve
// on your phone" without treating a pending poll as an error. Pending
// covers both browser approval and GitHub-style mobile verification (the
// signed-in Ace ID app confirms with a number match) — on the wire both are
// authorization_pending, so the SDK sees one state.
type DevicePollStatus string

const (
	DevicePollPending         DevicePollStatus = "Pending"
	DevicePollSlowDown        DevicePollStatus = "SlowDown"
	DevicePollApprovedOnPhone DevicePollStatus = "ApprovedOnPhone"
)

// DeviceAuthorization is the normalized RFC 8628 §3.2 device authorization
// response. DeviceCode is a secret: it is sent only to the token endpoint
// and must never be logged. FormattedUserCode is the human-facing grouping
// (ABCD-1234) the provider's page shows; UserCode is the raw value.
// ExpiresAt is Unix milliseconds derived from the reported expires_in so
// apps can render a countdown without clock math of their own.
type DeviceAuthorization struct {
	DeviceCode               string
	UserCode                 string
	FormattedUserCode        string
	VerificationURI          string
	VerificationURIComplete  string
	ExpiresInSeconds         float64
	ExpiresAt                int64 // Unix milliseconds
	IntervalSeconds          float64
}

// DevicePollUpdate is one polling state transition delivered to the poll
// observer. SlowDown means the provider asked for a longer interval; the
// SDK has already added five seconds.
type DevicePollUpdate struct {
	Status          DevicePollStatus
	IntervalSeconds float64
	ExpiresAt       int64 // Unix milliseconds
}

// DevicePollOptions customizes a device token poll.
type DevicePollOptions struct {
	// OnPoll, when set, is called on every poll transition (Pending,
	// SlowDown, ApprovedOnPhone). A panicking observer is isolated.
	OnPoll func(DevicePollUpdate)
	// IntervalSeconds overrides the provider-advertised interval. Zero
	// uses the interval from the device authorization response.
	IntervalSeconds float64
}

// FormatUserCode groups a user code the way the provider's page shows it
// (ABCD-1234). The raw code is uppercased, stripped of existing separators,
// and chunked in groups of four. A short code is returned as-is rather than
// padded, because padding would change what the person must type.
func FormatUserCode(userCode string) string {
	var b strings.Builder
	for _, r := range userCode {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r - 'a' + 'A')
		case (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
		}
	}
	cleaned := b.String()
	if cleaned == "" {
		return userCode
	}
	var out strings.Builder
	for i := 0; i < len(cleaned); i += 4 {
		if i > 0 {
			out.WriteByte('-')
		}
		end := i + 4
		if end > len(cleaned) {
			end = len(cleaned)
		}
		out.WriteString(cleaned[i:end])
	}
	return out.String()
}

func payloadString(payload map[string]any, key string) (string, bool) {
	v, ok := payload[key].(string)
	return v, ok && v != ""
}

func payloadSeconds(payload map[string]any, key string) (float64, bool) {
	switch v := payload[key].(type) {
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return 0, false
		}
		return v, true
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	}
	return 0, false
}

// ParseDeviceAuthorization parses and validates a device authorization
// response (RFC 8628 §3.2). Every required field is checked before a code
// is shown to the person: a malformed response must fail here rather than
// produce a code that cannot be redeemed.
func ParseDeviceAuthorization(payload map[string]any, nowMs int64) (DeviceAuthorization, error) {
	deviceCode, ok := payloadString(payload, "device_code")
	if !ok {
		return DeviceAuthorization{}, NewError(ErrCodeToken, "Device authorization response is missing \"device_code\"")
	}
	userCode, ok := payloadString(payload, "user_code")
	if !ok {
		return DeviceAuthorization{}, NewError(ErrCodeToken, "Device authorization response is missing \"user_code\"")
	}
	verificationURI, ok := payloadString(payload, "verification_uri")
	if !ok {
		return DeviceAuthorization{}, NewError(ErrCodeToken, "Device authorization response is missing \"verification_uri\"")
	}
	verificationURIComplete, ok := payloadString(payload, "verification_uri_complete")
	if !ok {
		return DeviceAuthorization{}, NewError(ErrCodeToken, "Device authorization response is missing \"verification_uri_complete\"")
	}
	expiresIn, ok := payloadSeconds(payload, "expires_in")
	if !ok || expiresIn <= 0 {
		return DeviceAuthorization{}, NewError(ErrCodeToken, "Device authorization response has an invalid \"expires_in\"")
	}
	intervalSeconds := 5.0
	if interval, ok := payloadSeconds(payload, "interval"); ok && interval > 0 {
		intervalSeconds = interval
	}
	return DeviceAuthorization{
		DeviceCode:              deviceCode,
		UserCode:                userCode,
		FormattedUserCode:       FormatUserCode(userCode),
		VerificationURI:         verificationURI,
		VerificationURIComplete: verificationURIComplete,
		ExpiresInSeconds:        expiresIn,
		ExpiresAt:               nowMs + int64(expiresIn*1000),
		IntervalSeconds:         intervalSeconds,
	}, nil
}

// DeviceErrorFromPayload interprets a token-endpoint error body during a
// device poll. It returns the device error code and true, or "" and false
// when the body is not a device-flow error the poller understands (the
// caller then treats it as a generic token error).
func DeviceErrorFromPayload(payload map[string]any) (DeviceFlowErrorCode, bool) {
	code, _ := payload["error"].(string)
	for _, known := range DeviceFlowErrorCodes {
		if code == string(known) {
			return known, true
		}
	}
	return "", false
}
