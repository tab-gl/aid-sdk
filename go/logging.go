package aceid

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var (
	sensitiveKeyRe        = regexp.MustCompile(`(?i)(token|secret|password|verifier|authorization|cookie|credential|code|nonce|state|session|jwt)`)
	jwtLikeRe             = regexp.MustCompile(`^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*$`)
	embeddedJWTRe         = regexp.MustCompile(`\b[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)
	bearerOrBasicRe       = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	sensitiveQueryParamRe = regexp.MustCompile(`(?i)([?&](?:code|state|nonce|id_token|access_token|refresh_token|client_secret|code_verifier|token|assertion)=)[^&\s#]+`)
)

// sanitizeMessage scrubs JWTs, Bearer/Basic credentials, and sensitive query parameters from free-form text.
func sanitizeMessage(s string) string {
	if jwtLikeRe.MatchString(s) {
		return "[redacted-token]"
	}
	cleaned := embeddedJWTRe.ReplaceAllString(s, "[redacted-token]")
	cleaned = bearerOrBasicRe.ReplaceAllString(cleaned, "$1 [redacted]")
	cleaned = sensitiveQueryParamRe.ReplaceAllString(cleaned, "${1}[redacted]")
	return cleaned
}

// Redact recursively scrubs tokens, secrets, JWTs, and sensitive fields from structured data.
func Redact(value any) any {
	return redactDepth(value, 0)
}

func redactDepth(value any, depth int) any {
	if value == nil || depth > 8 {
		if depth > 8 {
			return "[truncated]"
		}
		return nil
	}
	switch v := value.(type) {
	case string:
		return sanitizeMessage(v)
	case *url.URL:
		return RedactURL(v.String())
	case error:
		if ae, ok := v.(*Error); ok {
			return map[string]any{
				"code":      string(ae.Code),
				"category":  string(ae.Category),
				"message":   sanitizeMessage(ae.Message),
				"retryable": ae.Retryable,
			}
		}
		return map[string]any{"message": sanitizeMessage(v.Error())}
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, val := range v {
			if sensitiveKeyRe.MatchString(k) {
				out[k] = "[redacted]"
			} else {
				out[k] = redactDepth(val, depth+1)
			}
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = redactDepth(item, depth+1)
		}
		return out
	default:
		return value
	}
}

// RedactURL strips query strings, fragments, and credentials from a URL for safe logging.
func RedactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "[redacted-url]"
	}
	return fmt.Sprintf("%s://%s%s", strings.ToLower(u.Scheme), u.Host, u.Path)
}

type sdkLogger struct {
	debug  bool
	logger Logger
}

func newSDKLogger(debug bool, logger Logger) *sdkLogger {
	return &sdkLogger{debug: debug, logger: logger}
}

func (l *sdkLogger) emit(level, event, message string, ctx map[string]any) {
	if !l.debug && l.logger == nil {
		return
	}
	if level == "debug" && !l.debug {
		return
	}
	var safeCtx map[string]any
	if ctx != nil {
		if m, ok := Redact(ctx).(map[string]any); ok {
			safeCtx = m
		}
	}
	entry := LogEntry{
		Level:     level,
		Event:     event,
		Message:   message,
		Timestamp: time.Now().UTC(),
		Context:   safeCtx,
	}
	if l.logger != nil {
		defer func() { _ = recover() }()
		l.logger.Log(entry)
	}
}

func (l *sdkLogger) debugf(event, msg string, ctx map[string]any) { l.emit("debug", event, msg, ctx) }
func (l *sdkLogger) infof(event, msg string, ctx map[string]any)  { l.emit("info", event, msg, ctx) }
func (l *sdkLogger) warnf(event, msg string, ctx map[string]any)  { l.emit("warn", event, msg, ctx) }
