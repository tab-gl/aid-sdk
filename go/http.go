package aceid

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var deltaSecondsRe = regexp.MustCompile(`^\d+(?:\.\d+)?$`)

var defaultHardenedHTTPClient = newHardenedHTTPClient()

// newHardenedHTTPClient builds an http.Client that disables HTTP redirects and
// validates resolved DNS IPs right at dial time to defeat DNS-rebinding SSRF.
func newHardenedHTTPClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	base, _ := http.DefaultTransport.(*http.Transport)
	var transport *http.Transport
	if base != nil {
		transport = base.Clone()
	} else {
		transport = &http.Transport{}
	}
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if ip := net.ParseIP(strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")); ip != nil {
			if err := validateResolvedIPs(host, []net.IP{ip}); err != nil {
				return nil, err
			}
			return dialer.DialContext(ctx, network, addr)
		}
		resolved, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(resolved) == 0 {
			return nil, NewError(ErrCodeNetwork, fmt.Sprintf("Failed to resolve host %q", host))
		}
		ips := make([]net.IP, 0, len(resolved))
		for _, r := range resolved {
			ips = append(ips, r.IP)
		}
		if err := validateResolvedIPs(host, ips); err != nil {
			return nil, err
		}
		// Pin the validated IP so a second DNS lookup cannot rebind between check and connect.
		return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
	}
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

const (
	// DefaultRequestTimeout is the default HTTP timeout for SDK requests.
	DefaultRequestTimeout = 10 * time.Second
	// DefaultMaxResponseBytes bounds discovery, JWKS, and UserInfo payloads.
	DefaultMaxResponseBytes = 256 * 1024
	// MaxTokenResponseBytes bounds OAuth token endpoint payloads.
	MaxTokenResponseBytes = 128 * 1024
)

// RetryPolicy controls exponential backoff retries for transient HTTP errors.
type RetryPolicy struct {
	MaxRetries int
	BaseDelay  time.Duration
	MaxDelay   time.Duration
}

// IsRetryableStatus reports whether an HTTP status code represents a transient failure.
func IsRetryableStatus(status int) bool {
	return status == 408 || status == 425 || status == 429 ||
		(status >= 500 && status <= 599 && status != 501 && status != 505)
}

type httpResponse struct {
	Status  int
	Headers http.Header
	Body    []byte
}

func parseRetryAfterMs(raw string, now time.Time) (int64, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, false
	}
	if deltaSecondsRe.MatchString(trimmed) {
		secs, err := strconv.ParseFloat(trimmed, 64)
		if err == nil && !math.IsNaN(secs) && !math.IsInf(secs, 0) && secs >= 0 {
			return int64(math.Round(secs * 1000.0)), true
		}
		return 0, false
	}
	if t, err := http.ParseTime(trimmed); err == nil {
		delta := t.Sub(now).Milliseconds()
		if delta < 0 {
			return 0, true
		}
		return delta, true
	}
	return 0, false
}

func computeBackoff(attempt int, retryAfter string, policy RetryPolicy) time.Duration {
	if ms, ok := parseRetryAfterMs(retryAfter, time.Now()); ok {
		d := time.Duration(ms) * time.Millisecond
		if d > policy.MaxDelay {
			return policy.MaxDelay
		}
		return d
	}
	d := policy.BaseDelay * time.Duration(1<<attempt)
	if d > policy.MaxDelay {
		d = policy.MaxDelay
	}
	// Apply 50%-100% jitter to avoid synchronized retry thundering herds.
	var b [1]byte
	if _, err := rand.Read(b[:]); err == nil {
		factor := 0.5 + (float64(b[0]) / 510.0)
		d = time.Duration(float64(d) * factor)
	}
	return d
}

func doRequestWithRetry(
	ctx context.Context,
	client *http.Client,
	method, targetURL string,
	headers map[string]string,
	body []byte,
	timeout time.Duration,
	maxBytes int64,
	policy RetryPolicy,
) (*httpResponse, error) {
	if client == nil {
		client = defaultHardenedHTTPClient
	} else if client.CheckRedirect == nil {
		cloned := *client
		cloned.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		}
		client = &cloned
	}
	if timeout <= 0 {
		timeout = DefaultRequestTimeout
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxResponseBytes
	}
	if policy.BaseDelay <= 0 {
		policy.BaseDelay = 250 * time.Millisecond
	}
	if policy.MaxDelay <= 0 {
		policy.MaxDelay = 3 * time.Second
	}
	if policy.MaxRetries < 0 {
		policy.MaxRetries = 0
	}

	var lastErr error
	for attempt := 0; attempt <= policy.MaxRetries; attempt++ {
		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		var bodyReader io.Reader
		if body != nil {
			bodyReader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(reqCtx, method, targetURL, bodyReader)
		if err != nil {
			cancel()
			return nil, NewError(ErrCodeNetwork, "Failed to construct HTTP request", WithCause(err))
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}

		resp, err := client.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			if attempt < policy.MaxRetries && ctx.Err() == nil {
				timer := time.NewTimer(computeBackoff(attempt, "", policy))
				select {
				case <-ctx.Done():
					timer.Stop()
					return nil, NewError(ErrCodeNetwork, "Request cancelled", WithCause(ctx.Err()))
				case <-timer.C:
				}
				continue
			}
			return nil, NewError(ErrCodeNetwork, "HTTP request failed", WithCause(err), WithRetryable(true))
		}

		if resp.StatusCode >= 300 && resp.StatusCode <= 399 {
			_ = resp.Body.Close()
			cancel()
			return nil, NewError(
				ErrCodeNetwork,
				fmt.Sprintf("Unexpected HTTP redirect (%d) from OIDC endpoint; redirects are disabled for SSRF protection", resp.StatusCode),
			)
		}

		if resp.ContentLength > maxBytes {
			_ = resp.Body.Close()
			cancel()
			return nil, NewError(ErrCodeNetwork, fmt.Sprintf("Response exceeded maximum allowed size of %d bytes", maxBytes))
		}

		limited := io.LimitReader(resp.Body, maxBytes+1)
		data, readErr := io.ReadAll(limited)
		_ = resp.Body.Close()
		cancel()

		if readErr != nil {
			return nil, NewError(ErrCodeNetwork, "Failed to read HTTP response body", WithCause(readErr), WithRetryable(true))
		}
		if int64(len(data)) > maxBytes {
			return nil, NewError(ErrCodeNetwork, fmt.Sprintf("Response exceeded maximum allowed size of %d bytes", maxBytes))
		}

		if IsRetryableStatus(resp.StatusCode) && attempt < policy.MaxRetries {
			timer := time.NewTimer(computeBackoff(attempt, resp.Header.Get("Retry-After"), policy))
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, NewError(ErrCodeNetwork, "Request cancelled", WithCause(ctx.Err()))
			case <-timer.C:
			}
			continue
		}

		return &httpResponse{
			Status:  resp.StatusCode,
			Headers: resp.Header.Clone(),
			Body:    data,
		}, nil
	}

	return nil, NewError(ErrCodeNetwork, "HTTP request failed", WithCause(lastErr), WithRetryable(true))
}
