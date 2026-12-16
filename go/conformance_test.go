package aceid

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type conformanceVectors struct {
	Version string `json:"version"`
	PKCE    []struct {
		ID                string `json:"id"`
		Verifier          string `json:"verifier"`
		ExpectedChallenge string `json:"expectedChallenge"`
	} `json:"pkce_s256"`
	IssuerNormalization []struct {
		ID       string `json:"id"`
		Input    string `json:"input"`
		Valid    bool   `json:"valid"`
		Expected string `json:"expected"`
	} `json:"issuer_normalization"`
	SigningAlgorithms []struct {
		ID         string   `json:"id"`
		Advertised []string `json:"advertised"`
		Allowed    []string `json:"allowed"`
		Valid      bool     `json:"valid"`
		Expected   []string `json:"expected"`
	} `json:"signing_algorithms"`
	ReturnToValidation []struct {
		ID                string   `json:"id"`
		ReturnTo          string   `json:"returnTo"`
		RedirectURI       string   `json:"redirectUri"`
		AdditionalOrigins []string `json:"additionalOrigins"`
		Valid             bool     `json:"valid"`
		Expected          string   `json:"expected"`
	} `json:"return_to_validation"`
	CallbackURLValidation []struct {
		ID                string   `json:"id"`
		CallbackURL       string   `json:"callbackUrl"`
		RedirectURI       string   `json:"redirectUri"`
		AdditionalOrigins []string `json:"additionalOrigins"`
		Valid             bool     `json:"valid"`
	} `json:"callback_url_validation"`
	IDTokenClaims struct {
		Issuer                string `json:"issuer"`
		Audience              string `json:"audience"`
		ClockToleranceSeconds int64  `json:"clockToleranceSeconds"`
		Cases                 []struct {
			ID            string         `json:"id"`
			Claims        map[string]any `json:"claims"`
			Nonce         string         `json:"nonce"`
			NonceRequired bool           `json:"nonceRequired"`
			MaxAgeSeconds *int           `json:"maxAgeSeconds"`
			Valid         bool           `json:"valid"`
		} `json:"cases"`
	} `json:"id_token_claims"`
	RetryableHTTPStatus []struct {
		Status    int  `json:"status"`
		Retryable bool `json:"retryable"`
	} `json:"retryable_http_status"`
	ErrorCategories []struct {
		Code     string `json:"code"`
		Category string `json:"category"`
	} `json:"error_categories"`
	Redaction struct {
		SampleJWT           string   `json:"sampleJwt"`
		SensitiveKeys       []string `json:"sensitiveKeys"`
		SensitiveURL        string   `json:"sensitiveUrl"`
		ForbiddenSubstrings []string `json:"forbiddenSubstrings"`
	} `json:"redaction"`
	SessionRefreshPolicy []struct {
		ID                    string `json:"id"`
		ExpiresInMsFromNow    *int64 `json:"expiresInMsFromNow"`
		ObtainedMsAgo         int64  `json:"obtainedMsAgo"`
		LeewaySeconds         int64  `json:"leewaySeconds"`
		UnknownIntervalMs     int64  `json:"unknownIntervalMs"`
		ExpectedShouldRefresh bool   `json:"expectedShouldRefresh"`
	} `json:"session_refresh_policy"`
	RetryAfterParsing struct {
		ReferenceNowMs int64 `json:"referenceNowMs"`
		Cases          []struct {
			ID         string `json:"id"`
			Header     string `json:"header"`
			ExpectedMs *int64 `json:"expectedMs"`
		} `json:"cases"`
	} `json:"retry_after_parsing"`
	DNSRebindingValidation []struct {
		ID        string   `json:"id"`
		Hostname  string   `json:"hostname"`
		Addresses []string `json:"addresses"`
		Valid     bool     `json:"valid"`
	} `json:"dns_rebinding_validation"`
}

func loadConformanceVectors(t *testing.T) conformanceVectors {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "conformance", "oidc-vectors.json"))
	if err != nil {
		t.Fatalf("failed to load shared conformance vectors: %v", err)
	}
	var v conformanceVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("failed to parse conformance vectors: %v", err)
	}
	return v
}

func materializeConformanceClaims(raw map[string]any, nowSec int64) map[string]any {
	out := make(map[string]any, len(raw))
	for k, v := range raw {
		switch k {
		case "expOffset":
			if f, ok := v.(float64); ok {
				out["exp"] = float64(nowSec) + f
			}
		case "iatOffset":
			if f, ok := v.(float64); ok {
				out["iat"] = float64(nowSec) + f
			}
		case "nbfOffset":
			if f, ok := v.(float64); ok {
				out["nbf"] = float64(nowSec) + f
			}
		case "authTimeOffset":
			if f, ok := v.(float64); ok {
				out["auth_time"] = float64(nowSec) + f
			}
		default:
			out[k] = v
		}
	}
	return out
}

func TestSharedOIDCConformanceVectors(t *testing.T) {
	v := loadConformanceVectors(t)

	t.Run("PKCE_S256", func(t *testing.T) {
		for _, tc := range v.PKCE {
			got, err := CreateCodeChallenge(tc.Verifier)
			if err != nil {
				t.Errorf("%s: unexpected error: %v", tc.ID, err)
				continue
			}
			if got != tc.ExpectedChallenge {
				t.Errorf("%s: got %q, want %q", tc.ID, got, tc.ExpectedChallenge)
			}
		}
	})

	t.Run("IssuerNormalizationAndSSRF", func(t *testing.T) {
		for _, tc := range v.IssuerNormalization {
			got, err := NormalizeIssuer(tc.Input)
			if tc.Valid {
				if err != nil || got != tc.Expected {
					t.Errorf("%s: got (%q, %v), want (%q, nil)", tc.ID, got, err, tc.Expected)
				}
			} else if err == nil {
				t.Errorf("%s: expected error for %q, got %q", tc.ID, tc.Input, got)
			}
		}
	})

	t.Run("SigningAlgorithms", func(t *testing.T) {
		for _, tc := range v.SigningAlgorithms {
			got, err := ResolveSigningAlgorithms(tc.Advertised, tc.Allowed)
			if tc.Valid {
				if err != nil || len(got) != len(tc.Expected) {
					t.Errorf("%s: got (%v, %v), want %v", tc.ID, got, err, tc.Expected)
					continue
				}
				for i := range got {
					if got[i] != tc.Expected[i] {
						t.Errorf("%s[%d]: got %q, want %q", tc.ID, i, got[i], tc.Expected[i])
					}
				}
			} else if err == nil {
				t.Errorf("%s: expected error, got %v", tc.ID, got)
			}
		}
	})

	t.Run("ReturnToValidation", func(t *testing.T) {
		for _, tc := range v.ReturnToValidation {
			got, err := NormalizeReturnTo(tc.ReturnTo, tc.RedirectURI, tc.AdditionalOrigins)
			if tc.Valid {
				if err != nil || got != tc.Expected {
					t.Errorf("%s: got (%q, %v), want (%q, nil)", tc.ID, got, err, tc.Expected)
				}
			} else if err == nil {
				t.Errorf("%s: expected error for %q, got %q", tc.ID, tc.ReturnTo, got)
			}
		}
	})

	t.Run("CallbackURLValidation", func(t *testing.T) {
		for _, tc := range v.CallbackURLValidation {
			err := AssertCallbackURL(tc.CallbackURL, tc.RedirectURI, tc.AdditionalOrigins)
			if tc.Valid && err != nil {
				t.Errorf("%s: unexpected error: %v", tc.ID, err)
			}
			if !tc.Valid && err == nil {
				t.Errorf("%s: expected error for %q", tc.ID, tc.CallbackURL)
			}
		}
	})

	t.Run("IDTokenClaims", func(t *testing.T) {
		spec := v.IDTokenClaims
		nowSec := time.Now().Unix()
		for _, tc := range spec.Cases {
			claims := materializeConformanceClaims(tc.Claims, nowSec)
			err := ValidateVerifiedIDTokenClaims(claims, VerifyIDTokenOptions{
				Issuer:                spec.Issuer,
				Audience:              spec.Audience,
				Nonce:                 tc.Nonce,
				NonceRequired:         tc.NonceRequired,
				ClockToleranceSeconds: spec.ClockToleranceSeconds,
				MaxAgeSeconds:         tc.MaxAgeSeconds,
			}, nowSec)
			if tc.Valid && err != nil {
				t.Errorf("%s: unexpected error: %v", tc.ID, err)
			}
			if !tc.Valid && err == nil {
				t.Errorf("%s: expected error", tc.ID)
			}
		}
	})

	t.Run("RetryableHTTPStatus", func(t *testing.T) {
		for _, tc := range v.RetryableHTTPStatus {
			if got := IsRetryableStatus(tc.Status); got != tc.Retryable {
				t.Errorf("HTTP %d: got %v, want %v", tc.Status, got, tc.Retryable)
			}
		}
	})

	t.Run("CanonicalErrorCategoriesAndSecretSafety", func(t *testing.T) {
		for _, tc := range v.ErrorCategories {
			err := NewError(ErrorCode(tc.Code), "failed with "+v.Redaction.SampleJWT)
			if string(ErrorCategoryOf(err)) != tc.Category {
				t.Errorf("%s: got category %q, want %q", tc.Code, ErrorCategoryOf(err), tc.Category)
			}
			if strings.Contains(err.Message, v.Redaction.SampleJWT) {
				t.Errorf("%s: error message leaked raw JWT", tc.Code)
			}
		}
	})

	t.Run("Redaction", func(t *testing.T) {
		sample := map[string]any{
			"safe":     "visible",
			"embedded": "token=" + v.Redaction.SampleJWT,
		}
		for _, k := range v.Redaction.SensitiveKeys {
			sample[k] = "super-secret-value"
		}
		red := Redact(sample).(map[string]any)
		if red["safe"] != "visible" {
			t.Fatalf("safe field altered: %v", red["safe"])
		}
		if strings.Contains(red["embedded"].(string), v.Redaction.SampleJWT) {
			t.Fatalf("embedded JWT leaked: %v", red["embedded"])
		}
		for _, k := range v.Redaction.SensitiveKeys {
			if red[k] != "[redacted]" {
				t.Errorf("sensitive key %q not redacted: %v", k, red[k])
			}
		}
		if Redact(v.Redaction.SampleJWT) != "[redacted-token]" {
			t.Errorf("standalone JWT not redacted to [redacted-token]: %v", Redact(v.Redaction.SampleJWT))
		}
		safeURL := RedactURL(v.Redaction.SensitiveURL)
		for _, forbidden := range v.Redaction.ForbiddenSubstrings {
			if strings.Contains(safeURL, forbidden) {
				t.Errorf("RedactURL leaked %q in %q", forbidden, safeURL)
			}
		}
	})

	t.Run("SessionRefreshPolicy", func(t *testing.T) {
		nowMs := int64(1_750_000_000_000)
		for _, tc := range v.SessionRefreshPolicy {
			var expPtr *int64
			if tc.ExpiresInMsFromNow != nil {
				e := nowMs + *tc.ExpiresInMsFromNow
				expPtr = &e
			}
			tok := Tokens{
				AccessToken: "tok",
				TokenType:   "Bearer",
				ObtainedAt:  nowMs - tc.ObtainedMsAgo,
				ExpiresAt:   expPtr,
			}
			got := ShouldRefreshToken(tok, tc.LeewaySeconds, time.Duration(tc.UnknownIntervalMs)*time.Millisecond, nowMs)
			if got != tc.ExpectedShouldRefresh {
				t.Errorf("%s: got %v, want %v", tc.ID, got, tc.ExpectedShouldRefresh)
			}
		}
	})

	t.Run("RetryAfterParsing", func(t *testing.T) {
		refNow := time.UnixMilli(v.RetryAfterParsing.ReferenceNowMs).UTC()
		for _, tc := range v.RetryAfterParsing.Cases {
			got, ok := parseRetryAfterMs(tc.Header, refNow)
			if tc.ExpectedMs == nil {
				if ok {
					t.Errorf("%s: expected nil, got %d", tc.ID, got)
				}
			} else if !ok || got != *tc.ExpectedMs {
				t.Errorf("%s: got (%d, %v), want (%d, true)", tc.ID, got, ok, *tc.ExpectedMs)
			}
		}
	})

	t.Run("DNSRebindingValidation", func(t *testing.T) {
		for _, tc := range v.DNSRebindingValidation {
			ips := make([]net.IP, 0, len(tc.Addresses))
			for _, a := range tc.Addresses {
				ip := net.ParseIP(a)
				if ip == nil {
					t.Fatalf("%s: invalid test IP %q", tc.ID, a)
				}
				ips = append(ips, ip)
			}
			err := validateResolvedIPs(tc.Hostname, ips)
			if tc.Valid && err != nil {
				t.Errorf("%s: unexpected error: %v", tc.ID, err)
			}
			if !tc.Valid && err == nil {
				t.Errorf("%s: expected error for %s -> %v", tc.ID, tc.Hostname, tc.Addresses)
			}
		}
	})
}
