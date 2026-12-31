package aceid

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type deviceFlowVectors struct {
	RequestParse []struct {
		ID      string         `json:"id"`
		Payload       map[string]any `json:"payload"`
		ExpectedValid *bool          `json:"expectedValid"`
		Error         string         `json:"error"`
	} `json:"request_parse"`
	UserCodeFormatting []struct {
		ID       string `json:"id"`
		Input    string `json:"input"`
		Expected string `json:"expected"`
	} `json:"user_code_formatting"`
	PollSequence []struct {
		ID    string `json:"id"`
		Steps []struct {
			HTTPStatus    int            `json:"httpStatus"`
			Body          map[string]any `json:"body"`
			ExpectedState string         `json:"expectedState"`
			DelaySeconds  float64        `json:"delaySeconds"`
		} `json:"steps"`
	} `json:"poll_sequence"`
	TerminalErrors []struct {
		ID        string `json:"id"`
		Error     string `json:"error"`
		HTTPStatus int    `json:"httpStatus"`
		Retryable bool   `json:"retryable"`
	} `json:"terminal_errors"`
	Audience []struct {
		ID           string `json:"id"`
		Aud          string `json:"aud"`
		ClientID     string `json:"clientId"`
		ExpectedValid bool  `json:"expectedValid"`
	} `json:"id_token_audience"`
	DPoPShape struct {
		Typ                   string   `json:"typ"`
		Alg                   string   `json:"alg"`
		Htm                   string   `json:"htm"`
		Htu                   string   `json:"htu"`
		HeaderFields          []string `json:"headerFields"`
		JwkFields             []string `json:"jwkFields"`
		JwkCrv                string   `json:"jwkCrv"`
		PayloadFields         []string `json:"payloadFields"`
		ForbiddenHeaderFields []string `json:"forbiddenHeaderFields"`
	} `json:"dpop_proof_shape"`
}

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
	DeviceFlow deviceFlowVectors `json:"device_flow"`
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

	t.Run("DeviceFlow", func(t *testing.T) {
		df := v.DeviceFlow
		if len(df.RequestParse) == 0 {
			t.Fatal("device_flow vectors missing")
		}
		nowMs := int64(1_750_000_000_000)
		for _, tc := range df.RequestParse {
			valid := tc.ExpectedValid == nil || *tc.ExpectedValid
			auth, err := ParseDeviceAuthorization(tc.Payload, nowMs)
			if valid {
				if err != nil {
					t.Errorf("%s: unexpected error: %v", tc.ID, err)
					continue
				}
				if got, _ := tc.Payload["device_code"].(string); got != auth.DeviceCode {
					t.Errorf("%s: deviceCode mismatch", tc.ID)
				}
				if got, _ := tc.Payload["user_code"].(string); got != auth.UserCode {
					t.Errorf("%s: userCode mismatch", tc.ID)
				}
				if auth.ExpiresAt != nowMs+int64(auth.ExpiresInSeconds*1000) {
					t.Errorf("%s: expiresAt mismatch", tc.ID)
				}
			} else if err == nil {
				t.Errorf("%s: expected error, parsed ok: %+v", tc.ID, auth)
			}
		}
		for _, tc := range df.UserCodeFormatting {
			if got := FormatUserCode(tc.Input); got != tc.Expected {
				t.Errorf("%s: FormatUserCode(%q) = %q, want %q", tc.ID, tc.Input, got, tc.Expected)
			}
		}
		for _, seq := range df.PollSequence {
			interval := 5.0
			for _, step := range seq.Steps {
				if step.ExpectedState == "SlowDown" {
					interval += 5
					if step.DelaySeconds != 0 && interval != step.DelaySeconds {
						t.Errorf("%s slow_down: interval %v want %v", seq.ID, interval, step.DelaySeconds)
					}
				}
				errStr, _ := step.Body["error"].(string)
				switch step.ExpectedState {
				case "Pending":
					if errStr != "authorization_pending" {
						t.Errorf("%s: Pending step error=%q", seq.ID, errStr)
					}
				case "SlowDown":
					if errStr != "slow_down" {
						t.Errorf("%s: SlowDown step error=%q", seq.ID, errStr)
					}
				case "ApprovedOnPhone":
					if _, nErr := NormalizeTokenResponse(step.Body, "", nowMs); nErr != nil {
						t.Errorf("%s: approved step normalize: %v", seq.ID, nErr)
					}
				}
			}
		}
		for _, tc := range df.TerminalErrors {
			err := NewError(ErrCodeToken, "device flow failed", WithOAuthError(tc.Error))
			if err.OAuthError != tc.Error || string(err.Category) != "token" {
				t.Errorf("%s: got (oauth=%s, category=%s)", tc.ID, err.OAuthError, err.Category)
			}
			if err.Retryable != tc.Retryable {
				t.Errorf("%s: retryable=%v want %v", tc.ID, err.Retryable, tc.Retryable)
			}
		}
		shape := df.DPoPShape
		kp, err := CreateDPoPKeyPair()
		if err != nil {
			t.Fatalf("CreateDPoPKeyPair: %v", err)
		}
		proof, err := kp.CreateDPoPProof(shape.Htm, shape.Htu, "", time.UnixMilli(nowMs))
		if err != nil {
			t.Fatalf("CreateDPoPProof: %v", err)
		}
		parts := strings.Split(proof, ".")
		if len(parts) != 3 {
			t.Fatalf("proof has %d segments", len(parts))
		}
		decode := func(seg string) map[string]any {
			raw, dErr := base64.RawURLEncoding.DecodeString(seg)
			if dErr != nil {
				t.Fatalf("decode segment: %v", dErr)
			}
			var m map[string]any
			if jErr := json.Unmarshal(raw, &m); jErr != nil {
				t.Fatalf("unmarshal segment: %v", jErr)
			}
			return m
		}
		header := decode(parts[0])
		if header["typ"] != shape.Typ || header["alg"] != shape.Alg {
			t.Errorf("header typ/alg mismatch: %v", header)
		}
		for _, forbidden := range shape.ForbiddenHeaderFields {
			if _, present := header[forbidden]; present {
				t.Errorf("header must not contain %q", forbidden)
			}
		}
		jwk, _ := header["jwk"].(map[string]any)
		if jwk["crv"] != shape.JwkCrv {
			t.Errorf("jwk crv mismatch: %v", jwk)
		}
		for _, field := range shape.JwkFields {
			if _, present := jwk[field]; !present {
				t.Errorf("jwk missing field %q", field)
			}
		}
		if _, hasD := jwk["d"]; hasD {
			t.Errorf("jwk must not contain private key material")
		}
		claims := decode(parts[1])
		for _, field := range shape.PayloadFields {
			if _, present := claims[field]; !present {
				t.Errorf("proof payload missing field %q", field)
			}
		}
		if claims["htm"] != shape.Htm || claims["htu"] != shape.Htu {
			t.Errorf("htm/htu mismatch: %v", claims)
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
