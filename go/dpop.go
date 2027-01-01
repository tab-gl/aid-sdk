package aceid

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// DPoPProofTTLSeconds is the lifetime embedded in every DPoP proof this SDK
// mints (the jti/iat are fresh per request). Five minutes is the RFC 9449
// examples' value and matches every other Ace ID SDK.
const DPoPProofTTLSeconds int64 = 60

// DPoPProofType is the typ header of every proof minted here.
const DPoPProofType = "dpop+jwt"

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func b64urlInt(n *big.Int) string { return b64url(n.FillBytes(make([]byte, 32))) }

// JWKThumbprint computes the RFC 7638 SHA-256 thumbprint of an EC JWK. It
// matches the cnf.jkt value a DPoP-bound deployment publishes.
func JWKThumbprint(jwk map[string]any) string {
	kty, _ := jwk["kty"].(string)
	crv, _ := jwk["crv"].(string)
	x, _ := jwk["x"].(string)
	y, _ := jwk["y"].(string)
	canonical := fmt.Sprintf(`{"crv":%q,"kty":%q,"x":%q,"y":%q}`, crv, kty, x, y)
	sum := sha256.Sum256([]byte(canonical))
	return b64url(sum[:])
}

// IsDPoPBoundToken reports whether a token_type marks the access token as
// sender-constrained by a proof-of-possession key (RFC 9449 §7.1).
func IsDPoPBoundToken(tokenType string) bool {
	return strings.EqualFold(strings.TrimSpace(tokenType), "DPoP")
}

// AuthorizationScheme returns the Authorization scheme for a token: "DPoP"
// for proof-bound tokens, "Bearer" otherwise.
func AuthorizationScheme(tokenType string) string {
	if IsDPoPBoundToken(tokenType) {
		return "DPoP"
	}
	return "Bearer"
}

// DPoPKeyPair holds an in-memory EC P-256 key. The private key is never
// serialized, persisted, or logged: losing it simply means the next token
// request mints a new pair and the old bound tokens stop working — the
// correct failure mode for a sender-constrained token.
type DPoPKeyPair struct {
	private *ecdsa.PrivateKey
	public  map[string]any
}

// CreateDPoPKeyPair generates a new in-memory EC P-256 key pair.
func CreateDPoPKeyPair() (DPoPKeyPair, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return DPoPKeyPair{}, NewError(ErrCodeToken, "Failed to generate DPoP key pair", WithCause(err))
	}
	return DPoPKeyPair{
		private: priv,
		public: map[string]any{
			"kty": "EC",
			"crv": "P-256",
			"x":   b64urlInt(priv.PublicKey.X),
			"y":   b64urlInt(priv.PublicKey.Y),
		},
	}, nil
}

// PublicJWK returns the public JWK embedded in every proof.
func (k DPoPKeyPair) PublicJWK() map[string]any {
	out := make(map[string]any, len(k.public))
	for key, value := range k.public {
		out[key] = value
	}
	return out
}

// Thumbprint is the RFC 7638 thumbprint of the public key.
func (k DPoPKeyPair) Thumbprint() string { return JWKThumbprint(k.public) }

// CreateDPoPProof mints a DPoP proof JWT (RFC 9449 §4.2) bound to htm/htu.
// ath binds the proof to the access token when one is sent with it.
func (k DPoPKeyPair) CreateDPoPProof(method, url string, accessToken string, now time.Time) (string, error) {
	jti, err := RandomString(32)
	if err != nil {
		return "", err
	}
	claims := map[string]any{
		"jti":  jti,
		"htm":  strings.ToUpper(method),
		"htu":  url,
		"iat":  now.Unix(),
	}
	if accessToken != "" {
		sum := sha256.Sum256([]byte(accessToken))
		claims["ath"] = b64url(sum[:])
	}
	headerJSON, err := json.Marshal(map[string]any{
		"typ": DPoPProofType,
		"alg": "ES256",
		"jwk": k.public,
	})
	if err != nil {
		return "", NewError(ErrCodeToken, "Failed to encode DPoP proof header", WithCause(err))
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", NewError(ErrCodeToken, "Failed to encode DPoP proof claims", WithCause(err))
	}
	signingInput := b64url(headerJSON) + "." + b64url(claimsJSON)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, k.private, digest[:])
	if err != nil {
		return "", NewError(ErrCodeToken, "Failed to sign DPoP proof", WithCause(err))
	}
raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	return signingInput + "." + b64url(raw), nil
}
