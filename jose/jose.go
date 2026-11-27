// Package jose implements the small part of JOSE that Open Finance Brasil
// needs, with the standard library only: compact JWS signed with PS256
// (RSASSA-PSS, SHA-256, salt length equal to the hash), RSA JWKs and JWK
// sets, RFC 7638 thumbprints and the x5t#S256 certificate thumbprint used to
// bind tokens to mTLS certificates.
package jose

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// Errors returned by this package.
var (
	ErrMalformed = errors.New("jose: malformed JWS")
	ErrAlg       = errors.New("jose: algorithm not allowed (only PS256)")
	ErrSignature = errors.New("jose: signature verification failed")
	ErrKeyID     = errors.New("jose: unknown key id")
)

// B64 is base64url without padding.
var B64 = base64.RawURLEncoding

// Header is a JWS protected header.
type Header struct {
	Alg string `json:"alg"`
	Kid string `json:"kid,omitempty"`
	Typ string `json:"typ,omitempty"`
	Cty string `json:"cty,omitempty"`
}

// Sign produces a compact PS256 JWS of the JSON encoding of claims.
func Sign(key *rsa.PrivateKey, kid, typ string, claims any) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	return SignBytes(key, Header{Alg: "PS256", Kid: kid, Typ: typ}, payload)
}

// SignBytes signs an arbitrary payload.
func SignBytes(key *rsa.PrivateKey, h Header, payload []byte) (string, error) {
	if h.Alg != "PS256" {
		return "", ErrAlg
	}
	hb, err := json.Marshal(h)
	if err != nil {
		return "", err
	}
	input := B64.EncodeToString(hb) + "." + B64.EncodeToString(payload)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	if err != nil {
		return "", err
	}
	return input + "." + B64.EncodeToString(sig), nil
}

// Parse splits a compact JWS without verifying it.
func Parse(token string) (Header, []byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Header{}, nil, ErrMalformed
	}
	hb, err := B64.DecodeString(parts[0])
	if err != nil {
		return Header{}, nil, ErrMalformed
	}
	var h Header
	if err := json.Unmarshal(hb, &h); err != nil {
		return Header{}, nil, ErrMalformed
	}
	payload, err := B64.DecodeString(parts[1])
	if err != nil {
		return Header{}, nil, ErrMalformed
	}
	return h, payload, nil
}

// Verify checks a PS256 JWS against a public key and returns the payload.
// Any other algorithm, including "none", is rejected.
func Verify(token string, key *rsa.PublicKey) (Header, []byte, error) {
	h, payload, err := Parse(token)
	if err != nil {
		return h, nil, err
	}
	if h.Alg != "PS256" {
		return h, nil, ErrAlg
	}
	i := strings.LastIndexByte(token, '.')
	sig, err := B64.DecodeString(token[i+1:])
	if err != nil {
		return h, nil, ErrMalformed
	}
	digest := sha256.Sum256([]byte(token[:i]))
	if err := rsa.VerifyPSS(key, crypto.SHA256, digest[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}); err != nil {
		return h, nil, ErrSignature
	}
	return h, payload, nil
}

// JWK is an RSA public JSON Web Key.
type JWK struct {
	Kty string   `json:"kty"`
	Kid string   `json:"kid,omitempty"`
	Use string   `json:"use,omitempty"`
	Alg string   `json:"alg,omitempty"`
	N   string   `json:"n"`
	E   string   `json:"e"`
	X5c []string `json:"x5c,omitempty"`
}

// PublicJWK describes an RSA public key as a signing JWK.
func PublicJWK(pub *rsa.PublicKey, kid string) JWK {
	return JWK{Kty: "RSA", Kid: kid, Use: "sig", Alg: "PS256",
		N: B64.EncodeToString(pub.N.Bytes()), E: B64.EncodeToString(big.NewInt(int64(pub.E)).Bytes())}
}

// RSA returns the public key of an RSA JWK.
func (k JWK) RSA() (*rsa.PublicKey, error) {
	if k.Kty != "RSA" {
		return nil, fmt.Errorf("jose: kty %q is not RSA", k.Kty)
	}
	n, err1 := B64.DecodeString(k.N)
	e, err2 := B64.DecodeString(k.E)
	if err1 != nil || err2 != nil || len(n) == 0 || len(e) == 0 || len(e) > 4 {
		return nil, errors.New("jose: invalid RSA JWK")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, nil
}

// Thumbprint is the RFC 7638 SHA-256 thumbprint, base64url.
func (k JWK) Thumbprint() string {
	canon := fmt.Sprintf(`{"e":"%s","kty":"RSA","n":"%s"}`, k.E, k.N)
	sum := sha256.Sum256([]byte(canon))
	return B64.EncodeToString(sum[:])
}

// JWKS is a JSON Web Key Set.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// Find returns the key with kid.
func (s JWKS) Find(kid string) (*rsa.PublicKey, error) {
	for _, k := range s.Keys {
		if k.Kid == kid {
			return k.RSA()
		}
	}
	return nil, fmt.Errorf("%w: %q", ErrKeyID, kid)
}

// VerifyWithSet verifies a JWS using the key named by its kid.
func VerifyWithSet(token string, set JWKS) ([]byte, error) {
	h, _, err := Parse(token)
	if err != nil {
		return nil, err
	}
	key, err := set.Find(h.Kid)
	if err != nil {
		return nil, err
	}
	_, payload, err := Verify(token, key)
	return payload, err
}

// CertThumbprint returns the x5t#S256 of a certificate: base64url SHA-256
// of its DER encoding (RFC 8705 certificate-bound tokens).
func CertThumbprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return B64.EncodeToString(sum[:])
}
