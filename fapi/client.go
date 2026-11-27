// Package fapi is an Open Finance Brasil payment initiator (iniciadora)
// client following the FAPI-BR profile: discovery, private_key_jwt client
// authentication, PKCE S256, PS256 signed request objects pushed with PAR,
// authorization code exchange with ID token validation, mTLS for every call
// (so tokens are certificate bound), and the payments API with signed JWT
// request and response bodies, x-fapi-interaction-id and x-idempotency-key.
package fapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/victorcondackdev/openfinance-fapi-go/jose"
)

// Config configures a Client.
type Config struct {
	Issuer      string // the institution's issuer URL
	ClientID    string
	OrgID       string // the initiator's organisation id (iss of signed bodies)
	ServerOrgID string // the institution's organisation id (aud of signed bodies)
	RedirectURI string
	Key         *rsa.PrivateKey // signing key registered in the client's JWKS
	Kid         string
	Cert        tls.Certificate // mTLS client certificate
	RootCAs     *x509.CertPool  // trust anchors for the institution's TLS certificate
	Now         func() time.Time
}

// Discovery is the subset of the OpenID configuration the client uses.
type Discovery struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	PAREndpoint           string   `json:"pushed_authorization_request_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	JWKSURI               string   `json:"jwks_uri"`
	RequirePAR            bool     `json:"require_pushed_authorization_requests"`
	CodeChallengeMethods  []string `json:"code_challenge_methods_supported"`
	CertBoundTokens       bool     `json:"tls_client_certificate_bound_access_tokens"`
}

// Client talks to one institution.
type Client struct {
	cfg  Config
	http *http.Client
	disc Discovery
	jwks jose.JWKS
}

// Error is an error response from the institution.
type Error struct {
	Status int
	Code   string // OAuth error or Open Finance error code
	Detail string
}

func (e *Error) Error() string { return fmt.Sprintf("fapi: %d %s: %s", e.Status, e.Code, e.Detail) }

// New fetches discovery and keys over mTLS and checks the server supports
// the profile (PAR, S256, certificate-bound tokens).
func New(ctx context.Context, cfg Config) (*Client, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Kid == "" {
		cfg.Kid = jose.PublicJWK(&cfg.Key.PublicKey, "").Thumbprint()
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{Certificates: []tls.Certificate{cfg.Cert}, RootCAs: cfg.RootCAs, MinVersion: tls.VersionTLS12}}
	c := &Client{cfg: cfg, http: &http.Client{Transport: tr, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if err := c.getJSON(ctx, strings.TrimRight(cfg.Issuer, "/")+"/.well-known/openid-configuration", &c.disc); err != nil {
		return nil, err
	}
	switch {
	case c.disc.Issuer != cfg.Issuer:
		return nil, fmt.Errorf("fapi: discovery issuer %q differs from %q", c.disc.Issuer, cfg.Issuer)
	case c.disc.PAREndpoint == "":
		return nil, errors.New("fapi: server does not offer PAR")
	case !contains(c.disc.CodeChallengeMethods, "S256"):
		return nil, errors.New("fapi: server does not support PKCE S256")
	case !c.disc.CertBoundTokens:
		return nil, errors.New("fapi: server does not issue certificate-bound tokens")
	}
	if err := c.getJSON(ctx, c.disc.JWKSURI, &c.jwks); err != nil {
		return nil, err
	}
	return c, nil
}

// Discovery returns the server metadata.
func (c *Client) Discovery() Discovery { return c.disc }

// HTTPClient returns the mTLS HTTP client (redirects are not followed).
func (c *Client) HTTPClient() *http.Client { return c.http }

func contains(list []string, x string) bool {
	for _, s := range list {
		if s == x {
			return true
		}
	}
	return false
}

func (c *Client) getJSON(ctx context.Context, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return &Error{Status: resp.StatusCode, Code: "http", Detail: u}
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

func randomString(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return jose.B64.EncodeToString(b)
}

// NewUUID returns an RFC 4122 v4 UUID for x-fapi-interaction-id and
// x-idempotency-key.
func NewUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// PKCE returns a verifier (43 characters) and its S256 challenge.
func PKCE() (verifier, challenge string) {
	verifier = randomString(32)
	return verifier, Challenge(verifier)
}

// Challenge is BASE64URL(SHA256(verifier)) (RFC 7636 S256).
func Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return jose.B64.EncodeToString(sum[:])
}

// clientAssertion builds the private_key_jwt assertion.
func (c *Client) clientAssertion(aud string) (string, error) {
	now := c.cfg.Now()
	return jose.Sign(c.cfg.Key, c.cfg.Kid, "JWT", map[string]any{
		"iss": c.cfg.ClientID, "sub": c.cfg.ClientID, "aud": aud, "jti": NewUUID(),
		"iat": now.Unix(), "exp": now.Add(60 * time.Second).Unix(),
	})
}

func (c *Client) postForm(ctx context.Context, endpoint string, form url.Values, v any) error {
	assertion, err := c.clientAssertion(c.disc.Issuer)
	if err != nil {
		return err
	}
	form.Set("client_id", c.cfg.ClientID)
	form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	form.Set("client_assertion", assertion)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
			Desc  string `json:"error_description"`
		}
		_ = json.Unmarshal(body, &e)
		return &Error{Status: resp.StatusCode, Code: e.Error, Detail: e.Desc}
	}
	return json.Unmarshal(body, v)
}

// Token is an access token response.
type Token struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	Scope       string `json:"scope"`
	IDToken     string `json:"id_token,omitempty"`
}

// ClientCredentials obtains a token for scope (e.g. "payments") to create
// consents.
func (c *Client) ClientCredentials(ctx context.Context, scope string) (Token, error) {
	var t Token
	err := c.postForm(ctx, c.disc.TokenEndpoint, url.Values{"grant_type": {"client_credentials"}, "scope": {scope}}, &t)
	return t, err
}

// AuthRequest is a pushed authorization request in progress: send the
// user to URL, keep the rest to finish the flow.
type AuthRequest struct {
	URL       string
	State     string
	Nonce     string
	Verifier  string
	ConsentID string
}

// PushAuthorization signs a request object for consentID, pushes it with
// PAR and returns the authorization URL.
func (c *Client) PushAuthorization(ctx context.Context, consentID string) (AuthRequest, error) {
	verifier, challenge := PKCE()
	ar := AuthRequest{State: randomString(16), Nonce: randomString(16), Verifier: verifier, ConsentID: consentID}
	now := c.cfg.Now()
	ro, err := jose.Sign(c.cfg.Key, c.cfg.Kid, "oauth-authz-req+jwt", map[string]any{
		"iss": c.cfg.ClientID, "aud": c.disc.Issuer, "client_id": c.cfg.ClientID, "response_type": "code",
		"redirect_uri": c.cfg.RedirectURI, "scope": "openid payments consent:" + consentID,
		"state": ar.State, "nonce": ar.Nonce, "code_challenge": challenge, "code_challenge_method": "S256",
		"nbf": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "jti": NewUUID(),
	})
	if err != nil {
		return ar, err
	}
	var resp struct {
		RequestURI string `json:"request_uri"`
		ExpiresIn  int    `json:"expires_in"`
	}
	if err := c.postForm(ctx, c.disc.PAREndpoint, url.Values{"request": {ro}}, &resp); err != nil {
		return ar, err
	}
	ar.URL = c.disc.AuthorizationEndpoint + "?" + url.Values{"client_id": {c.cfg.ClientID}, "request_uri": {resp.RequestURI}}.Encode()
	return ar, nil
}

// IDTokenClaims are the validated claims of the ID token.
type IDTokenClaims struct {
	Iss   string `json:"iss"`
	Sub   string `json:"sub"`
	Aud   string `json:"aud"`
	Nonce string `json:"nonce"`
	Exp   int64  `json:"exp"`
	Iat   int64  `json:"iat"`
	Acr   string `json:"acr"`
}

// Exchange finishes the flow from the redirect URL the user came back
// with: it checks state and iss (RFC 9207 mix-up defence), exchanges the
// code with the PKCE verifier and validates the ID token (signature,
// issuer, audience, nonce, expiry).
func (c *Client) Exchange(ctx context.Context, ar AuthRequest, callback string) (Token, IDTokenClaims, error) {
	var claims IDTokenClaims
	u, err := url.Parse(callback)
	if err != nil {
		return Token{}, claims, err
	}
	q := u.Query()
	if q.Get("state") != ar.State {
		return Token{}, claims, errors.New("fapi: state mismatch")
	}
	if q.Get("iss") != c.disc.Issuer {
		return Token{}, claims, errors.New("fapi: iss parameter missing or from another issuer")
	}
	if e := q.Get("error"); e != "" {
		return Token{}, claims, &Error{Status: 302, Code: e, Detail: q.Get("error_description")}
	}
	var t Token
	if err := c.postForm(ctx, c.disc.TokenEndpoint, url.Values{"grant_type": {"authorization_code"}, "code": {q.Get("code")},
		"redirect_uri": {c.cfg.RedirectURI}, "code_verifier": {ar.Verifier}}, &t); err != nil {
		return Token{}, claims, err
	}
	payload, err := jose.VerifyWithSet(t.IDToken, c.jwks)
	if err != nil {
		return Token{}, claims, fmt.Errorf("fapi: id_token: %w", err)
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return Token{}, claims, err
	}
	now := c.cfg.Now().Unix()
	switch {
	case claims.Iss != c.disc.Issuer:
		return Token{}, claims, errors.New("fapi: id_token issuer mismatch")
	case claims.Aud != c.cfg.ClientID:
		return Token{}, claims, errors.New("fapi: id_token audience mismatch")
	case claims.Nonce != ar.Nonce:
		return Token{}, claims, errors.New("fapi: id_token nonce mismatch")
	case claims.Exp <= now:
		return Token{}, claims, errors.New("fapi: id_token expired")
	}
	return t, claims, nil
}

// call sends a resource request. A non-nil data is wrapped in a signed JWT
// body; the signed response is verified against the institution's keys and
// its data decoded into out.
func (c *Client) call(ctx context.Context, method, path, token, idempotencyKey string, data, out any) error {
	var body io.Reader
	if data != nil {
		raw, err := json.Marshal(data)
		if err != nil {
			return err
		}
		jws, err := jose.Sign(c.cfg.Key, c.cfg.Kid, "JWT", map[string]any{
			"aud": c.cfg.ServerOrgID, "iss": c.cfg.OrgID, "jti": NewUUID(), "iat": c.cfg.Now().Unix(), "data": json.RawMessage(raw),
		})
		if err != nil {
			return err
		}
		body = bytes.NewBufferString(jws)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.cfg.Issuer, "/")+path, body)
	if err != nil {
		return err
	}
	fid := NewUUID()
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("x-fapi-interaction-id", fid)
	req.Header.Set("Accept", "application/jwt")
	if data != nil {
		req.Header.Set("Content-Type", "application/jwt")
	}
	if idempotencyKey != "" {
		req.Header.Set("x-idempotency-key", idempotencyKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if got := resp.Header.Get("x-fapi-interaction-id"); got != fid {
		return fmt.Errorf("fapi: x-fapi-interaction-id not echoed (sent %s, got %q)", fid, got)
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Errors []struct {
				Code   string `json:"code"`
				Detail string `json:"detail"`
			} `json:"errors"`
		}
		_ = json.Unmarshal(raw, &e)
		if len(e.Errors) > 0 {
			return &Error{Status: resp.StatusCode, Code: e.Errors[0].Code, Detail: e.Errors[0].Detail}
		}
		return &Error{Status: resp.StatusCode, Code: "http", Detail: string(raw)}
	}
	payload, err := jose.VerifyWithSet(strings.TrimSpace(string(raw)), c.jwks)
	if err != nil {
		return fmt.Errorf("fapi: response signature: %w", err)
	}
	var env struct {
		Aud  string          `json:"aud"`
		Iss  string          `json:"iss"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(payload, &env); err != nil {
		return err
	}
	if env.Aud != c.cfg.OrgID || env.Iss != c.cfg.ServerOrgID {
		return errors.New("fapi: signed response aud/iss mismatch")
	}
	return json.Unmarshal(env.Data, out)
}
