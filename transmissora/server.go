// Package transmissora is a mock Open Finance Brasil account-holding
// institution (transmissora / detentora de conta) for payment initiation:
// an authorization server following the FAPI-BR profile (PAR mandatory,
// PKCE S256 mandatory, private_key_jwt client authentication, PS256 signed
// request objects, mTLS certificate-bound access tokens) and a resource
// server with the payment consent and Pix payment APIs (v4 shapes, signed
// JWT bodies, x-fapi-interaction-id, x-idempotency-key, consent and payment
// status lifecycles).
//
// It enforces the rules a payment initiator (iniciadora) usually only
// discovers in the certification suite or in production, so client code
// can be developed and tested locally. It is a sandbox modelled on the
// published specifications, not a conformance suite.
package transmissora

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/victorcondackdev/openfinance-fapi-go/jose"
)

// Rule constants of the profile and the payments API.
const (
	ConsentAuthorisationWindow = 5 * time.Minute  // AWAITING_AUTHORISATION -> REJECTED
	ConsentConsumptionWindow   = 60 * time.Minute // AUTHORISED -> must be CONSUMED
	PARLifetime                = 90 * time.Second
	CodeLifetime               = 60 * time.Second
	TokenLifetime              = 15 * time.Minute
	MaxRequestObjectLifetime   = 60 * time.Minute // exp - nbf
	MaxAssertionLifetime       = 5 * time.Minute
)

// Client is a registered participant (iniciadora).
type Client struct {
	ID           string
	OrgID        string
	JWKS         jose.JWKS // keys for private_key_jwt, request objects and signed bodies
	RedirectURIs []string
	// CertThumbprint, when set, pins the mTLS certificate (x5t#S256) the
	// client must present; otherwise any certificate the TLS layer
	// accepted is bound to the tokens it obtains.
	CertThumbprint string
}

// Decision is what the simulated user does on the consent screen.
type Decision int

// Decisions.
const (
	Approve Decision = iota
	Deny
)

// Account is the payer's account at the mock institution.
type Account struct {
	CPF     string
	Balance int64 // centavos
}

// Config configures a Server.
type Config struct {
	Issuer  string // e.g. https://127.0.0.1:8443
	OrgID   string // organisation id of the institution, "aud" of signed responses it receives
	Key     *rsa.PrivateKey
	Kid     string
	Clients []Client
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// Decide simulates the user on the consent screen; nil approves.
	Decide func(consentID string) Decision
	// Accounts maps CPF to balance; a payment above the balance is
	// rejected with SALDO_INSUFICIENTE. Missing CPFs have unlimited funds.
	Accounts map[string]int64
}

// Server is the mock institution. Serve it over TLS with client
// certificates required (see NewTLSConfig in cmd/ofb-sandbox or the tests).
type Server struct {
	cfg     Config
	clients map[string]Client
	mux     *http.ServeMux

	mu       sync.Mutex
	jtis     map[string]time.Time
	pars     map[string]*parEntry
	codes    map[string]*codeEntry
	tokens   map[string]*tokenEntry
	consents map[string]*consent
	payments map[string]*payment
	idem     map[string]*idemEntry
}

type parEntry struct {
	clientID string
	claims   requestObject
	expires  time.Time
	consumed bool
}

type codeEntry struct {
	clientID, redirectURI, challenge, consentID, nonce, thumb string
	expires                                                   time.Time
	used                                                      bool
}

type tokenEntry struct {
	clientID, scope, consentID, thumb string
	expires                           time.Time
}

type idemEntry struct {
	bodyHash string
	status   int
	response []byte
}

// New creates a server.
func New(cfg Config) (*Server, error) {
	if cfg.Key == nil || cfg.Issuer == "" {
		return nil, errors.New("transmissora: Issuer and Key are required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Kid == "" {
		cfg.Kid = jose.PublicJWK(&cfg.Key.PublicKey, "").Thumbprint()
	}
	s := &Server{cfg: cfg, clients: map[string]Client{}, jtis: map[string]time.Time{}, pars: map[string]*parEntry{},
		codes: map[string]*codeEntry{}, tokens: map[string]*tokenEntry{}, consents: map[string]*consent{},
		payments: map[string]*payment{}, idem: map[string]*idemEntry{}}
	for _, c := range cfg.Clients {
		s.clients[c.ID] = c
	}
	m := http.NewServeMux()
	m.HandleFunc("GET /.well-known/openid-configuration", s.discovery)
	m.HandleFunc("GET /jwks", s.jwks)
	m.HandleFunc("POST /par", s.par)
	m.HandleFunc("GET /authorize", s.authorize)
	m.HandleFunc("POST /token", s.token)
	m.HandleFunc("POST /open-banking/payments/v4/consents", s.protected("payments", false, s.createConsent))
	m.HandleFunc("GET /open-banking/payments/v4/consents/{consentId}", s.protected("payments", false, s.getConsent))
	m.HandleFunc("POST /open-banking/payments/v4/pix/payments", s.protected("payments", true, s.createPayment))
	m.HandleFunc("GET /open-banking/payments/v4/pix/payments/{paymentId}", s.protected("payments", false, s.getPayment))
	s.mux = m
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

func (s *Server) now() time.Time { return s.cfg.Now() }

func randomID(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// UUID returns a random RFC 4122 version 4 UUID.
func UUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

var reUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// oauthError writes an RFC 6749 error.
func oauthError(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": desc})
}

func (s *Server) discovery(w http.ResponseWriter, _ *http.Request) {
	iss := s.cfg.Issuer
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer":                                           iss,
		"authorization_endpoint":                           iss + "/authorize",
		"pushed_authorization_request_endpoint":            iss + "/par",
		"token_endpoint":                                   iss + "/token",
		"jwks_uri":                                         iss + "/jwks",
		"require_pushed_authorization_requests":            true,
		"response_types_supported":                         []string{"code"},
		"grant_types_supported":                            []string{"authorization_code", "client_credentials"},
		"token_endpoint_auth_methods_supported":            []string{"private_key_jwt"},
		"token_endpoint_auth_signing_alg_values_supported": []string{"PS256"},
		"request_object_signing_alg_values_supported":      []string{"PS256"},
		"id_token_signing_alg_values_supported":            []string{"PS256"},
		"code_challenge_methods_supported":                 []string{"S256"},
		"tls_client_certificate_bound_access_tokens":       true,
		"scopes_supported":                                 []string{"openid", "payments", "consent"},
		"authorization_response_iss_parameter_supported":   true,
	})
}

func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/jwk-set+json")
	_ = json.NewEncoder(w).Encode(jose.JWKS{Keys: []jose.JWK{jose.PublicJWK(&s.cfg.Key.PublicKey, s.cfg.Kid)}})
}

// certThumb returns the x5t#S256 of the presented client certificate.
func certThumb(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}
	return jose.CertThumbprint(r.TLS.PeerCertificates[0])
}

type assertionClaims struct {
	Iss string          `json:"iss"`
	Sub string          `json:"sub"`
	Aud json.RawMessage `json:"aud"`
	Jti string          `json:"jti"`
	Exp int64           `json:"exp"`
	Iat int64           `json:"iat"`
}

func audiences(raw json.RawMessage) []string {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}
	}
	var many []string
	_ = json.Unmarshal(raw, &many)
	return many
}

// authenticate checks private_key_jwt client authentication and the mTLS
// certificate, returning the client and the certificate thumbprint.
func (s *Server) authenticate(r *http.Request, endpoint string) (Client, string, error) {
	thumb := certThumb(r)
	if thumb == "" {
		return Client{}, "", errors.New("certificado de cliente (mTLS) ausente")
	}
	if r.PostForm.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		return Client{}, "", errors.New("client_assertion_type deve ser jwt-bearer (private_key_jwt)")
	}
	assertion := r.PostForm.Get("client_assertion")
	h, payload, err := jose.Parse(assertion)
	if err != nil {
		return Client{}, "", errors.New("client_assertion malformado")
	}
	var c assertionClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return Client{}, "", errors.New("client_assertion malformado")
	}
	cl, ok := s.clients[c.Iss]
	if !ok || c.Sub != c.Iss || (r.PostForm.Get("client_id") != "" && r.PostForm.Get("client_id") != c.Iss) {
		return Client{}, "", errors.New("cliente desconhecido ou iss/sub/client_id divergentes")
	}
	key, err := cl.JWKS.Find(h.Kid)
	if err != nil {
		return Client{}, "", errors.New("kid do client_assertion não registrado")
	}
	if _, _, err := jose.Verify(assertion, key); err != nil {
		return Client{}, "", fmt.Errorf("client_assertion: %v", err)
	}
	okAud := false
	for _, a := range audiences(c.Aud) {
		if a == s.cfg.Issuer || a == s.cfg.Issuer+endpoint {
			okAud = true
		}
	}
	now := s.now()
	switch {
	case !okAud:
		return Client{}, "", errors.New("aud do client_assertion deve ser o issuer ou o endpoint")
	case c.Exp <= now.Unix():
		return Client{}, "", errors.New("client_assertion expirado")
	case c.Iat > now.Unix()+60 || c.Exp-c.Iat > int64(MaxAssertionLifetime/time.Second):
		return Client{}, "", errors.New("client_assertion com iat/exp inválidos")
	case c.Jti == "":
		return Client{}, "", errors.New("client_assertion sem jti")
	}
	if _, seen := s.jtis[c.Iss+"/"+c.Jti]; seen {
		return Client{}, "", errors.New("jti do client_assertion reutilizado")
	}
	s.jtis[c.Iss+"/"+c.Jti] = time.Unix(c.Exp, 0)
	if cl.CertThumbprint != "" && subtle.ConstantTimeCompare([]byte(cl.CertThumbprint), []byte(thumb)) != 1 {
		return Client{}, "", errors.New("certificado mTLS não corresponde ao cliente")
	}
	return cl, thumb, nil
}

type requestObject struct {
	Iss                 string          `json:"iss"`
	Aud                 json.RawMessage `json:"aud"`
	ClientID            string          `json:"client_id"`
	ResponseType        string          `json:"response_type"`
	RedirectURI         string          `json:"redirect_uri"`
	Scope               string          `json:"scope"`
	State               string          `json:"state"`
	Nonce               string          `json:"nonce"`
	CodeChallenge       string          `json:"code_challenge"`
	CodeChallengeMethod string          `json:"code_challenge_method"`
	Exp                 int64           `json:"exp"`
	Nbf                 int64           `json:"nbf"`
	Jti                 string          `json:"jti"`
}

func (s *Server) par(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		oauthError(w, 400, "invalid_request", "formulário inválido")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cl, _, err := s.authenticate(r, "/par")
	if err != nil {
		oauthError(w, 401, "invalid_client", err.Error())
		return
	}
	reqJWT := r.PostForm.Get("request")
	if reqJWT == "" {
		oauthError(w, 400, "invalid_request", "o request object (JAR) assinado é obrigatório")
		return
	}
	for k := range r.PostForm {
		switch k {
		case "request", "client_id", "client_assertion", "client_assertion_type":
		default:
			oauthError(w, 400, "invalid_request", "parâmetros devem estar somente no request object: "+k)
			return
		}
	}
	h, _, err := jose.Parse(reqJWT)
	if err != nil {
		oauthError(w, 400, "invalid_request_object", "request object malformado")
		return
	}
	key, err := cl.JWKS.Find(h.Kid)
	if err != nil {
		oauthError(w, 400, "invalid_request_object", "kid do request object não registrado")
		return
	}
	_, payload, err := jose.Verify(reqJWT, key)
	if err != nil {
		oauthError(w, 400, "invalid_request_object", err.Error())
		return
	}
	var ro requestObject
	if err := json.Unmarshal(payload, &ro); err != nil {
		oauthError(w, 400, "invalid_request_object", "claims inválidas")
		return
	}
	if msg := s.checkRequestObject(cl, ro); msg != "" {
		oauthError(w, 400, "invalid_request_object", msg)
		return
	}
	uri := "urn:ietf:params:oauth:request_uri:" + randomID(16)
	s.pars[uri] = &parEntry{clientID: cl.ID, claims: ro, expires: s.now().Add(PARLifetime)}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"request_uri": uri, "expires_in": int(PARLifetime / time.Second)})
}

var reConsentScope = regexp.MustCompile(`^consent:(.+)$`)

func (s *Server) checkRequestObject(cl Client, ro requestObject) string {
	now := s.now().Unix()
	audOK := false
	for _, a := range audiences(ro.Aud) {
		if a == s.cfg.Issuer {
			audOK = true
		}
	}
	redirectOK := false
	for _, u := range cl.RedirectURIs {
		if u == ro.RedirectURI {
			redirectOK = true
		}
	}
	scopes := strings.Fields(ro.Scope)
	has := func(x string) bool {
		for _, s := range scopes {
			if s == x {
				return true
			}
		}
		return false
	}
	consentID := ""
	for _, sc := range scopes {
		if m := reConsentScope.FindStringSubmatch(sc); m != nil {
			consentID = m[1]
		}
	}
	switch {
	case ro.Iss != cl.ID || ro.ClientID != cl.ID:
		return "iss e client_id do request object devem ser o client_id"
	case !audOK:
		return "aud do request object deve ser o issuer"
	case ro.ResponseType != "code":
		return "response_type deve ser code"
	case !redirectOK:
		return "redirect_uri não registrado"
	case !has("openid") || !has("payments") || consentID == "":
		return "scope deve conter openid, payments e consent:{consentId}"
	case ro.CodeChallengeMethod != "S256" || len(ro.CodeChallenge) != 43:
		return "PKCE obrigatório com code_challenge_method S256"
	case ro.State == "" || ro.Nonce == "":
		return "state e nonce são obrigatórios"
	case ro.Exp == 0 || ro.Nbf == 0:
		return "exp e nbf são obrigatórios"
	case ro.Exp <= now:
		return "request object expirado"
	case ro.Nbf > now+60:
		return "nbf no futuro"
	case ro.Exp-ro.Nbf > int64(MaxRequestObjectLifetime/time.Second):
		return "exp - nbf não pode exceder 60 minutos"
	}
	c, ok := s.consents[consentID]
	if !ok || c.clientID != cl.ID {
		return "consentimento inexistente para este cliente"
	}
	s.refresh(c)
	if c.Status != ConsentAwaiting {
		return "consentimento não está aguardando autorização (" + string(c.Status) + ")"
	}
	return ""
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.mu.Lock()
	p, ok := s.pars[q.Get("request_uri")]
	if !ok || p.consumed || s.now().After(p.expires) || p.clientID != q.Get("client_id") {
		s.mu.Unlock()
		http.Error(w, "request_uri inválido, expirado, já utilizado ou de outro cliente (PAR obrigatório)", http.StatusBadRequest)
		return
	}
	p.consumed = true
	ro := p.claims
	consentID := ""
	for _, sc := range strings.Fields(ro.Scope) {
		if m := reConsentScope.FindStringSubmatch(sc); m != nil {
			consentID = m[1]
		}
	}
	c := s.consents[consentID]
	s.refresh(c)
	s.mu.Unlock()

	decision := Approve
	if s.cfg.Decide != nil {
		decision = s.cfg.Decide(consentID)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh(c)
	redirect, _ := url.Parse(ro.RedirectURI)
	v := redirect.Query()
	v.Set("state", ro.State)
	v.Set("iss", s.cfg.Issuer)
	switch {
	case c.Status != ConsentAwaiting:
		v.Set("error", "access_denied")
		v.Set("error_description", "consentimento "+string(c.Status))
	case decision == Deny:
		c.reject("REJEITADO_USUARIO", "O usuário rejeitou a autorização do consentimento", s.now())
		v.Set("error", "access_denied")
		v.Set("error_description", "usuário rejeitou o consentimento")
	default:
		c.Status, c.StatusUpdate = ConsentAuthorised, s.now()
		c.Expiration = s.now().Add(ConsentConsumptionWindow)
		code := randomID(16)
		s.codes[code] = &codeEntry{clientID: p.clientID, redirectURI: ro.RedirectURI, challenge: ro.CodeChallenge,
			consentID: consentID, nonce: ro.Nonce, expires: s.now().Add(CodeLifetime)}
		v.Set("code", code)
	}
	redirect.RawQuery = v.Encode()
	http.Redirect(w, r, redirect.String(), http.StatusFound)
}

// PKCEChallenge is BASE64URL(SHA256(verifier)).
func PKCEChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return jose.B64.EncodeToString(sum[:])
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		oauthError(w, 400, "invalid_request", "formulário inválido")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cl, thumb, err := s.authenticate(r, "/token")
	if err != nil {
		oauthError(w, 401, "invalid_client", err.Error())
		return
	}
	now := s.now()
	resp := map[string]any{"token_type": "Bearer", "expires_in": int(TokenLifetime / time.Second)}
	switch r.PostForm.Get("grant_type") {
	case "client_credentials":
		scope := r.PostForm.Get("scope")
		if scope != "payments" {
			oauthError(w, 400, "invalid_scope", "client_credentials aceita somente o scope payments")
			return
		}
		tok := randomID(24)
		s.tokens[tok] = &tokenEntry{clientID: cl.ID, scope: scope, thumb: thumb, expires: now.Add(TokenLifetime)}
		resp["access_token"], resp["scope"] = tok, scope
	case "authorization_code":
		code := r.PostForm.Get("code")
		e, ok := s.codes[code]
		if !ok || e.clientID != cl.ID || now.After(e.expires) {
			oauthError(w, 400, "invalid_grant", "code inválido ou expirado")
			return
		}
		if e.used {
			oauthError(w, 400, "invalid_grant", "code já utilizado")
			return
		}
		e.used = true
		if r.PostForm.Get("redirect_uri") != e.redirectURI {
			oauthError(w, 400, "invalid_grant", "redirect_uri divergente")
			return
		}
		if PKCEChallenge(r.PostForm.Get("code_verifier")) != e.challenge {
			oauthError(w, 400, "invalid_grant", "code_verifier não confere com o code_challenge (PKCE)")
			return
		}
		tok := randomID(24)
		scope := "openid payments consent:" + e.consentID
		s.tokens[tok] = &tokenEntry{clientID: cl.ID, scope: scope, consentID: e.consentID, thumb: thumb, expires: now.Add(TokenLifetime)}
		idt, err := jose.Sign(s.cfg.Key, s.cfg.Kid, "JWT", map[string]any{
			"iss": s.cfg.Issuer, "sub": s.consents[e.consentID].Document, "aud": cl.ID, "nonce": e.nonce,
			"iat": now.Unix(), "exp": now.Add(TokenLifetime).Unix(), "auth_time": now.Unix(), "acr": "urn:brasil:openbanking:loa2",
		})
		if err != nil {
			oauthError(w, 500, "server_error", err.Error())
			return
		}
		resp["access_token"], resp["scope"], resp["id_token"] = tok, scope, idt
	default:
		oauthError(w, 400, "unsupported_grant_type", "grant_type deve ser authorization_code ou client_credentials")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(resp)
}
