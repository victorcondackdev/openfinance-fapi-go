// Package sandbox starts a complete local Open Finance payment sandbox in
// one call: a CA, the mock institution served over TLS with client
// certificates required, and a registered initiator with its mTLS
// certificate, signing key and ready-made fapi.Config.
package sandbox

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"time"

	"github.com/victorcondackdev/openfinance-fapi-go/fapi"
	"github.com/victorcondackdev/openfinance-fapi-go/jose"
	"github.com/victorcondackdev/openfinance-fapi-go/sandboxpki"
	"github.com/victorcondackdev/openfinance-fapi-go/transmissora"
)

// Clock is a manual clock for driving expirations in tests.
type Clock struct {
	mu  sync.Mutex
	now time.Time
}

// NewClock returns a manual clock set to t.
func NewClock(t time.Time) *Clock { return &Clock{now: t} }

// Now returns the current time.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance moves the clock forward.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// Options configure Start.
type Options struct {
	// Listener, if set, is used instead of a random local port (the
	// certificate is issued for its host).
	Listener net.Listener
	// Clock, if set, drives the institution and the client; nil means real
	// time.
	Clock *Clock
	// Decide simulates the user on the consent screen.
	Decide func(consentID string) transmissora.Decision
	// Accounts maps payer CPF to balance in centavos.
	Accounts map[string]int64
}

// Sandbox is a running sandbox.
type Sandbox struct {
	Server     *httptest.Server
	Mock       *transmissora.Server
	CA         *sandboxpki.CA
	ClientCert tls.Certificate
	ClientKey  *rsa.PrivateKey // request object / assertion / body signing key
	Client     fapi.Config
	// OtherCert is a second valid participant certificate, not registered
	// to the client, for testing certificate binding.
	OtherCert tls.Certificate
}

// Identifiers of the sandbox participants.
const (
	ClientID    = "iniciadora-demo"
	ClientOrgID = "b4a8c5d0-0000-4000-8000-00000000c11e"
	ServerOrgID = "d3c2b1a0-0000-4000-8000-0000000005e7"
	RedirectURI = "https://iniciadora.example/callback"
	SoftwareID  = "f1e2d3c4-0000-4000-8000-000000000501"
	clientKeyID = "iniciadora-sig-1"
	serverKeyID = "detentora-sig-1"
)

// Start launches a sandbox. Call Close when done.
func Start(o Options) (*Sandbox, error) {
	ca, err := sandboxpki.NewCA("Open Finance Sandbox CA")
	if err != nil {
		return nil, err
	}
	ln := o.Listener
	if ln == nil {
		if ln, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			return nil, err
		}
	}
	host, _, _ := net.SplitHostPort(ln.Addr().String())
	serverCert, err := ca.Server(host, "localhost")
	if err != nil {
		return nil, err
	}
	clientCert, err := ca.Client(ClientOrgID, SoftwareID)
	if err != nil {
		return nil, err
	}
	other, err := ca.Client(ClientOrgID, "outro-software")
	if err != nil {
		return nil, err
	}
	clientKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	serverKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	now := time.Now
	if o.Clock != nil {
		now = o.Clock.Now
	}
	issuer := "https://" + ln.Addr().String()
	mock, err := transmissora.New(transmissora.Config{
		Issuer: issuer, OrgID: ServerOrgID, Key: serverKey, Kid: serverKeyID, Now: now, Decide: o.Decide, Accounts: o.Accounts,
		Clients: []transmissora.Client{{
			ID: ClientID, OrgID: ClientOrgID, RedirectURIs: []string{RedirectURI},
			JWKS:           jose.JWKS{Keys: []jose.JWK{jose.PublicJWK(&clientKey.PublicKey, clientKeyID)}},
			CertThumbprint: jose.CertThumbprint(clientCert.Leaf),
		}},
	})
	if err != nil {
		return nil, err
	}
	srv := httptest.NewUnstartedServer(mock)
	srv.Listener.Close()
	srv.Listener = ln
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientCAs: ca.Pool,
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // refused handshakes are expected in tests
	srv.Config.ReadHeaderTimeout = 5 * time.Second
	srv.StartTLS()
	return &Sandbox{Server: srv, Mock: mock, CA: ca, ClientCert: clientCert, ClientKey: clientKey, OtherCert: other,
		Client: fapi.Config{Issuer: issuer, ClientID: ClientID, OrgID: ClientOrgID, ServerOrgID: ServerOrgID,
			RedirectURI: RedirectURI, Key: clientKey, Kid: clientKeyID, Cert: clientCert, RootCAs: ca.Pool, Now: now}}, nil
}

// Close stops the server.
func (s *Sandbox) Close() { s.Server.Close() }

// Authorize plays the user's browser: it follows the authorization URL
// (the mock decides with Options.Decide) and returns the redirect back to
// the initiator, which carries the code or the error.
func Authorize(client *http.Client, authURL string) (string, error) {
	resp, err := client.Get(authURL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		return "", &fapi.Error{Status: resp.StatusCode, Code: "authorize", Detail: resp.Status}
	}
	return resp.Header.Get("Location"), nil
}
