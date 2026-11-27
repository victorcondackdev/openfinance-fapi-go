package sandbox

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/victorcondackdev/openfinance-fapi-go/fapi"
	"github.com/victorcondackdev/openfinance-fapi-go/jose"
	"github.com/victorcondackdev/openfinance-fapi-go/transmissora"
)

var ctx = context.Background()

const payerCPF = "12345678909"

type env struct {
	sb     *Sandbox
	clock  *Clock
	client *fapi.Client
}

func setup(t *testing.T, o Options) env {
	t.Helper()
	if o.Clock == nil {
		o.Clock = NewClock(time.Date(2026, 11, 27, 13, 0, 0, 0, time.UTC))
	}
	sb, err := Start(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sb.Close)
	c, err := fapi.New(ctx, sb.Client)
	if err != nil {
		t.Fatal(err)
	}
	return env{sb, o.Clock, c}
}

func consentReq(amount string) fapi.PaymentConsentRequest {
	r := fapi.PaymentConsentRequest{LoggedUserCPF: payerCPF, Amount: amount}
	r.Creditor.PersonType, r.Creditor.CpfCnpj, r.Creditor.Name = "PESSOA_JURIDICA", "11222333000181", "Loja Exemplo"
	return r
}

func pix(amount string, at time.Time) fapi.PixPayment {
	p := fapi.PixPayment{EndToEndID: fapi.EndToEndID("12345678", at), LocalInstrument: "DICT", Proxy: "loja@exemplo.com.br",
		CnpjInitiator: "99888777000166", RemittanceInformation: "Pedido 4242"}
	p.Payment.Amount = amount
	p.CreditorAccount.Ispb, p.CreditorAccount.Issuer, p.CreditorAccount.Number, p.CreditorAccount.AccountType = "87654321", "0001", "123456", "CACC"
	return p
}

// authorized runs the flow up to an authorization_code token.
func (e env) authorized(t *testing.T, amount string) (fapi.Consent, fapi.Token, string) {
	t.Helper()
	cc, err := e.client.ClientCredentials(ctx, "payments")
	if err != nil {
		t.Fatal(err)
	}
	consent, err := e.client.CreatePaymentConsent(ctx, cc.AccessToken, consentReq(amount))
	if err != nil {
		t.Fatal(err)
	}
	ar, err := e.client.PushAuthorization(ctx, consent.ConsentID)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := Authorize(e.client.HTTPClient(), ar.URL)
	if err != nil {
		t.Fatal(err)
	}
	tok, idt, err := e.client.Exchange(ctx, ar, cb)
	if err != nil {
		t.Fatal(err)
	}
	if idt.Sub != payerCPF || !strings.Contains(tok.Scope, "consent:"+consent.ConsentID) {
		t.Fatalf("id token %+v scope %s", idt, tok.Scope)
	}
	return consent, tok, cc.AccessToken
}

func wantErr(t *testing.T, err error, code string) *fapi.Error {
	t.Helper()
	var fe *fapi.Error
	if !errors.As(err, &fe) || fe.Code != code {
		t.Fatalf("want error %s, got %v", code, err)
	}
	return fe
}

func TestHappyPath(t *testing.T) {
	e := setup(t, Options{})
	consent, tok, cc := e.authorized(t, "150.00")
	if consent.Status != "AWAITING_AUTHORISATION" || !consent.ExpirationDateTime.Equal(consent.CreationDateTime.Add(5*time.Minute)) {
		t.Fatalf("new consent %+v", consent)
	}
	got, _ := e.client.GetConsent(ctx, cc, consent.ConsentID)
	if got.Status != "AUTHORISED" || !got.ExpirationDateTime.Equal(e.clock.Now().Add(60*time.Minute)) {
		t.Fatalf("authorised consent %+v", got)
	}
	p, err := e.client.CreatePixPayment(ctx, tok.AccessToken, fapi.NewUUID(), pix("150.00", e.clock.Now()))
	if err != nil {
		t.Fatal(err)
	}
	if p.Status != "RCVD" {
		t.Fatalf("payment %+v", p)
	}
	for _, want := range []string{"ACCP", "ACSC"} {
		e.clock.Advance(time.Second)
		got, err := e.client.GetPayment(ctx, tok.AccessToken, p.PaymentID)
		if err != nil || got.Status != want {
			t.Fatalf("payment status %q (%v), want %s", got.Status, err, want)
		}
	}
	got, _ = e.client.GetConsent(ctx, cc, consent.ConsentID)
	if got.Status != "CONSUMED" {
		t.Fatalf("consent after payment %s", got.Status)
	}
}

func TestUserDenies(t *testing.T) {
	e := setup(t, Options{Decide: func(string) transmissora.Decision { return transmissora.Deny }})
	cc, _ := e.client.ClientCredentials(ctx, "payments")
	consent, _ := e.client.CreatePaymentConsent(ctx, cc.AccessToken, consentReq("10.00"))
	ar, _ := e.client.PushAuthorization(ctx, consent.ConsentID)
	cb, _ := Authorize(e.client.HTTPClient(), ar.URL)
	_, _, err := e.client.Exchange(ctx, ar, cb)
	wantErr(t, err, "access_denied")
	got, _ := e.client.GetConsent(ctx, cc.AccessToken, consent.ConsentID)
	if got.Status != "REJECTED" || got.RejectionReason.Code != "REJEITADO_USUARIO" {
		t.Fatalf("%+v", got)
	}
}

func TestConsentExpiries(t *testing.T) {
	e := setup(t, Options{})
	cc, _ := e.client.ClientCredentials(ctx, "payments")
	consent, _ := e.client.CreatePaymentConsent(ctx, cc.AccessToken, consentReq("10.00"))
	e.clock.Advance(5*time.Minute + time.Second)
	_, err := e.client.PushAuthorization(ctx, consent.ConsentID)
	wantErr(t, err, "invalid_request_object")
	got, _ := e.client.GetConsent(ctx, cc.AccessToken, consent.ConsentID)
	if got.Status != "REJECTED" || got.RejectionReason.Code != "TEMPO_EXPIRADO_AUTORIZACAO" {
		t.Fatalf("%+v", got)
	}

	e2 := setup(t, Options{})
	c2, tok, _ := e2.authorized(t, "10.00")
	// After 61 minutes the authorised consent was not consumed: it is
	// rejected (and the 15-minute payment token is long gone).
	e2.clock.Advance(61 * time.Minute)
	_, err = e2.client.CreatePixPayment(ctx, tok.AccessToken, fapi.NewUUID(), pix("10.00", e2.clock.Now()))
	wantErr(t, err, "UNAUTHORIZED")
	fresh, _ := e2.client.ClientCredentials(ctx, "payments")
	got, _ = e2.client.GetConsent(ctx, fresh.AccessToken, c2.ConsentID)
	if got.Status != "REJECTED" || got.RejectionReason.Code != "TEMPO_EXPIRADO_CONSUMO" {
		t.Fatalf("%+v", got)
	}
}

func TestPaymentMustMatchConsentAndIsIdempotent(t *testing.T) {
	e := setup(t, Options{})
	consent, tok, cc := e.authorized(t, "99.90")
	_, err := e.client.CreatePixPayment(ctx, tok.AccessToken, fapi.NewUUID(), pix("99.91", e.clock.Now()))
	wantErr(t, err, "PAGAMENTO_DIVERGENTE_CONSENTIMENTO")
	got, _ := e.client.GetConsent(ctx, cc, consent.ConsentID)
	if got.Status != "CONSUMED" {
		t.Fatalf("a refused payment still consumes the consent: %s", got.Status)
	}

	e2 := setup(t, Options{})
	_, tok2, _ := e2.authorized(t, "99.90")
	key := fapi.NewUUID()
	body := pix("99.90", e2.clock.Now())
	p1, err := e2.client.CreatePixPayment(ctx, tok2.AccessToken, key, body)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := e2.client.CreatePixPayment(ctx, tok2.AccessToken, key, body)
	if err != nil || p2.PaymentID != p1.PaymentID {
		t.Fatalf("retry with the same key: %+v %v", p2, err)
	}
	body.RemittanceInformation = "outro"
	_, err = e2.client.CreatePixPayment(ctx, tok2.AccessToken, key, body)
	wantErr(t, err, "ERRO_IDEMPOTENCIA")
}

func TestInsufficientFunds(t *testing.T) {
	e := setup(t, Options{Accounts: map[string]int64{payerCPF: 50_00}})
	_, tok, _ := e.authorized(t, "80.00")
	p, err := e.client.CreatePixPayment(ctx, tok.AccessToken, fapi.NewUUID(), pix("80.00", e.clock.Now()))
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(3 * time.Second)
	got, _ := e.client.GetPayment(ctx, tok.AccessToken, p.PaymentID)
	if got.Status != "RJCT" || got.RejectionReason.Code != "SALDO_INSUFICIENTE" {
		t.Fatalf("%+v", got)
	}
}

func TestTokenIsBoundToCertificate(t *testing.T) {
	e := setup(t, Options{})
	cc, _ := e.client.ClientCredentials(ctx, "payments")
	// Same institution, another (valid) participant certificate.
	other := e.sb.Client
	other.Cert = e.sb.OtherCert
	c2, err := fapi.New(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c2.CreatePaymentConsent(ctx, cc.AccessToken, consentReq("1.00"))
	wantErr(t, err, "UNAUTHORIZED")
	// And the client itself cannot authenticate with an unpinned certificate.
	_, err = c2.ClientCredentials(ctx, "payments")
	wantErr(t, err, "invalid_client")
}

func TestCodeIsSingleUseAndPKCEIsChecked(t *testing.T) {
	e := setup(t, Options{})
	cc, _ := e.client.ClientCredentials(ctx, "payments")
	consent, _ := e.client.CreatePaymentConsent(ctx, cc.AccessToken, consentReq("5.00"))
	ar, _ := e.client.PushAuthorization(ctx, consent.ConsentID)
	cb, _ := Authorize(e.client.HTTPClient(), ar.URL)
	if _, err := Authorize(e.client.HTTPClient(), ar.URL); err == nil {
		t.Fatal("request_uri reused")
	}
	bad := ar
	bad.Verifier = strings.Repeat("x", 43)
	_, _, err := e.client.Exchange(ctx, bad, cb)
	fe := wantErr(t, err, "invalid_grant")
	if !strings.Contains(fe.Detail, "PKCE") {
		t.Fatalf("%v", fe)
	}
	_, _, err = e.client.Exchange(ctx, ar, cb)
	wantErr(t, err, "invalid_grant") // the failed attempt burned the code
	forged := strings.Replace(cb, "iss=", "iss=x", 1)
	if _, _, err := e.client.Exchange(ctx, ar, forged); err == nil || !strings.Contains(err.Error(), "iss") {
		t.Fatalf("mix-up defence: %v", err)
	}
}

// rawPost sends a form to the token or PAR endpoint with a hand-made assertion.
func rawPost(t *testing.T, e env, endpoint string, form url.Values) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", e.sb.Client.Issuer+endpoint, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := e.client.HTTPClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b := make([]byte, 4096)
	n, _ := resp.Body.Read(b)
	return resp.StatusCode, string(b[:n])
}

func assertion(e env, jti string, life time.Duration) string {
	now := e.clock.Now()
	s, _ := jose.Sign(e.sb.ClientKey, e.sb.Client.Kid, "JWT", map[string]any{"iss": ClientID, "sub": ClientID,
		"aud": e.sb.Client.Issuer, "jti": jti, "iat": now.Unix(), "exp": now.Add(life).Unix()})
	return s
}

func TestClientAssertionRules(t *testing.T) {
	e := setup(t, Options{})
	form := func(a string) url.Values {
		return url.Values{"grant_type": {"client_credentials"}, "scope": {"payments"},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {a}}
	}
	a := assertion(e, "jti-1", time.Minute)
	if st, body := rawPost(t, e, "/token", form(a)); st != 200 {
		t.Fatalf("%d %s", st, body)
	}
	if st, body := rawPost(t, e, "/token", form(a)); st != 401 || !strings.Contains(body, "reutilizado") {
		t.Fatalf("replay: %d %s", st, body)
	}
	if st, body := rawPost(t, e, "/token", form(assertion(e, "jti-2", time.Hour))); st != 401 || !strings.Contains(body, "iat/exp") {
		t.Fatalf("long-lived assertion: %d %s", st, body)
	}
	f := form(assertion(e, "jti-3", time.Minute))
	f.Set("client_assertion_type", "client_secret")
	if st, _ := rawPost(t, e, "/token", f); st != 401 {
		t.Fatal("client_secret accepted")
	}
}

func TestRequestObjectRules(t *testing.T) {
	e := setup(t, Options{})
	cc, _ := e.client.ClientCredentials(ctx, "payments")
	consent, _ := e.client.CreatePaymentConsent(ctx, cc.AccessToken, consentReq("5.00"))
	now := e.clock.Now()
	base := map[string]any{"iss": ClientID, "aud": e.sb.Client.Issuer, "client_id": ClientID, "response_type": "code",
		"redirect_uri": RedirectURI, "scope": "openid payments consent:" + consent.ConsentID, "state": "s", "nonce": "n",
		"code_challenge": fapi.Challenge(strings.Repeat("v", 43)), "code_challenge_method": "S256",
		"nbf": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "jti": "ro-1"}
	cases := map[string]func(map[string]any){
		"PKCE":          func(m map[string]any) { delete(m, "code_challenge"); m["code_challenge_method"] = "plain" },
		"60 minutos":    func(m map[string]any) { m["exp"] = now.Add(61 * time.Minute).Unix() },
		"redirect_uri":  func(m map[string]any) { m["redirect_uri"] = "https://evil.example/cb" },
		"consent:":      func(m map[string]any) { m["scope"] = "openid payments" },
		"aud":           func(m map[string]any) { m["aud"] = "https://outro.example" },
		"state e nonce": func(m map[string]any) { delete(m, "nonce") },
	}
	for want, mod := range cases {
		m := map[string]any{}
		for k, v := range base {
			m[k] = v
		}
		mod(m)
		ro, _ := jose.Sign(e.sb.ClientKey, e.sb.Client.Kid, "oauth-authz-req+jwt", m)
		st, body := rawPost(t, e, "/par", url.Values{"request": {ro}, "client_id": {ClientID},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {assertion(e, "a-"+want, time.Minute)}})
		if st != 400 || !strings.Contains(body, want) {
			t.Errorf("%s: %d %s", want, st, body)
		}
	}
	none := jose.B64.EncodeToString([]byte(`{"alg":"none"}`)) + "." + jose.B64.EncodeToString([]byte(`{}`)) + "."
	st, _ := rawPost(t, e, "/par", url.Values{"request": {none}, "client_id": {ClientID},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {assertion(e, "a-none", time.Minute)}})
	if st != 400 {
		t.Fatal("alg none request object accepted")
	}
	st, body := rawPost(t, e, "/par", url.Values{"response_type": {"code"}, "client_id": {ClientID},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {assertion(e, "a-plain", time.Minute)}})
	if st != 400 || !strings.Contains(body, "request object") {
		t.Fatalf("unsigned PAR: %d %s", st, body)
	}
}

func TestFAPIHeadersAndTLS(t *testing.T) {
	e := setup(t, Options{})
	cc, _ := e.client.ClientCredentials(ctx, "payments")
	req, _ := http.NewRequest("GET", e.sb.Client.Issuer+"/open-banking/payments/v4/consents/x", nil)
	req.Header.Set("Authorization", "Bearer "+cc.AccessToken)
	resp, err := e.client.HTTPClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("missing x-fapi-interaction-id: %d", resp.StatusCode)
	}
	// Without a client certificate the TLS handshake itself fails.
	plain := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: e.sb.CA.Pool}}}
	if _, err := plain.Get(e.sb.Client.Issuer + "/.well-known/openid-configuration"); err == nil {
		t.Fatal("connection without client certificate accepted")
	}
}

func TestEndToEndID(t *testing.T) {
	id := fapi.EndToEndID("12345678", time.Date(2026, 11, 27, 13, 5, 0, 0, time.UTC))
	if len(id) != 32 || !strings.HasPrefix(id, "E12345678202611271305") {
		t.Fatalf("%s", id)
	}
	// RFC 7636 appendix B.
	if fapi.Challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk") != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Fatal("PKCE S256")
	}
}
