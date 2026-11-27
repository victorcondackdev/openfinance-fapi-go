// Command ofb-demo runs a Pix payment initiation end to end against an
// in-process sandbox and prints every step of the FAPI-BR flow, then shows
// what the institution refuses.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/victorcondackdev/openfinance-fapi-go/fapi"
	"github.com/victorcondackdev/openfinance-fapi-go/sandbox"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "ofb-demo:", err)
		os.Exit(1)
	}
}

func short(s string) string {
	if len(s) > 48 {
		return s[:48] + "…"
	}
	return s
}

func run() error {
	ctx := context.Background()
	clock := sandbox.NewClock(time.Now().Truncate(time.Second))
	sb, err := sandbox.Start(sandbox.Options{Clock: clock})
	if err != nil {
		return err
	}
	defer sb.Close()
	c, err := fapi.New(ctx, sb.Client)
	if err != nil {
		return err
	}
	d := c.Discovery()
	fmt.Printf("1. discovery  %s (PAR required: %v, PKCE: S256, cert-bound tokens: %v)\n", d.Issuer, d.RequirePAR, d.CertBoundTokens)

	cc, err := c.ClientCredentials(ctx, "payments")
	if err != nil {
		return err
	}
	fmt.Printf("2. token      client_credentials + private_key_jwt over mTLS, scope %q\n", cc.Scope)

	req := fapi.PaymentConsentRequest{LoggedUserCPF: "12345678909", Amount: "149.90"}
	req.Creditor.PersonType, req.Creditor.CpfCnpj, req.Creditor.Name = "PESSOA_JURIDICA", "11222333000181", "Loja Exemplo"
	consent, err := c.CreatePaymentConsent(ctx, cc.AccessToken, req)
	if err != nil {
		return err
	}
	fmt.Printf("3. consent    %s %s R$ %s (authorise within %s)\n", consent.ConsentID, consent.Status, consent.Payment.Amount, consent.ExpirationDateTime.Sub(consent.CreationDateTime))

	ar, err := c.PushAuthorization(ctx, consent.ConsentID)
	if err != nil {
		return err
	}
	fmt.Printf("4. PAR        signed request object (PS256, PKCE S256) pushed → %s\n", short(ar.URL))

	cb, err := sandbox.Authorize(c.HTTPClient(), ar.URL)
	if err != nil {
		return err
	}
	fmt.Printf("5. authorize  user approves, redirect %s\n", short(cb))

	tok, idt, err := c.Exchange(ctx, ar, cb)
	if err != nil {
		return err
	}
	fmt.Printf("6. exchange   code + verifier → token for %q; id_token sub %s acr %s\n", tok.Scope[:strings.Index(tok.Scope, "consent:")+12]+"…", idt.Sub, idt.Acr)

	p, err := c.CreatePixPayment(ctx, tok.AccessToken, fapi.NewUUID(), pixFor("149.90", clock.Now()))
	if err != nil {
		return err
	}
	fmt.Printf("7. payment    %s %s (signed JWT request and response)\n", p.EndToEndID, p.Status)
	for i := 0; i < 2; i++ {
		clock.Advance(time.Second)
		if p, err = c.GetPayment(ctx, tok.AccessToken, p.PaymentID); err != nil {
			return err
		}
		fmt.Printf("              → %s\n", p.Status)
	}
	consent, _ = c.GetConsent(ctx, cc.AccessToken, consent.ConsentID)
	fmt.Printf("8. consent    %s\n", consent.Status)

	fmt.Println("\nwhat the institution refuses:")
	_, err = c.CreatePixPayment(ctx, tok.AccessToken, fapi.NewUUID(), pixFor("149.90", clock.Now()))
	report("pay twice with one consent", err)
	other := sb.Client
	other.Cert = sb.OtherCert
	c2, _ := fapi.New(ctx, other)
	_, err = c2.GetConsent(ctx, cc.AccessToken, consent.ConsentID)
	report("use the token with another certificate", err)
	cons2, _ := c.CreatePaymentConsent(ctx, cc.AccessToken, req)
	clock.Advance(6 * time.Minute)
	_, err = c.PushAuthorization(ctx, cons2.ConsentID)
	report("authorise a consent after 5 minutes", err)
	return nil
}

func report(what string, err error) {
	var fe *fapi.Error
	if errors.As(err, &fe) {
		fmt.Printf("  %-42s %d %s — %s\n", what, fe.Status, fe.Code, fe.Detail)
		return
	}
	fmt.Printf("  %-42s %v\n", what, err)
}

func pixFor(amount string, at time.Time) fapi.PixPayment {
	p := fapi.PixPayment{EndToEndID: fapi.EndToEndID("12345678", at), LocalInstrument: "DICT", Proxy: "loja@exemplo.com.br", CnpjInitiator: "99888777000166"}
	p.Payment.Amount = amount
	p.CreditorAccount.Ispb, p.CreditorAccount.Number, p.CreditorAccount.AccountType = "87654321", "123456", "CACC"
	return p
}
