package fapi

import (
	"context"
	"crypto/rand"
	"fmt"
	"time"
)

// PaymentConsentRequest creates a payment consent for one Pix.
type PaymentConsentRequest struct {
	LoggedUserCPF string
	Creditor      struct {
		PersonType string // PESSOA_NATURAL or PESSOA_JURIDICA
		CpfCnpj    string
		Name       string
	}
	Amount string // "100.00"
	Date   string // optional YYYY-MM-DD
}

// Consent is a payment consent.
type Consent struct {
	ConsentID            string    `json:"consentId"`
	Status               string    `json:"status"`
	CreationDateTime     time.Time `json:"creationDateTime"`
	ExpirationDateTime   time.Time `json:"expirationDateTime"`
	StatusUpdateDateTime time.Time `json:"statusUpdateDateTime"`
	Payment              struct {
		Type     string `json:"type"`
		Currency string `json:"currency"`
		Amount   string `json:"amount"`
	} `json:"payment"`
	RejectionReason *struct {
		Code   string `json:"code"`
		Detail string `json:"detail"`
	} `json:"rejectionReason,omitempty"`
}

// CreatePaymentConsent creates a consent with a client_credentials token.
func (c *Client) CreatePaymentConsent(ctx context.Context, token string, r PaymentConsentRequest) (Consent, error) {
	payment := map[string]any{"type": "PIX", "currency": "BRL", "amount": r.Amount}
	if r.Date != "" {
		payment["date"] = r.Date
	}
	data := map[string]any{
		"loggedUser": map[string]any{"document": map[string]string{"identification": r.LoggedUserCPF, "rel": "CPF"}},
		"creditor":   map[string]string{"personType": r.Creditor.PersonType, "cpfCnpj": r.Creditor.CpfCnpj, "name": r.Creditor.Name},
		"payment":    payment,
	}
	var out Consent
	err := c.call(ctx, "POST", "/open-banking/payments/v4/consents", token, NewUUID(), data, &out)
	return out, err
}

// GetConsent reads a consent.
func (c *Client) GetConsent(ctx context.Context, token, consentID string) (Consent, error) {
	var out Consent
	err := c.call(ctx, "GET", "/open-banking/payments/v4/consents/"+consentID, token, "", nil, &out)
	return out, err
}

// PixPayment initiates the consented Pix.
type PixPayment struct {
	EndToEndID            string `json:"endToEndId"`
	LocalInstrument       string `json:"localInstrument"` // MANU, DICT, QRDN, QRES, INIC
	Proxy                 string `json:"proxy,omitempty"`
	CnpjInitiator         string `json:"cnpjInitiator"`
	RemittanceInformation string `json:"remittanceInformation,omitempty"`
	Payment               struct {
		Amount   string `json:"amount"`
		Currency string `json:"currency"`
	} `json:"payment"`
	CreditorAccount struct {
		Ispb        string `json:"ispb"`
		Issuer      string `json:"issuer,omitempty"`
		Number      string `json:"number"`
		AccountType string `json:"accountType"`
	} `json:"creditorAccount"`
}

// Payment is a Pix payment as returned by the institution.
type Payment struct {
	PaymentID            string    `json:"paymentId"`
	EndToEndID           string    `json:"endToEndId"`
	ConsentID            string    `json:"consentId"`
	Status               string    `json:"status"`
	StatusUpdateDateTime time.Time `json:"statusUpdateDateTime"`
	RejectionReason      *struct {
		Code   string `json:"code"`
		Detail string `json:"detail"`
	} `json:"rejectionReason,omitempty"`
}

// CreatePixPayment initiates the payment with the consent's
// authorization_code token. idempotencyKey makes retries safe: the same key
// and body return the original response.
func (c *Client) CreatePixPayment(ctx context.Context, token, idempotencyKey string, p PixPayment) (Payment, error) {
	if p.Payment.Currency == "" {
		p.Payment.Currency = "BRL"
	}
	var out []Payment
	if err := c.call(ctx, "POST", "/open-banking/payments/v4/pix/payments", token, idempotencyKey, p, &out); err != nil {
		return Payment{}, err
	}
	if len(out) != 1 {
		return Payment{}, fmt.Errorf("fapi: expected one payment, got %d", len(out))
	}
	return out[0], nil
}

// GetPayment reads a payment.
func (c *Client) GetPayment(ctx context.Context, token, paymentID string) (Payment, error) {
	var out Payment
	err := c.call(ctx, "GET", "/open-banking/payments/v4/pix/payments/"+paymentID, token, "", nil, &out)
	return out, err
}

const alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

// EndToEndID builds a Pix end-to-end id: "E", the ISPB of the payer's
// institution, the UTC date and time (AAAAMMDDHHMM) and 11 random
// alphanumerics — 32 characters.
func EndToEndID(ispb string, at time.Time) string {
	b := make([]byte, 11)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = alnum[int(b[i])%len(alnum)]
	}
	return "E" + ispb + at.UTC().Format("200601021504") + string(b)
}
