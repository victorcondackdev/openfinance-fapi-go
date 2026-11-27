package transmissora

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/victorcondackdev/openfinance-fapi-go/jose"
)

// ConsentStatus values of the payment consent.
type ConsentStatus string

// Consent statuses.
const (
	ConsentAwaiting   ConsentStatus = "AWAITING_AUTHORISATION"
	ConsentAuthorised ConsentStatus = "AUTHORISED"
	ConsentRejected   ConsentStatus = "REJECTED"
	ConsentConsumed   ConsentStatus = "CONSUMED"
)

// PaymentStatus values of a Pix payment (ISO 20022 codes).
type PaymentStatus string

// Payment statuses.
const (
	PaymentReceived PaymentStatus = "RCVD" // received by the institution
	PaymentAccepted PaymentStatus = "ACCP" // accepted, sent to the SPI
	PaymentSettled  PaymentStatus = "ACSC" // settled
	PaymentRejected PaymentStatus = "RJCT"
)

// Reason is a rejection reason.
type Reason struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// Document identifies a person.
type Document struct {
	Identification string `json:"identification"`
	Rel            string `json:"rel"`
}

// ConsentPayment is the payment a consent authorises.
type ConsentPayment struct {
	Type     string `json:"type"`
	Date     string `json:"date,omitempty"`
	Currency string `json:"currency"`
	Amount   string `json:"amount"`
}

// Creditor is the payee.
type Creditor struct {
	PersonType string `json:"personType"`
	CpfCnpj    string `json:"cpfCnpj"`
	Name       string `json:"name"`
}

type consent struct {
	ConsentID    string        `json:"consentId"`
	Creation     time.Time     `json:"creationDateTime"`
	Expiration   time.Time     `json:"expirationDateTime"`
	StatusUpdate time.Time     `json:"statusUpdateDateTime"`
	Status       ConsentStatus `json:"status"`
	LoggedUser   struct {
		Document Document `json:"document"`
	} `json:"loggedUser"`
	Creditor        Creditor       `json:"creditor"`
	Payment         ConsentPayment `json:"payment"`
	RejectionReason *Reason        `json:"rejectionReason,omitempty"`

	clientID string
	Document string `json:"-"`
}

func (c *consent) reject(code, detail string, now time.Time) {
	c.Status, c.StatusUpdate, c.RejectionReason = ConsentRejected, now, &Reason{Code: code, Detail: detail}
}

// refresh applies time-based transitions: an unauthorised consent expires
// after 5 minutes, an authorised one that was not consumed after 60.
func (s *Server) refresh(c *consent) {
	now := s.now()
	switch {
	case c.Status == ConsentAwaiting && now.After(c.Creation.Add(ConsentAuthorisationWindow)):
		c.reject("TEMPO_EXPIRADO_AUTORIZACAO", "Consentimento expirou antes que o usuário pudesse confirmá-lo", c.Creation.Add(ConsentAuthorisationWindow))
	case c.Status == ConsentAuthorised && now.After(c.Expiration):
		c.reject("TEMPO_EXPIRADO_CONSUMO", "Consentimento autorizado não foi consumido no prazo", c.Expiration)
	}
}

// CreditorAccount is the destination account of a Pix.
type CreditorAccount struct {
	Ispb        string `json:"ispb"`
	Issuer      string `json:"issuer,omitempty"`
	Number      string `json:"number"`
	AccountType string `json:"accountType"`
}

type payment struct {
	PaymentID       string    `json:"paymentId"`
	EndToEndID      string    `json:"endToEndId"`
	ConsentID       string    `json:"consentId"`
	Creation        time.Time `json:"creationDateTime"`
	StatusUpdate    time.Time `json:"statusUpdateDateTime"`
	LocalInstrument string    `json:"localInstrument"`
	Proxy           string    `json:"proxy,omitempty"`
	Payment         struct {
		Amount   string `json:"amount"`
		Currency string `json:"currency"`
	} `json:"payment"`
	CreditorAccount       CreditorAccount `json:"creditorAccount"`
	RemittanceInformation string          `json:"remittanceInformation,omitempty"`
	CnpjInitiator         string          `json:"cnpjInitiator"`
	Status                PaymentStatus   `json:"status"`
	RejectionReason       *Reason         `json:"rejectionReason,omitempty"`

	debtor string
	cents  int64
}

// Payment settles one second after ACCP; reading drives the transitions.
func (s *Server) refreshPayment(p *payment) {
	now := s.now()
	if p.Status == PaymentReceived && now.Sub(p.Creation) >= time.Second {
		p.Status, p.StatusUpdate = PaymentAccepted, p.Creation.Add(time.Second)
	}
	if p.Status == PaymentAccepted && now.Sub(p.Creation) >= 2*time.Second {
		at := p.Creation.Add(2 * time.Second)
		if bal, limited := s.cfg.Accounts[p.debtor]; limited && bal < p.cents {
			p.Status, p.StatusUpdate = PaymentRejected, at
			p.RejectionReason = &Reason{Code: "SALDO_INSUFICIENTE", Detail: "A conta selecionada não possui saldo suficiente"}
			return
		} else if limited {
			s.cfg.Accounts[p.debtor] = bal - p.cents
		}
		p.Status, p.StatusUpdate = PaymentSettled, at
	}
}

// apiError writes the Open Finance error envelope.
func (s *Server) apiError(w http.ResponseWriter, status int, code, title, detail string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"errors": []map[string]string{{"code": code, "title": title, "detail": detail}},
		"meta":   map[string]string{"requestDateTime": s.now().UTC().Format(time.RFC3339)},
	})
}

type ctxKey int

const (
	ctxToken ctxKey = iota
	ctxClient
)

// protected enforces mTLS, a bound bearer token and x-fapi-interaction-id.
func (s *Server) protected(scope string, needConsent bool, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		fid := r.Header.Get("x-fapi-interaction-id")
		if !reUUID.MatchString(fid) {
			s.apiError(w, 400, "PARAMETRO_INVALIDO", "Parâmetro inválido", "x-fapi-interaction-id ausente ou não é um UUID RFC 4122")
			return
		}
		w.Header().Set("x-fapi-interaction-id", fid)
		thumb := certThumb(r)
		auth := r.Header.Get("Authorization")
		s.mu.Lock()
		t, ok := s.tokens[strings.TrimPrefix(auth, "Bearer ")]
		s.mu.Unlock()
		switch {
		case thumb == "":
			s.apiError(w, 401, "UNAUTHORIZED", "Não autorizado", "certificado de cliente (mTLS) ausente")
			return
		case !strings.HasPrefix(auth, "Bearer ") || !ok || s.now().After(t.expires):
			s.apiError(w, 401, "UNAUTHORIZED", "Não autorizado", "access token inválido ou expirado")
			return
		case t.thumb != thumb:
			s.apiError(w, 401, "UNAUTHORIZED", "Não autorizado", "access token vinculado a outro certificado (cnf x5t#S256)")
			return
		case !strings.Contains(" "+t.scope+" ", " "+scope+" "):
			s.apiError(w, 403, "FORBIDDEN", "Proibido", "scope insuficiente")
			return
		case needConsent && t.consentID == "":
			s.apiError(w, 403, "FORBIDDEN", "Proibido", "é necessário um token de authorization_code vinculado a um consentimento")
			return
		case !needConsent && t.consentID != "" && r.Method == http.MethodPost:
			s.apiError(w, 403, "FORBIDDEN", "Proibido", "consentimentos são criados com token de client_credentials")
			return
		}
		ctx := context.WithValue(r.Context(), ctxToken, t)
		ctx = context.WithValue(ctx, ctxClient, s.clients[t.clientID])
		h(w, r.WithContext(ctx))
	}
}

type signedBody struct {
	Aud  string          `json:"aud"`
	Iss  string          `json:"iss"`
	Jti  string          `json:"jti"`
	Iat  int64           `json:"iat"`
	Data json.RawMessage `json:"data"`
}

// readSigned verifies a JWT request body (application/jwt) signed by the
// client and returns its data.
func (s *Server) readSigned(w http.ResponseWriter, r *http.Request, cl Client) (json.RawMessage, string, bool) {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/jwt") {
		s.apiError(w, 400, "PARAMETRO_INVALIDO", "Parâmetro inválido", "o corpo deve ser um JWT assinado (application/jwt)")
		return nil, "", false
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		s.apiError(w, 400, "PARAMETRO_INVALIDO", "Parâmetro inválido", "corpo ilegível")
		return nil, "", false
	}
	token := strings.TrimSpace(string(raw))
	payload, err := jose.VerifyWithSet(token, cl.JWKS)
	if err != nil {
		s.apiError(w, 400, "BAD_SIGNATURE", "Assinatura inválida", err.Error())
		return nil, "", false
	}
	var b signedBody
	if err := json.Unmarshal(payload, &b); err != nil || len(b.Data) == 0 {
		s.apiError(w, 422, "PARAMETRO_INVALIDO", "Parâmetro inválido", "payload sem o objeto data")
		return nil, "", false
	}
	now := s.now().Unix()
	switch {
	case b.Iss != cl.OrgID:
		s.apiError(w, 400, "BAD_SIGNATURE", "Assinatura inválida", "iss deve ser o organisationId da iniciadora")
		return nil, "", false
	case b.Aud != s.cfg.OrgID:
		s.apiError(w, 400, "BAD_SIGNATURE", "Assinatura inválida", "aud deve ser o organisationId da detentora")
		return nil, "", false
	case b.Jti == "" || b.Iat < now-60 || b.Iat > now+60:
		s.apiError(w, 400, "BAD_SIGNATURE", "Assinatura inválida", "jti obrigatório e iat em até 60 segundos")
		return nil, "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, seen := s.jtis["body/"+cl.ID+"/"+b.Jti]; seen {
		s.apiError(w, 403, "BAD_SIGNATURE", "Assinatura inválida", "jti reutilizado")
		return nil, "", false
	}
	s.jtis["body/"+cl.ID+"/"+b.Jti] = s.now()
	sum := sha256.Sum256(b.Data)
	return b.Data, hex.EncodeToString(sum[:]), true
}

// writeSigned answers with a JWT signed by the institution.
func (s *Server) writeSigned(w http.ResponseWriter, r *http.Request, status int, cl Client, data any) []byte {
	tok, err := jose.Sign(s.cfg.Key, s.cfg.Kid, "JWT", map[string]any{
		"aud": cl.OrgID, "iss": s.cfg.OrgID, "jti": UUID(), "iat": s.now().Unix(),
		"data": data, "links": map[string]string{"self": s.cfg.Issuer + r.URL.Path},
		"meta": map[string]string{"requestDateTime": s.now().UTC().Format(time.RFC3339)},
	})
	if err != nil {
		s.apiError(w, 500, "ERRO_INTERNO", "Erro interno", err.Error())
		return nil
	}
	w.Header().Set("Content-Type", "application/jwt")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(tok))
	return []byte(tok)
}

// idempotent replays a previous response for the same key and body, and
// refuses the same key with a different body.
func (s *Server) idempotent(w http.ResponseWriter, r *http.Request, cl Client, bodyHash string) (string, bool) {
	key := r.Header.Get("x-idempotency-key")
	if key == "" {
		s.apiError(w, 400, "PARAMETRO_NAO_INFORMADO", "Parâmetro não informado", "x-idempotency-key é obrigatório")
		return "", true
	}
	k := cl.ID + "/" + r.URL.Path + "/" + key
	s.mu.Lock()
	e, ok := s.idem[k]
	s.mu.Unlock()
	if !ok {
		return k, false
	}
	if e.bodyHash != bodyHash {
		s.apiError(w, 422, "ERRO_IDEMPOTENCIA", "Erro de idempotência", "x-idempotency-key reutilizada com outro conteúdo")
		return "", true
	}
	w.Header().Set("Content-Type", "application/jwt")
	w.WriteHeader(e.status)
	_, _ = w.Write(e.response)
	return "", true
}

func (s *Server) remember(k, hash string, status int, resp []byte) {
	if resp == nil {
		return
	}
	s.mu.Lock()
	s.idem[k] = &idemEntry{bodyHash: hash, status: status, response: resp}
	s.mu.Unlock()
}

var (
	reAmount = regexp.MustCompile(`^((\d{1,16}\.\d{2}))$`)
	reCPF    = regexp.MustCompile(`^\d{11}$`)
	reCNPJ   = regexp.MustCompile(`^\d{14}$`)
	reE2E    = regexp.MustCompile(`^E[0-9]{8}[0-9]{4}(0[1-9]|1[0-2])(0[1-9]|[12][0-9]|3[01])([01][0-9]|2[0-3])[0-5][0-9][a-zA-Z0-9]{11}$`)
	reISPB   = regexp.MustCompile(`^\d{8}$`)
)

func (s *Server) createConsent(w http.ResponseWriter, r *http.Request) {
	cl := r.Context().Value(ctxClient).(Client)
	data, hash, ok := s.readSigned(w, r, cl)
	if !ok {
		return
	}
	k, done := s.idempotent(w, r, cl, hash)
	if done {
		return
	}
	var req struct {
		LoggedUser struct {
			Document Document `json:"document"`
		} `json:"loggedUser"`
		Creditor Creditor       `json:"creditor"`
		Payment  ConsentPayment `json:"payment"`
	}
	if err := json.Unmarshal(data, &req); err != nil {
		s.apiError(w, 422, "PARAMETRO_INVALIDO", "Parâmetro inválido", "data inválido")
		return
	}
	switch {
	case req.LoggedUser.Document.Rel != "CPF" || !reCPF.MatchString(req.LoggedUser.Document.Identification):
		s.apiError(w, 422, "PARAMETRO_INVALIDO", "Parâmetro inválido", "loggedUser.document deve ser um CPF")
		return
	case req.Payment.Type != "PIX" || req.Payment.Currency != "BRL" || !reAmount.MatchString(req.Payment.Amount):
		s.apiError(w, 422, "PARAMETRO_INVALIDO", "Parâmetro inválido", "payment: type PIX, currency BRL e amount no formato 0.00")
		return
	case req.Payment.Amount == "0.00":
		s.apiError(w, 422, "VALOR_INVALIDO", "Valor inválido", "o valor deve ser positivo")
		return
	case (req.Creditor.PersonType == "PESSOA_NATURAL" && !reCPF.MatchString(req.Creditor.CpfCnpj)) ||
		(req.Creditor.PersonType == "PESSOA_JURIDICA" && !reCNPJ.MatchString(req.Creditor.CpfCnpj)) ||
		(req.Creditor.PersonType != "PESSOA_NATURAL" && req.Creditor.PersonType != "PESSOA_JURIDICA") || req.Creditor.Name == "":
		s.apiError(w, 422, "PARAMETRO_INVALIDO", "Parâmetro inválido", "creditor inválido")
		return
	}
	now := s.now()
	c := &consent{ConsentID: "urn:transmissora:" + UUID(), Creation: now, Expiration: now.Add(ConsentAuthorisationWindow),
		StatusUpdate: now, Status: ConsentAwaiting, Creditor: req.Creditor, Payment: req.Payment, clientID: cl.ID,
		Document: req.LoggedUser.Document.Identification}
	c.LoggedUser.Document = req.LoggedUser.Document
	s.mu.Lock()
	s.consents[c.ConsentID] = c
	view := *c
	s.mu.Unlock()
	s.remember(k, hash, 201, s.writeSigned(w, r, 201, cl, view))
}

func (s *Server) getConsent(w http.ResponseWriter, r *http.Request) {
	cl := r.Context().Value(ctxClient).(Client)
	s.mu.Lock()
	c, ok := s.consents[r.PathValue("consentId")]
	if ok {
		s.refresh(c)
	}
	var view consent
	if ok {
		view = *c
	}
	s.mu.Unlock()
	if !ok || c.clientID != cl.ID {
		s.apiError(w, 404, "NAO_ENCONTRADO", "Não encontrado", "consentimento não encontrado")
		return
	}
	s.writeSigned(w, r, 200, cl, view)
}

func centavos(amount string) int64 {
	whole, frac, _ := strings.Cut(amount, ".")
	var w, f int64
	for _, ch := range whole {
		w = w*10 + int64(ch-'0')
	}
	for _, ch := range frac {
		f = f*10 + int64(ch-'0')
	}
	return w*100 + f
}

func (s *Server) createPayment(w http.ResponseWriter, r *http.Request) {
	cl := r.Context().Value(ctxClient).(Client)
	t := r.Context().Value(ctxToken).(*tokenEntry)
	data, hash, ok := s.readSigned(w, r, cl)
	if !ok {
		return
	}
	k, done := s.idempotent(w, r, cl, hash)
	if done {
		return
	}
	var req payment
	if err := json.Unmarshal(data, &req); err != nil {
		s.apiError(w, 422, "PARAMETRO_INVALIDO", "Parâmetro inválido", "data inválido")
		return
	}
	s.mu.Lock()
	c := s.consents[t.consentID]
	s.refresh(c)
	status := c.Status
	s.mu.Unlock()
	if status != ConsentAuthorised {
		s.apiError(w, 422, "CONSENTIMENTO_INVALIDO", "Consentimento inválido", "consentimento "+string(status))
		return
	}
	consume := func() {
		s.mu.Lock()
		c.Status, c.StatusUpdate = ConsentConsumed, s.now()
		s.mu.Unlock()
	}
	fail := func(code, title, detail string) {
		consume()
		s.apiError(w, 422, code, title, detail)
	}
	switch {
	case req.ConsentID != "" && req.ConsentID != c.ConsentID:
		fail("PAGAMENTO_DIVERGENTE_CONSENTIMENTO", "Divergente do consentimento", "consentId do pagamento difere do token")
		return
	case req.Payment.Amount != c.Payment.Amount || req.Payment.Currency != c.Payment.Currency:
		fail("PAGAMENTO_DIVERGENTE_CONSENTIMENTO", "Divergente do consentimento", "valor ou moeda diferentes do consentido")
		return
	case !reE2E.MatchString(req.EndToEndID):
		fail("PARAMETRO_INVALIDO", "Parâmetro inválido", "endToEndId fora do padrão E{ISPB}{AAAAMMDDHHMM}{11}")
		return
	case !strings.Contains(" MANU DICT QRDN QRES INIC ", " "+req.LocalInstrument+" "):
		fail("PARAMETRO_INVALIDO", "Parâmetro inválido", "localInstrument inválido")
		return
	case !reCNPJ.MatchString(req.CnpjInitiator) || !reISPB.MatchString(req.CreditorAccount.Ispb) || req.CreditorAccount.Number == "":
		fail("PARAMETRO_INVALIDO", "Parâmetro inválido", "cnpjInitiator ou creditorAccount inválidos")
		return
	case req.LocalInstrument == "MANU" && req.Proxy != "":
		fail("PARAMETRO_INVALIDO", "Parâmetro inválido", "proxy não deve ser informado com localInstrument MANU")
		return
	case req.LocalInstrument != "MANU" && req.Proxy == "":
		fail("PARAMETRO_INVALIDO", "Parâmetro inválido", "proxy obrigatório para "+req.LocalInstrument)
		return
	}
	now := s.now()
	req.PaymentID, req.ConsentID, req.Creation, req.StatusUpdate, req.Status = UUID(), c.ConsentID, now, now, PaymentReceived
	req.debtor, req.cents = c.Document, centavos(req.Payment.Amount)
	s.mu.Lock()
	s.payments[req.PaymentID] = &req
	view := req
	s.mu.Unlock()
	consume()
	s.remember(k, hash, 201, s.writeSigned(w, r, 201, cl, []payment{view}))
}

func (s *Server) getPayment(w http.ResponseWriter, r *http.Request) {
	cl := r.Context().Value(ctxClient).(Client)
	s.mu.Lock()
	p, ok := s.payments[r.PathValue("paymentId")]
	var view payment
	if ok {
		s.refreshPayment(p)
		view = *p
	}
	owner := ok && s.consents[p.ConsentID].clientID == cl.ID
	s.mu.Unlock()
	if !owner {
		s.apiError(w, 404, "NAO_ENCONTRADO", "Não encontrado", "pagamento não encontrado")
		return
	}
	s.writeSigned(w, r, 200, cl, view)
}
