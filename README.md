# openfinance-fapi-go

[![CI](https://github.com/victorcondackdev/openfinance-fapi-go/actions/workflows/ci.yml/badge.svg)](https://github.com/victorcondackdev/openfinance-fapi-go/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/victorcondackdev/openfinance-fapi-go.svg)](https://pkg.go.dev/github.com/victorcondackdev/openfinance-fapi-go)

An Open Finance Brasil payment-initiation client and a local sandbox for Go:
a FAPI-BR client (private_key_jwt, PKCE S256, PS256 request objects pushed
with PAR, mTLS certificate-bound tokens, signed JWT bodies) and a mock
account-holding institution that enforces the profile and the consent and
payment lifecycles, so the whole flow — consent, authorization, Pix payment,
settlement — runs inside `go test`.

Integrating as an iniciadora usually means discovering the rules in the
certification suite: the request object that lives 61 minutes, the reused
`jti`, the token presented with another certificate, the consent consumed by
a failed payment. The sandbox refuses each of those with the error a real
institution would return.

Standard library only (JWS PS256, JWKs and RFC 7638 thumbprints are
implemented here). Go 1.22+.

```
jose/          compact JWS PS256 (alg none rejected), RSA JWK/JWKS, RFC 7638 thumbprint, x5t#S256
fapi/          the initiator client: discovery, tokens, PAR, code exchange, payments API
transmissora/  the mock institution: authorization server + payments v4 resource server
sandbox/       one call to start CA, mTLS server, registered client; manual clock
sandboxpki/    throwaway CA, server and participant certificates
cmd/           ofb-demo (end to end) and ofb-sandbox (server for any language)
```

## Quick start

```sh
go run ./cmd/ofb-demo
```

```
1. discovery  https://127.0.0.1:35369 (PAR required: true, PKCE: S256, cert-bound tokens: true)
2. token      client_credentials + private_key_jwt over mTLS, scope "payments"
3. consent    urn:transmissora:ec835cb0-… AWAITING_AUTHORISATION R$ 149.90 (authorise within 5m0s)
4. PAR        signed request object (PS256, PKCE S256) pushed → https://127.0.0.1:35369/authorize?client_id=inic…
5. authorize  user approves, redirect https://iniciadora.example/callback?code=a9484e6…
6. exchange   code + verifier → token for "openid payments consent:urn:…"; id_token sub 12345678909 acr urn:brasil:openbanking:loa2
7. payment    E12345678202611271859GkRjkOj431U RCVD (signed JWT request and response)
              → ACCP
              → ACSC
8. consent    CONSUMED

what the institution refuses:
  pay twice with one consent                 422 CONSENTIMENTO_INVALIDO — consentimento CONSUMED
  use the token with another certificate     401 UNAUTHORIZED — access token vinculado a outro certificado (cnf x5t#S256)
  authorise a consent after 5 minutes        400 invalid_request_object — consentimento não está aguardando autorização (REJECTED)
```

For another language, run the server; it writes the CA, the client
certificate and key, the signing key and a `client.json`:

```sh
go run ./cmd/ofb-sandbox -addr 127.0.0.1:8443 -dir ./sandbox -balance 12345678909=5000 -deny-every 3
curl --cacert sandbox/ca.pem --cert sandbox/client.pem --key sandbox/client-key.pem \
  https://127.0.0.1:8443/.well-known/openid-configuration
```

## In tests

```go
sb, _ := sandbox.Start(sandbox.Options{Clock: sandbox.NewClock(t0), Accounts: map[string]int64{"12345678909": 50_00}})
defer sb.Close()
c, _ := fapi.New(ctx, sb.Client)

cc, _ := c.ClientCredentials(ctx, "payments")
consent, _ := c.CreatePaymentConsent(ctx, cc.AccessToken, req)
ar, _ := c.PushAuthorization(ctx, consent.ConsentID)
callback, _ := sandbox.Authorize(c.HTTPClient(), ar.URL)   // the user's browser
tok, idToken, _ := c.Exchange(ctx, ar, callback)
p, _ := c.CreatePixPayment(ctx, tok.AccessToken, fapi.NewUUID(), pix)
```

## What the sandbox enforces

| Area | Rule |
|---|---|
| Transport | TLS with client certificates required; tokens bound to the certificate (`cnf` x5t#S256); a client can be pinned to its certificate |
| Client authentication | `private_key_jwt` only: PS256, `iss` = `sub` = client_id, `aud` issuer or endpoint, lifetime ≤ 5 min, `jti` single use |
| Authorization request | PAR mandatory; only `request`, `client_id` and the assertion in the PAR body; request object PS256 (`alg: none` refused) with `iss`, `aud`, `client_id`, `response_type=code`, registered `redirect_uri`, `scope` with `openid payments consent:{id}`, PKCE S256, `state`, `nonce`, `nbf` and `exp` with `exp − nbf` ≤ 60 min; `request_uri` single use, 90 s |
| Authorization response | `iss` parameter (RFC 9207); code single use, 60 s; PKCE verifier checked; ID token PS256 with nonce |
| Resource calls | `x-fapi-interaction-id` (UUID) required and echoed; JWT request bodies signed by the initiator (`iss` its organisation, `aud` the institution's, `iat` ± 60 s, `jti` single use); JWT responses signed by the institution |
| Consent | `AWAITING_AUTHORISATION` → `AUTHORISED` (within 5 min, else `REJECTED` `TEMPO_EXPIRADO_AUTORIZACAO`) → `CONSUMED` (within 60 min, else `REJECTED` `TEMPO_EXPIRADO_CONSUMO`); user denial `REJEITADO_USUARIO`; consents created with `client_credentials` tokens only |
| Pix payment | authorization_code token tied to the consent; amount and currency must match (`PAGAMENTO_DIVERGENTE_CONSENTIMENTO`); end-to-end id format; `localInstrument` and `proxy` rules; a refused payment also consumes the consent; `x-idempotency-key` required, replayed for the same body, `ERRO_IDEMPOTENCIA` for another; `RCVD` → `ACCP` → `ACSC`, or `RJCT` `SALDO_INSUFICIENTE` |

Modelled on the Open Finance Brasil security profile (FAPI-BR, built on
FAPI 1.0 Advanced with the unified private_key_jwt + PAR choice and
mandatory PKCE) and the payments API v4. It is a development sandbox, not
the certification suite: run the OpenID Foundation conformance tests and the
Open Finance certification before production. JARM, DCR, enrollments (JSR)
and automatic payments are not modelled yet.

## .NET

[openfinance-fapi-dotnet](https://github.com/victorcondackdev/openfinance-fapi-dotnet)
is the same client for .NET 8; its CI runs it against this sandbox.

## License

MIT
